#![doc = "Loopback checks for the Tokio stream."]
#![cfg(feature = "tokio")]

use std::io;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::time::timeout;
use windlord::proto::{CongestionAlgo, Endpoint, EngineConfig, StreamState};
use windlord::tokio::WindlordEndpoint;

#[tokio::test]
async fn partial_write_flush_and_fin_on_loopback() -> io::Result<()> {
    let cfg = EngineConfig {
        send_mem_max: 4096,
        ..EngineConfig::UDP_DEFAULT
    };
    let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let (client, mut stream) = WindlordEndpoint::connect(
        (Ipv4Addr::LOCALHOST, 0).into(),
        sock.local_addr()?,
        1,
        2,
        CongestionAlgo::Prob,
        cfg,
    )
    .await?;
    let data = vec![7; 4097];
    let n = stream.write(&data).await?;
    assert!(n > 0 && n <= 4096);
    assert!(
        timeout(Duration::from_millis(10), stream.flush())
            .await
            .is_err()
    );
    let service = async {
        let mut ep = Endpoint::new(cfg, 2, 0);
        assert!(ep.alloc_stream(2, 1, CongestionAlgo::Prob, 0).is_ok());
        let start = Instant::now();
        let mut wire = [0; 1500];
        let mut buf = vec![0; 4096];
        let mut received = Vec::new();
        let mut tick = tokio::time::interval(Duration::from_millis(1));
        loop {
            let mut replies = Vec::new();
            let mut tx = |p: &[u8]| {
                replies.push(p.to_vec());
                true
            };
            let now = || start.elapsed().as_micros() as u64;
            tokio::select! {
                res = sock.recv_from(&mut wire) => {
                    let (size, addr) = res?;
                    assert_eq!(addr, client.local_addr());
                    assert!(ep.on_datagram(&wire[..size], now(), &mut tx).is_ok());
                }
                _ = tick.tick() => ep.poll_timers(now(), &mut tx),
            }
            if let Ok(bytes) = ep.recv(2, &mut buf, now(), &mut tx) {
                received.extend_from_slice(&buf[..bytes]);
            }
            for p in replies {
                sock.send_to(&p, client.local_addr()).await?;
            }
            if ep.state(2) == StreamState::LastAck {
                break;
            }
        }
        assert_eq!(received, data);
        Ok::<_, io::Error>(())
    };
    let send = async {
        stream.write_all(&data[n..]).await?;
        stream.flush().await?;
        stream.shutdown().await?;
        stream.shutdown().await
    };
    timeout(Duration::from_secs(3), async {
        tokio::try_join!(send, service)
    })
    .await??;
    Ok(())
}

#[tokio::test]
async fn handshake_timeout_reaches_writer_and_reader() -> io::Result<()> {
    let cfg = EngineConfig {
        ctrl_retrans_count_max: 0,
        ..EngineConfig::UDP_DEFAULT
    };
    let silent = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let (_, mut stream) = WindlordEndpoint::connect(
        (Ipv4Addr::LOCALHOST, 0).into(),
        silent.local_addr()?,
        1,
        2,
        CongestionAlgo::Prob,
        cfg,
    )
    .await?;
    stream.write_all(b"hello").await?;
    let result = timeout(Duration::from_secs(2), stream.flush()).await?;
    assert!(result.is_err_and(|e| e.kind() == io::ErrorKind::TimedOut));
    assert!(
        timeout(Duration::from_secs(1), stream.read_u8())
            .await?
            .is_err_and(|e| e.kind() == io::ErrorKind::TimedOut)
    );
    Ok(())
}
