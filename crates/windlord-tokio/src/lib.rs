//! Async Tokio UDP runtime wrapper and `SSCP`-compatible `windlord-udp` transport.

#![forbid(unsafe_code)]
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::module_name_repetitions,
    clippy::must_use_candidate
)]

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use bytes::BytesMut;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, mpsc};
use windlord_prob::CongestionAlgo;
use windlord_proto::{Endpoint, EngineConfig, StreamState};

/// Async single-stream reliable SSCP handle implementing [`AsyncRead`] + [`AsyncWrite`].
pub struct WindlordStream {
    rx: mpsc::Receiver<Vec<u8>>,
    tx: mpsc::Sender<StreamCmd>,
    write_waker: Arc<std::sync::Mutex<Option<Waker>>>,
    read_buf: BytesMut,
    closed: bool,
}

fn wake_writer(slot: &std::sync::Mutex<Option<Waker>>) {
    let waker = slot
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take();
    if let Some(w) = waker {
        w.wake();
    }
}

fn register_writer(slot: &std::sync::Mutex<Option<Waker>>, waker: &Waker) {
    *slot
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(waker.clone());
}

enum StreamCmd {
    Write(Vec<u8>),
    Shutdown,
}

impl AsyncRead for WindlordStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.read_buf.is_empty() {
            let take = buf.remaining().min(self.read_buf.len());
            buf.put_slice(&self.read_buf.split_to(take));
            return Poll::Ready(Ok(()));
        }
        match Pin::new(&mut self.rx).poll_recv(cx) {
            Poll::Ready(Some(chunk)) => {
                let take = buf.remaining().min(chunk.len());
                buf.put_slice(&chunk[..take]);
                if take < chunk.len() {
                    self.read_buf.extend_from_slice(&chunk[take..]);
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for WindlordStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "windlord stream closed",
            )));
        }
        let len = buf.len();
        match self.tx.try_send(StreamCmd::Write(buf.to_vec())) {
            Ok(()) => Poll::Ready(Ok(len)),
            Err(mpsc::error::TrySendError::Full(cmd)) => {
                register_writer(&self.write_waker, cx.waker());
                match self.tx.try_send(cmd) {
                    Ok(()) => Poll::Ready(Ok(len)),
                    Err(mpsc::error::TrySendError::Full(_)) => Poll::Pending,
                    Err(mpsc::error::TrySendError::Closed(_)) => Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "windlord endpoint stopped",
                    ))),
                }
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "windlord endpoint stopped",
            ))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.closed {
            return Poll::Ready(Ok(()));
        }
        match self.tx.try_send(StreamCmd::Shutdown) {
            Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => {
                self.closed = true;
                Poll::Ready(Ok(()))
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                register_writer(&self.write_waker, cx.waker());
                match self.tx.try_send(StreamCmd::Shutdown) {
                    Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => {
                        self.closed = true;
                        Poll::Ready(Ok(()))
                    }
                    Err(mpsc::error::TrySendError::Full(_)) => Poll::Pending,
                }
            }
        }
    }
}

/// Async UDP endpoint wrapping a single-peer `SSCP` stream driven on Tokio.
pub struct WindlordEndpoint {
    local_addr: SocketAddr,
    _guard: Arc<Mutex<()>>,
}

impl WindlordEndpoint {
    /// Connects a reliable SSCP stream to `peer_addr` over `bind_addr`.
    pub async fn connect(
        bind_addr: SocketAddr,
        peer_addr: SocketAddr,
        local_fd: u32,
        remote_fd: u32,
        cc: CongestionAlgo,
        cfg: EngineConfig,
    ) -> io::Result<(Self, WindlordStream)> {
        let sock = Arc::new(UdpSocket::bind(bind_addr).await?);
        let local_addr = sock.local_addr()?;
        let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(256);
        let (cmd_tx, mut cmd_rx) = mpsc::channel::<StreamCmd>(256);
        let write_waker = Arc::new(std::sync::Mutex::new(None));
        let write_waker_bg = Arc::clone(&write_waker);

        let sock_bg = Arc::clone(&sock);
        tokio::spawn(async move {
            let start = Instant::now();
            let now_ticks = || {
                (start.elapsed().as_micros() as u64).saturating_mul(u64::from(cfg.tick_scale))
                    / 1000
            };
            let mut ep = Endpoint::new(cfg, 8, now_ticks());
            if ep
                .alloc_stream(local_fd, remote_fd, cc, now_ticks())
                .is_err()
            {
                return;
            }
            let mut tx_pkts = Vec::new();
            let _ = ep.connect(local_fd, 0, &[], now_ticks(), &mut |p: &[u8]| {
                tx_pkts.push(p.to_vec());
                true
            });
            for p in tx_pkts.drain(..) {
                let _ = sock_bg.send_to(&p, peer_addr).await;
            }

            let mut recv_buf = vec![0u8; 2048];
            let mut app_buf = vec![0u8; 65_536];
            let mut pending_write: Option<Vec<u8>> = None;
            let mut close_req = false;
            let mut tick = tokio::time::interval(Duration::from_micros(250));

            loop {
                tokio::select! {
                    res = sock_bg.recv_from(&mut recv_buf) => {
                        if let Ok((n, from)) = res {
                            if from == peer_addr {
                                let now = now_ticks();
                                let _ = ep.on_datagram(&recv_buf[..n], now, &mut |p: &[u8]| {
                                    tx_pkts.push(p.to_vec());
                                    true
                                });
                            }
                        }
                    }
                    cmd = cmd_rx.recv(), if pending_write.is_none() && !close_req => {
                        wake_writer(&write_waker_bg);
                        match cmd {
                            Some(StreamCmd::Write(data)) => pending_write = Some(data),
                            Some(StreamCmd::Shutdown) | None => close_req = true,
                        }
                    }
                    _ = tick.tick() => {
                        let now = now_ticks();
                        ep.poll_timers(now, &mut |p: &[u8]| {
                            tx_pkts.push(p.to_vec());
                            true
                        });
                    }
                }

                let now = now_ticks();
                if let Some(data) = pending_write.take() {
                    if ep.state(local_fd) == StreamState::Established {
                        if ep
                            .send(local_fd, &data, now, &mut |p: &[u8]| {
                                tx_pkts.push(p.to_vec());
                                true
                            })
                            .is_err()
                        {
                            pending_write = Some(data);
                        }
                    } else {
                        pending_write = Some(data);
                    }
                }
                if close_req
                    && pending_write.is_none()
                    && ep.state(local_fd) == StreamState::Established
                {
                    ep.close(local_fd, now, &mut |p: &[u8]| {
                        tx_pkts.push(p.to_vec());
                        true
                    });
                }
                while let Ok(n) = ep.recv(local_fd, &mut app_buf, now, &mut |p: &[u8]| {
                    tx_pkts.push(p.to_vec());
                    true
                }) {
                    if n == 0 {
                        break;
                    }
                    if in_tx.send(app_buf[..n].to_vec()).await.is_err() {
                        break;
                    }
                }
                for p in tx_pkts.drain(..) {
                    let _ = sock_bg.send_to(&p, peer_addr).await;
                }
                if ep.is_closed(local_fd) && pending_write.is_none() {
                    break;
                }
            }
            wake_writer(&write_waker_bg);
        });

        Ok((
            Self {
                local_addr,
                _guard: Arc::new(Mutex::new(())),
            },
            WindlordStream {
                rx: in_rx,
                tx: cmd_tx,
                write_waker,
                read_buf: BytesMut::new(),
                closed: false,
            },
        ))
    }

    /// Returns the bound local UDP address.
    #[inline]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }
}

/// Deterministic UDP impairment parameters for cross-language WAN/loss testing.
#[derive(Clone, Copy, Debug)]
pub struct ImpairmentConfig {
    /// Forward/reverse bottleneck rate cap in Mbps (`0.0` = unlimited).
    pub rate_mbps: f64,
    /// Base one-way propagation delay in milliseconds.
    pub one_way_delay_ms: f64,
    /// Random loss probability in `[0.0, 1.0]`.
    pub loss_prob: f64,
    /// Reordering probability in `[0.0, 1.0]`.
    pub reorder_prob: f64,
    /// Extra delay (ms) added to reordered packets.
    pub reorder_extra_ms: f64,
    /// Deterministic PRNG seed.
    pub seed: u64,
}

/// Spawns a bidirectional localhost UDP impairment proxy between `a_addr` and `b_addr`.
pub async fn spawn_impairment_proxy(
    listen_for_a: SocketAddr,
    listen_for_b: SocketAddr,
    target_b: SocketAddr,
    cfg: ImpairmentConfig,
) -> io::Result<(SocketAddr, SocketAddr, tokio::task::JoinHandle<()>)> {
    let sock_a = Arc::new(UdpSocket::bind(listen_for_a).await?);
    let sock_b = Arc::new(UdpSocket::bind(listen_for_b).await?);
    let addr_a = sock_a.local_addr()?;
    let addr_b = sock_b.local_addr()?;

    let handle = tokio::spawn(async move {
        let mut peer_a: Option<SocketAddr> = None;
        let mut buf_a = vec![0u8; 2048];
        let mut buf_b = vec![0u8; 2048];
        let mut rng = cfg.seed;
        let mut next_tx_a = tokio::time::Instant::now();
        let mut next_u01 = move || {
            rng = rng.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = rng;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            ((z ^ (z >> 31)) >> 11) as f64 / 9_007_199_254_740_992.0
        };
        let mut pkt_idx = 0u64;

        loop {
            tokio::select! {
                res = sock_a.recv_from(&mut buf_a) => {
                    if let Ok((n, src)) = res {
                        peer_a = Some(src);
                        pkt_idx += 1;
                        // Avoid dropping initial handshake packets so setup is fast & deterministic.
                        let is_data = n > 30;
                        if is_data && cfg.loss_prob > 0.0 && next_u01() < cfg.loss_prob {
                            continue;
                        }
                        let now = tokio::time::Instant::now();
                        let base_delay = Duration::from_secs_f64(cfg.one_way_delay_ms.max(0.0) / 1000.0);
                        let mut send_at = now + base_delay;
                        if cfg.rate_mbps > 0.0 {
                            let ser = Duration::from_secs_f64(((n as f64 + 42.0) * 8.0) / (cfg.rate_mbps * 1e6));
                            let start = next_tx_a.max(now);
                            next_tx_a = start + ser;
                            send_at = next_tx_a + base_delay;
                        }
                        if is_data && cfg.reorder_prob > 0.0 && pkt_idx > 15 && next_u01() < cfg.reorder_prob {
                            send_at += Duration::from_secs_f64(cfg.reorder_extra_ms.max(0.0) / 1000.0);
                        }
                        let sb = Arc::clone(&sock_b);
                        let pkt = buf_a[..n].to_vec();
                        tokio::spawn(async move {
                            tokio::time::sleep_until(send_at).await;
                            let _ = sb.send_to(&pkt, target_b).await;
                        });
                    }
                }
                res = sock_b.recv_from(&mut buf_b) => {
                    if let Ok((n, _src)) = res {
                        if let Some(pa) = peer_a {
                            let send_at = tokio::time::Instant::now()
                                + Duration::from_secs_f64(cfg.one_way_delay_ms.max(0.0) / 1000.0);
                            let sa = Arc::clone(&sock_a);
                            let pkt = buf_b[..n].to_vec();
                            tokio::spawn(async move {
                                tokio::time::sleep_until(send_at).await;
                                let _ = sa.send_to(&pkt, pa).await;
                            });
                        }
                    }
                }
            }
        }
    });

    Ok((addr_a, addr_b, handle))
}
