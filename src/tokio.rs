//! Async Tokio UDP runtime wrapper and `SSCP`-compatible `windlord-udp` transport.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use crate::prob::CongestionAlgo;
use crate::proto::{Endpoint, EngineConfig, StreamState};
use ::tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use ::tokio::net::UdpSocket;
use ::tokio::sync::mpsc;
use bytes::BytesMut;

/// Async single-stream reliable SSCP handle implementing [`AsyncRead`] + [`AsyncWrite`].
pub struct WindlordStream {
    rx: mpsc::Receiver<Vec<u8>>,
    tx: mpsc::Sender<StreamCmd>,
    completion: mpsc::Receiver<()>,
    failure: Arc<OnceLock<io::ErrorKind>>,
    max_write: usize,
    state: WriteState,
    read_buf: BytesMut,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WriteState {
    Idle,
    Writing,
    Dirty,
    Flushing,
    Closing,
    Closed,
}

enum StreamCmd {
    Write(Vec<u8>),
    Flush,
    Shutdown,
}

impl WindlordStream {
    fn stopped(&self) -> io::Error {
        self.failure
            .get()
            .copied()
            .unwrap_or(io::ErrorKind::BrokenPipe)
            .into()
    }

    fn submit(&mut self, cmd: StreamCmd) -> io::Result<()> {
        let state = match cmd {
            StreamCmd::Write(_) => WriteState::Writing,
            StreamCmd::Flush => WriteState::Flushing,
            StreamCmd::Shutdown => WriteState::Closing,
        };
        self.tx.try_send(cmd).map_err(|_| self.stopped())?;
        self.state = state;
        Ok(())
    }

    fn poll_complete(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let next = match self.state {
            WriteState::Writing => WriteState::Dirty,
            WriteState::Flushing => WriteState::Idle,
            WriteState::Closing => WriteState::Closed,
            _ => return Poll::Ready(Ok(())),
        };
        ready!(self.completion.poll_recv(cx)).ok_or_else(|| self.stopped())?;
        self.state = next;
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for WindlordStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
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
            Poll::Ready(None) => Poll::Ready(
                self.failure
                    .get()
                    .map_or(Ok(()), |kind| Err((*kind).into())),
            ),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for WindlordStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        ready!(self.poll_complete(cx))?;
        if self.state == WriteState::Closed || self.tx.is_closed() {
            return Poll::Ready(Err(self.stopped()));
        }
        let len = buf.len().min(self.max_write);
        if len > 0 {
            self.submit(StreamCmd::Write(buf[..len].to_vec()))?;
        }
        Poll::Ready(Ok(len))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_complete(cx))?;
        if self.state == WriteState::Dirty {
            self.submit(StreamCmd::Flush)?;
        }
        self.poll_complete(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        if self.state != WriteState::Closed {
            self.submit(StreamCmd::Shutdown)?;
        }
        self.poll_complete(cx)
    }
}

#[doc = "A single-peer UDP endpoint driven by Tokio."]
pub struct WindlordEndpoint {
    local_addr: SocketAddr,
}

impl WindlordEndpoint {
    #[doc = "Start a reliable SSCP stream. Flush waits for acknowledgment of all queued data."]
    pub async fn connect(
        bind_addr: SocketAddr,
        peer_addr: SocketAddr,
        local_fd: u32,
        remote_fd: u32,
        cc: CongestionAlgo,
        cfg: EngineConfig,
    ) -> io::Result<(Self, WindlordStream)> {
        if cfg.tick_scale == 0
            || cfg.send_mem_max == 0
            || cfg.mss() < 4
            || cfg.mtu > crate::proto::stream::MAX_MTU_BUF
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let sock = UdpSocket::bind(bind_addr).await?;
        sock.connect(peer_addr).await?;
        let local_addr = sock.local_addr()?;
        let mut ep = Endpoint::new(cfg, 1, 0);
        ep.alloc_stream(local_fd, remote_fd, cc, 0)
            .map_err(|_| io::ErrorKind::InvalidInput)?;
        let mut packets = Vec::new();
        ep.connect(local_fd, 0, &[], 0, &mut |p: &[u8]| {
            packets.push(p.to_vec());
            true
        })
        .map_err(|_| io::ErrorKind::InvalidInput)?;
        let (in_tx, rx) = mpsc::channel(1);
        let (tx, mut commands) = mpsc::channel(1);
        let (done, completion) = mpsc::channel(1);
        let failure = Arc::new(OnceLock::new());
        let error = Arc::clone(&failure);
        ::tokio::spawn(async move {
            let result: io::Result<()> = async {
                let start = Instant::now();
                let now = || {
                    (start.elapsed().as_micros() as u64).saturating_mul(u64::from(cfg.tick_scale))
                        / 1000
                };
                let mut wire = vec![0; cfg.mtu + 1];
                let mut app = vec![0; 65536];
                let mut pending = None;
                let mut closing = false;
                let mut reader = true;
                let mut complete = false;
                loop {
                    for p in packets.drain(..) {
                        sock.send(&p).await?;
                    }
                    if complete {
                        let _ = done.try_send(());
                        complete = false;
                    }
                    if ep.is_closed(local_fd) {
                        return Ok(());
                    }
                    let mut send = |p: &[u8]| {
                        packets.push(p.to_vec());
                        true
                    };
                    let deadline = ep.next_deadline().unwrap_or(u64::MAX);
                    let delay = deadline
                        .saturating_sub(now())
                        .saturating_mul(1000)
                        .div_ceil(u64::from(cfg.tick_scale));
                    let readable = ep.stream(local_fd).is_some_and(|s| s.sb_cc > 0);
                    ::tokio::select! {
                        result = sock.recv(&mut wire) => {
                            let n = result?;
                            let _ = ep.on_datagram(&wire[..n], now(), &mut send);
                        }
                        cmd = commands.recv(), if pending.is_none() && !closing => {
                            pending = Some(cmd.unwrap_or(StreamCmd::Shutdown));
                        }
                        permit = in_tx.reserve(), if readable && reader => {
                            if let Ok(slot) = permit {
                                let n = ep.recv(local_fd, &mut app, now(), &mut send)
                                    .map_err(|_| io::ErrorKind::BrokenPipe)?;
                                slot.send(app[..n].to_vec());
                            } else {
                                reader = false;
                            }
                        }
                        () = ::tokio::time::sleep(Duration::from_micros(delay)) => {}
                    }
                    if !reader && ep.state(local_fd) == StreamState::Closed {
                        return Ok(());
                    }
                    if !ep.is_closed(local_fd) {
                        ep.poll_timers(now(), &mut send);
                        if ep.is_closed(local_fd) {
                            return Err(io::ErrorKind::TimedOut.into());
                        }
                    }
                    if let Some(cmd) = pending.as_ref() {
                        let st = ep.stream(local_fd);
                        if st.is_some_and(|s| s.state == StreamState::SynSent) {
                            continue;
                        }
                        complete = match cmd {
                            StreamCmd::Write(data) => {
                                let st = st.ok_or(io::ErrorKind::BrokenPipe)?;
                                if st.state != StreamState::Established
                                    || st.close_pending.is_some()
                                {
                                    return Err(io::ErrorKind::BrokenPipe.into());
                                }
                                if data.len()
                                    <= cfg.send_mem_max.saturating_sub(st.snd_wmem) as usize
                                {
                                    ep.send(local_fd, data, now(), &mut send)
                                        .map_err(|_| io::ErrorKind::OutOfMemory)?;
                                    true
                                } else {
                                    false
                                }
                            }
                            StreamCmd::Flush => st.is_none_or(|s| s.snd.is_empty()),
                            StreamCmd::Shutdown => {
                                if !closing {
                                    if ep.state(local_fd) == StreamState::Established {
                                        ep.close(local_fd, now(), &mut send);
                                    }
                                    closing = true;
                                }
                                ep.stream(local_fd)
                                    .is_none_or(|s| s.timers.retrans.is_none() && s.snd.is_empty())
                            }
                        };
                        if complete {
                            pending = None;
                        }
                    }
                }
            }
            .await;
            if let Err(e) = result {
                let _ = error.set(e.kind());
            }
        });
        Ok((
            Self { local_addr },
            WindlordStream {
                rx,
                tx,
                completion,
                failure,
                max_write: (cfg.send_mem_max as usize).min(65536),
                state: WriteState::Idle,
                read_buf: BytesMut::new(),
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
) -> io::Result<(SocketAddr, SocketAddr, ::tokio::task::JoinHandle<()>)> {
    let sock_a = Arc::new(UdpSocket::bind(listen_for_a).await?);
    let sock_b = Arc::new(UdpSocket::bind(listen_for_b).await?);
    let addr_a = sock_a.local_addr()?;
    let addr_b = sock_b.local_addr()?;

    let handle = ::tokio::spawn(async move {
        let mut peer_a: Option<SocketAddr> = None;
        let mut buf_a = vec![0u8; 2048];
        let mut buf_b = vec![0u8; 2048];
        let mut rng = cfg.seed;
        let mut next_tx_a = ::tokio::time::Instant::now();
        let mut next_u01 = move || {
            rng = rng.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = rng;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            ((z ^ (z >> 31)) >> 11) as f64 / 9_007_199_254_740_992.0
        };
        let mut pkt_idx = 0u64;

        loop {
            ::tokio::select! {
                res = sock_a.recv_from(&mut buf_a) => {
                    if let Ok((n, src)) = res {
                        peer_a = Some(src);
                        pkt_idx += 1;
                        // Avoid dropping initial handshake packets so setup is fast & deterministic.
                        let is_data = n > 30;
                        if is_data && cfg.loss_prob > 0.0 && next_u01() < cfg.loss_prob {
                            continue;
                        }
                        let now = ::tokio::time::Instant::now();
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
                        ::tokio::spawn(async move {
                            ::tokio::time::sleep_until(send_at).await;
                            let _ = sb.send_to(&pkt, target_b).await;
                        });
                    }
                }
                res = sock_b.recv_from(&mut buf_b) => {
                    if let Ok((n, _src)) = res {
                        if let Some(pa) = peer_a {
                            let send_at = ::tokio::time::Instant::now()
                                + Duration::from_secs_f64(cfg.one_way_delay_ms.max(0.0) / 1000.0);
                            let sa = Arc::clone(&sock_a);
                            let pkt = buf_b[..n].to_vec();
                            ::tokio::spawn(async move {
                                ::tokio::time::sleep_until(send_at).await;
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
