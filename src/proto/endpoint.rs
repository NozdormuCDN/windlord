//! Multi-stream `alloc`/`std` Sans-IO endpoint combining `SimdStreamTable`,
//! `HierarchicalTimerWheel`, and `ArenaPool`.

use crate::prob::CongestionAlgo;
use alloc::vec::Vec;

use crate::proto::config::EngineConfig;
use crate::proto::pool::{ArenaPool, PacketPool};
use crate::proto::stream::{Stream, StreamState, TxSink};
use crate::proto::stream_table::SimdStreamTable;
use crate::proto::timer_wheel::{HierarchicalTimerWheel, TimerKind};
use crate::proto::wire::SscpHeader;

/// Errors returned by [`Endpoint`] operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtoError {
    /// Stream id already exists.
    StreamExists,
    /// Unknown or already-freed stream id.
    UnknownStream,
    /// Invalid state or flow-control backpressure (`SSCP_ERR_NOBUF`).
    NoBuf,
    /// Invalid packet header, length, MTU, or RFC 1071 checksum.
    BadPacket,
}

/// Sans-IO multi-stream SSCP endpoint.
#[derive(Debug)]
pub struct Endpoint {
    /// Shared configuration.
    pub cfg: EngineConfig,
    /// Fixed-slot packet payload arena.
    pub pool: ArenaPool,
    streams: Vec<Option<Stream>>,
    free_slots: Vec<u32>,
    table: SimdStreamTable,
    wheel: HierarchicalTimerWheel,
    rng_state: u32,
}

impl Endpoint {
    /// Creates a new endpoint with pre-allocated capacity for `max_streams`.
    pub fn new(cfg: EngineConfig, max_streams: usize, now: u64) -> Self {
        let mut rng = cfg.rng_seed ^ (now as u32);
        if rng == 0 {
            rng = 0x9E37_79B9;
        }
        Self {
            cfg,
            pool: ArenaPool::new(cfg.mss(), 256),
            streams: Vec::with_capacity(max_streams),
            free_slots: Vec::new(),
            table: SimdStreamTable::with_capacity(max_streams.max(16)),
            wheel: HierarchicalTimerWheel::new(max_streams.max(16), now),
            rng_state: rng,
        }
    }

    #[inline]
    fn next_rand(&mut self) -> u32 {
        let mut x = self.rng_state;
        if x == 0 {
            x = 0x9E37_79B9;
        }
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        self.rng_state = x;
        x
    }

    fn sync_timers(&mut self, sidx: usize) {
        let Some(Some(st)) = self.streams.get(sidx) else {
            self.wheel.cancel_stream(sidx);
            return;
        };
        if st.freed {
            self.wheel.cancel_stream(sidx);
            return;
        }
        let d = st.timers;
        let items = [
            (TimerKind::Retrans, d.retrans),
            (TimerKind::Persist, d.persist),
            (TimerKind::Pacing, d.pacing),
            (TimerKind::Ack, d.ack),
            (TimerKind::Rack, d.rack),
        ];
        for (kind, exp) in items {
            if let Some(t) = exp {
                self.wheel.schedule(sidx, kind, t);
            } else {
                self.wheel.cancel(sidx, kind);
            }
        }
    }

    fn reap_if_freed(&mut self, fd: u32, sidx: usize) {
        let is_freed = self
            .streams
            .get(sidx)
            .and_then(|s| s.as_ref())
            .is_some_and(|s| s.freed);
        if is_freed {
            self.wheel.cancel_stream(sidx);
            self.table.remove(fd);
            self.streams[sidx] = None;
            self.free_slots.push(sidx as u32);
        }
    }

    /// Allocates a new stream `(src_fd -> dst_fd)` with the chosen [`CongestionAlgo`].
    pub fn alloc_stream(
        &mut self,
        src_fd: u32,
        dst_fd: u32,
        algo: CongestionAlgo,
        now: u64,
    ) -> Result<(), ProtoError> {
        if self.table.get(src_fd).is_some() {
            return Err(ProtoError::StreamExists);
        }
        let stream = Stream::new(src_fd, dst_fd, algo, &self.cfg, now);
        let sidx = if let Some(slot) = self.free_slots.pop() {
            self.streams[slot as usize] = Some(stream);
            slot as usize
        } else {
            let idx = self.streams.len();
            self.streams.push(Some(stream));
            idx
        };
        self.table.insert(src_fd, sidx as u32);
        Ok(())
    }

    /// Frees a stream immediately, releasing all pool slots and timers.
    pub fn free_stream(&mut self, fd: u32) {
        let Some(sidx) = self.table.remove(fd) else {
            return;
        };
        let i = sidx as usize;
        self.wheel.cancel_stream(i);
        if let Some(mut st) = self.streams.get_mut(i).and_then(Option::take) {
            st.cleanup(&mut self.pool);
        }
        self.free_slots.push(sidx);
    }

    /// Returns an immutable reference to a live stream.
    #[inline]
    pub fn stream(&self, fd: u32) -> Option<&Stream> {
        let sidx = self.table.get(fd)? as usize;
        self.streams.get(sidx)?.as_ref()
    }

    /// Sets the peer identifier used for stateless 0-RTT Cookie derivation.
    pub fn set_peer(&mut self, fd: u32, peer: u32) -> Result<(), ProtoError> {
        let sidx = self.table.get(fd).ok_or(ProtoError::UnknownStream)? as usize;
        let st = self.streams[sidx]
            .as_mut()
            .ok_or(ProtoError::UnknownStream)?;
        st.peer = peer;
        Ok(())
    }

    /// Returns the active 0-RTT cookie for `fd`.
    pub fn get_cookie(&self, fd: u32) -> u32 {
        self.stream(fd).map_or(0, |s| s.cookie)
    }

    /// Changes congestion control algorithm while the stream is still closed.
    pub fn set_cc(&mut self, fd: u32, algo: CongestionAlgo, now: u64) -> Result<(), ProtoError> {
        let sidx = self.table.get(fd).ok_or(ProtoError::UnknownStream)? as usize;
        let st = self.streams[sidx]
            .as_mut()
            .ok_or(ProtoError::UnknownStream)?;
        if st.set_cc(algo, &self.cfg, now) {
            Ok(())
        } else {
            Err(ProtoError::NoBuf)
        }
    }

    /// Initiates client handshake (`1-RTT` or `0-RTT`).
    pub fn connect<S: TxSink>(
        &mut self,
        fd: u32,
        cookie: u32,
        early_data: &[u8],
        now: u64,
        sink: &mut S,
    ) -> Result<(), ProtoError> {
        let iss = self.next_rand();
        let sidx = self.table.get(fd).ok_or(ProtoError::UnknownStream)? as usize;
        let st = self.streams[sidx]
            .as_mut()
            .ok_or(ProtoError::UnknownStream)?;
        let ok = st.connect(
            cookie,
            early_data,
            iss,
            &self.cfg,
            &mut self.pool,
            now,
            sink,
        );
        self.sync_timers(sidx);
        if ok { Ok(()) } else { Err(ProtoError::NoBuf) }
    }

    /// Queues outgoing bytes and attempts immediate paced transmission.
    pub fn send<S: TxSink>(
        &mut self,
        fd: u32,
        data: &[u8],
        now: u64,
        sink: &mut S,
    ) -> Result<usize, ProtoError> {
        let sidx = self.table.get(fd).ok_or(ProtoError::UnknownStream)? as usize;
        let st = self.streams[sidx]
            .as_mut()
            .ok_or(ProtoError::UnknownStream)?;
        let res = st.send(data, &self.cfg, &mut self.pool, now, sink);
        self.sync_timers(sidx);
        res.map_err(|()| ProtoError::NoBuf)
    }

    /// Drains received in-order bytes from `fd`.
    pub fn recv<S: TxSink>(
        &mut self,
        fd: u32,
        out: &mut [u8],
        now: u64,
        sink: &mut S,
    ) -> Result<usize, ProtoError> {
        let sidx = self.table.get(fd).ok_or(ProtoError::UnknownStream)? as usize;
        let st = self.streams[sidx]
            .as_mut()
            .ok_or(ProtoError::UnknownStream)?;
        let res = st.recv(out, &self.cfg, &mut self.pool, now, sink);
        self.sync_timers(sidx);
        self.reap_if_freed(fd, sidx);
        res.map_err(|()| ProtoError::UnknownStream)
    }

    /// Initiates graceful FIN close.
    pub fn close<S: TxSink>(&mut self, fd: u32, now: u64, sink: &mut S) {
        let Some(sidx) = self.table.get(fd).map(|v| v as usize) else {
            return;
        };
        if let Some(st) = self.streams[sidx].as_mut() {
            st.close(&self.cfg, &mut self.pool, now, sink);
        }
        self.sync_timers(sidx);
        self.reap_if_freed(fd, sidx);
    }

    /// Returns `true` if `fd` is closed and completely drained.
    pub fn is_closed(&self, fd: u32) -> bool {
        self.stream(fd).is_none_or(Stream::is_closed)
    }

    /// Returns stream state, or [`StreamState::Closed`] if unknown.
    pub fn state(&self, fd: u32) -> StreamState {
        self.stream(fd).map_or(StreamState::Closed, |s| s.state)
    }

    /// Processes a single incoming UDP datagram.
    pub fn on_datagram<S: TxSink>(
        &mut self,
        pkt: &[u8],
        now: u64,
        sink: &mut S,
    ) -> Result<(), ProtoError> {
        let hdr = SscpHeader::decode_and_verify(pkt, self.cfg.mtu).ok_or(ProtoError::BadPacket)?;
        let sidx = self.table.get(hdr.fd).ok_or(ProtoError::UnknownStream)? as usize;
        let server_iss = self.next_rand();
        let st = self.streams[sidx]
            .as_mut()
            .ok_or(ProtoError::UnknownStream)?;
        let src_fd = st.src_fd;
        st.on_packet(&hdr, pkt, server_iss, &self.cfg, &mut self.pool, now, sink);
        self.sync_timers(sidx);
        self.reap_if_freed(src_fd, sidx);
        Ok(())
    }

    /// Fires all timers expiring at or before `now`.
    pub fn poll_timers<S: TxSink>(&mut self, now: u64, sink: &mut S) {
        while let Some((sidx, kind)) = self.wheel.pop_expired(now) {
            let Some(st) = self.streams.get_mut(sidx).and_then(Option::as_mut) else {
                continue;
            };
            let src_fd = st.src_fd;
            st.on_timer(kind as u8, &self.cfg, &mut self.pool, now, sink);
            self.sync_timers(sidx);
            self.reap_if_freed(src_fd, sidx);
        }
    }

    /// Earliest armed timer expiration tick.
    #[inline]
    pub fn next_deadline(&self) -> Option<u64> {
        self.wheel.next_deadline()
    }

    /// Number of currently active timers.
    #[inline]
    pub const fn active_timers(&self) -> usize {
        self.wheel.active_count()
    }

    /// Number of live payload slots in the arena pool.
    #[inline]
    pub fn live_pool_slots(&self) -> usize {
        self.pool.live_slots()
    }

    /// Number of live streams in the table.
    #[inline]
    pub const fn live_streams(&self) -> usize {
        self.table.len()
    }
}
