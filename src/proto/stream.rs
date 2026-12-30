//! Complete Sans-IO `SSCP` per-stream state machine (`#![no_std]` compatible).

use crate::prob::{CongestionAlgo, CongestionController, RttSnapshot};

use crate::proto::config::EngineConfig;
use crate::proto::pool::PacketPool;
use crate::proto::recv_asm::RecvAssembler;
use crate::proto::send_win::{AckReleaseSummary, RackAckInfo, SEG_RTO_PROBE, SendWindowSoA};
use crate::proto::wire::{
    SSCP_ACK_PKT_MAX, SSCP_HDR_LEN, SscpFlags, SscpHeader, SscpSackBlock, seq_geq, seq_gt, seq_leq,
    seq_lt,
};

/// Connection state matching C `enum` in `SSCP/sscp.h`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum StreamState {
    /// Closed / uninitialized (or awaiting `recv()` drain if `close_pending == true`).
    #[default]
    Closed = 0,
    /// Client sent `CONNECT`.
    SynSent = 1,
    /// Server received `CONNECT`, sent `CONNECT_ACK`.
    SynRecv = 2,
    /// Connected and transferring data.
    Established = 3,
    /// Active close `FIN|ACK` sent.
    FinWait = 4,
    /// Passive close `FIN|ACK` sent.
    LastAck = 5,
}

/// Output sink receiving serialized packets ready for UDP transmission.
pub trait TxSink {
    /// Attempts to transmit one serialized packet. Returns `true` on acceptance,
    /// `false` on transient backpressure.
    fn send_packet(&mut self, pkt: &[u8]) -> bool;
}

impl<F: FnMut(&[u8]) -> bool> TxSink for F {
    #[inline]
    fn send_packet(&mut self, pkt: &[u8]) -> bool {
        self(pkt)
    }
}

/// Desired timer updates emitted by [`Stream`] for external wheel scheduling.
#[derive(Clone, Copy, Debug, Default)]
pub struct TimerDeadlines {
    /// Retransmit / control timer expiration tick.
    pub retrans: Option<u64>,
    /// Zero-window persist / keepalive timer expiration tick.
    pub persist: Option<u64>,
    /// Predictive pacing timer expiration tick.
    pub pacing: Option<u64>,
    /// Delayed/batched ACK timer expiration tick.
    pub ack: Option<u64>,
    /// RACK / TLP loss detection timer expiration tick.
    pub rack: Option<u64>,
}

const SSCP_ACK_BATCH_MAX: u16 = 2;
const CLOSE_TIMEOUT_S: u64 = 100;
const KEEPALIVE_TIME_S: u64 = 7200;
const KEEPALIVE_INTVL_S: u64 = 75;
const KEEPALIVE_PROBES: u32 = 9;
pub(crate) const MAX_MTU_BUF: usize = 9216;

/// RFC 8985 RACK loss-detection state grouped for disjoint borrows inside [`Stream`].
#[derive(Clone, Copy, Debug, Default)]
struct RackState {
    active: bool,
    reord: bool,
    xmit_ts: u64,
    end_seq: u32,
    rtt: u32,
    fack: u32,
}

impl RackState {
    fn update(
        &mut self,
        info: RackAckInfo,
        timeout_count: u16,
        rtt_base: u32,
        srtt: u32,
        cfg: &EngineConfig,
        now: u64,
    ) {
        if info.check_reord
            && self.active
            && timeout_count == 0
            && info.tx_inflight > 0
            && seq_lt(info.end_seq, self.fack)
        {
            self.reord = true;
        }
        if !self.active || seq_gt(info.end_seq, self.fack) {
            self.fack = info.end_seq;
        }
        if now < info.last_tx_time {
            return;
        }
        let diff = now - info.last_tx_time;
        if diff > cfg.rtt_sample_max() {
            return;
        }
        let mut rtt = diff as u32;
        let min_rtt = if rtt_base != 0 { rtt_base } else { srtt };
        if info.retransmitted && min_rtt > 0 && rtt < min_rtt {
            return;
        }
        if rtt == 0 {
            rtt = 1;
        }
        let sent_after = info.last_tx_time > self.xmit_ts
            || (info.last_tx_time == self.xmit_ts && seq_gt(info.end_seq, self.end_seq));
        if !self.active || sent_after {
            self.xmit_ts = info.last_tx_time;
            self.end_seq = info.end_seq;
            self.rtt = rtt;
            self.active = true;
        }
    }
}

/// Sans-IO `SSCP` stream combining `SendWindowSoA`, `RecvAssembler`, and `CongestionController`.
#[derive(Debug)]
pub struct Stream {
    /// Local stream id (`src_fd`).
    pub src_fd: u32,
    /// Remote stream id (`dst_fd`).
    pub dst_fd: u32,
    /// Connection state.
    pub state: StreamState,
    /// Peer identifier for stateless 0-RTT Cookie derivation.
    pub peer: u32,
    /// Active 0-RTT cookie.
    pub cookie: u32,

    /// First unacknowledged sequence number.
    pub snd_una: u32,
    /// Next sequence number to enqueue.
    pub snd_seq_q: u32,
    /// Highest sequence number transmitted.
    pub snd_nxt: u32,
    /// Peer advertised receive window.
    pub snd_wnd: u32,
    /// Monotonic 1-based DATA packet id counter.
    pub snd_pkt_seq: u32,
    /// Next expected incoming sequence number.
    pub rcv_nxt: u32,
    /// Our advertised receive window.
    pub rcv_wnd: u32,
    /// Initial send sequence number.
    pub iss: u32,
    /// Initial receive sequence number.
    pub irs: u32,

    /// Send memory watermark (bytes).
    pub snd_wmem: u32,
    /// Current unread receive buffer usage (bytes).
    pub sb_cc: u32,
    /// Receive buffer cap (bytes).
    pub sb_hiwat: u32,

    /// Bytes currently in flight.
    pub flight: u32,
    /// Smoothed RTT (ticks).
    pub srtt: u32,
    /// RTT variation (ticks).
    pub rttvar: u32,
    /// Smoothed `|rtt_sample - srtt|` (ticks).
    pub rtt_jitter: u32,
    /// Current retransmission timeout (ticks).
    pub rto: u32,
    /// Running minimum RTT (`rtt_base`, ticks).
    pub rtt_base: u32,
    /// Timestamp when `rtt_base` was recorded.
    pub rtt_base_ts: u64,
    rtt_sample: u32,

    /// Next allowed paced transmit tick.
    pub pacing_next_time: u64,
    pacing_frac_q32: u32,
    pacing_phase_ticks: u32,

    /// Delayed ACK batch counter.
    ack_pending: u16,
    ack_echo_time: u32,
    ack_echo_pkt_id: u32,
    ack_recv_time: u64,

    /// Consecutive RTO count.
    pub timeout_count: u16,
    /// Handshake/FIN retry count.
    pub retry: u8,
    /// Pending close state (`FinWait`/`LastAck` while draining `snd_q`, or `Closed` while draining `rcv_data_q`).
    pub close_pending: Option<StreamState>,
    /// True once `close()` drained all timers and stream should be released after `recv()`.
    pub freed: bool,
    /// Fast recovery active flag.
    pub fr_active: bool,
    recover_seq: u32,
    dup_acks: u8,

    /// RACK state (RFC 8985).
    rack: RackState,
    tlp_sent: bool,
    tlp_pending: bool,

    /// Handshake start timestamp.
    hs_tx_time: u64,
    /// Last activity timestamp.
    last_active: u64,
    idle_failures: u32,

    /// Monotonic delivered segment counter.
    pub delivered_cnt: u32,
    /// Monotonic lost segment counter.
    pub lost_cnt: u32,
    /// Monotonic retransmitted segment counter.
    pub rtx_cnt: u32,

    /// Congestion controller + `16-Byte` `BudgetPacer`.
    pub cc: CongestionController,
    /// Armed per-stream timer deadlines.
    pub timers: TimerDeadlines,
    /// Power-of-two SoA send window.
    pub snd: SendWindowSoA,
    /// 64-slot SIMD out-of-order receive assembler.
    pub rcv: RecvAssembler,
}

impl Stream {
    /// Creates a new stream in [`StreamState::Closed`].
    pub fn new(
        src_fd: u32,
        dst_fd: u32,
        algo: CongestionAlgo,
        cfg: &EngineConfig,
        now: u64,
    ) -> Self {
        Self {
            src_fd,
            dst_fd,
            state: StreamState::Closed,
            peer: 0,
            cookie: 0,
            snd_una: 0,
            snd_seq_q: 0,
            snd_nxt: 0,
            snd_wnd: cfg.send_win_init,
            snd_pkt_seq: 0,
            rcv_nxt: 0,
            rcv_wnd: cfg.recv_win_init,
            iss: 0,
            irs: 0,
            snd_wmem: 0,
            sb_cc: 0,
            sb_hiwat: cfg.recv_limit,
            flight: 0,
            srtt: 0,
            rttvar: 0,
            rtt_jitter: 0,
            rto: cfg.rto_init(),
            rtt_base: 0,
            rtt_base_ts: 0,
            rtt_sample: 0,
            pacing_next_time: now,
            pacing_frac_q32: 0,
            pacing_phase_ticks: 0,
            ack_pending: 0,
            ack_echo_time: 0,
            ack_echo_pkt_id: 0,
            ack_recv_time: 0,
            timeout_count: 0,
            retry: 0,
            close_pending: None,
            freed: false,
            fr_active: false,
            recover_seq: 0,
            dup_acks: 0,
            rack: RackState::default(),
            tlp_sent: false,
            tlp_pending: false,
            hs_tx_time: 0,
            last_active: now,
            idle_failures: 0,
            delivered_cnt: 0,
            lost_cnt: 0,
            rtx_cnt: 0,
            cc: CongestionController::new(algo, cfg.prob_params(), now as u32),
            timers: TimerDeadlines::default(),
            snd: SendWindowSoA::new(),
            rcv: RecvAssembler::new(),
        }
    }

    /// Current congestion window in bytes.
    #[inline]
    pub const fn cwnd(&self) -> u32 {
        self.cc.cwnd()
    }

    /// Returns `true` when stream is closed and all received data has been drained.
    #[inline]
    pub fn is_closed(&self) -> bool {
        self.freed || (self.state == StreamState::Closed && self.rcv.deliv_is_empty())
    }

    /// Switches congestion control algorithm while [`StreamState::Closed`].
    pub fn set_cc(&mut self, algo: CongestionAlgo, cfg: &EngineConfig, now: u64) -> bool {
        if self.state != StreamState::Closed || self.close_pending.is_some() {
            return false;
        }
        self.cc = CongestionController::new(algo, cfg.prob_params(), now as u32);
        true
    }

    /// Releases all pool slots owned by this stream.
    pub fn cleanup<P: PacketPool>(&mut self, pool: &mut P) {
        self.snd.clear(pool);
        self.rcv.clear_all(pool);
        self.timers = TimerDeadlines::default();
        self.freed = true;
    }

    #[inline]
    const fn snap(&self, now: u64) -> RttSnapshot {
        RttSnapshot {
            now32: now as u32,
            srtt: self.srtt,
            rtt_sample: self.rtt_sample,
            rtt_base: self.rtt_base,
            rtt_jitter: self.rtt_jitter,
            flight: self.flight,
        }
    }

    #[inline]
    fn update_rcv_wnd(&mut self) {
        self.rcv_wnd = self.sb_hiwat.saturating_sub(self.sb_cc);
    }

    /// Initiates client handshake (`1-RTT` or `0-RTT` when `cookie != 0` with optional `early_data`).
    pub fn connect<P: PacketPool, S: TxSink>(
        &mut self,
        cookie: u32,
        early_data: &[u8],
        iss: u32,
        cfg: &EngineConfig,
        pool: &mut P,
        now: u64,
        sink: &mut S,
    ) -> bool {
        if self.state != StreamState::Closed || self.close_pending.is_some() {
            return false;
        }
        self.cookie = cookie;
        self.iss = iss;
        self.snd_seq_q = iss;
        self.snd_una = iss;
        self.snd_nxt = iss;
        self.hs_tx_time = now;
        self.last_active = now;

        if !early_data.is_empty() {
            let first_mss = if cookie != 0 {
                cfg.mss().saturating_sub(4)
            } else {
                cfg.mss()
            };
            if !self.enqueue(early_data, first_mss, cfg, pool) {
                return false;
            }
        }
        self.state = StreamState::SynSent;
        self.output_ctrl(cfg, pool, now, sink);
        true
    }

    /// Queues outgoing bytes and attempts immediate paced transmission.
    /// Returns `Ok(bytes_accepted)` or `Err(())` when invalid state / `NOBUF`.
    pub fn send<P: PacketPool, S: TxSink>(
        &mut self,
        data: &[u8],
        cfg: &EngineConfig,
        pool: &mut P,
        now: u64,
        sink: &mut S,
    ) -> Result<usize, ()> {
        if self.state != StreamState::Established || self.close_pending.is_some() {
            return Err(());
        }
        if data.is_empty() {
            return Ok(0);
        }
        if !self.enqueue(data, cfg.mss(), cfg, pool) {
            return Err(());
        }
        self.output_run(cfg, pool, now, sink);
        Ok(data.len())
    }

    /// Reads unread in-order data into `out`, sending a window-update ACK if unblocking zero window.
    pub fn recv<P: PacketPool, S: TxSink>(
        &mut self,
        out: &mut [u8],
        cfg: &EngineConfig,
        pool: &mut P,
        now: u64,
        sink: &mut S,
    ) -> Result<usize, ()> {
        if self.freed {
            return Err(());
        }
        let copied = self.rcv.drain_delivered(out, pool);
        self.sb_cc = self.sb_cc.saturating_sub(copied as u32);
        let old_wnd = self.rcv_wnd;
        self.update_rcv_wnd();
        if self.state == StreamState::Closed && self.close_pending.is_some() {
            if self.rcv.deliv_is_empty() {
                self.cleanup(pool);
            }
            return Ok(copied);
        }
        if old_wnd == 0 && self.rcv_wnd > 0 {
            self.output_ack(None, None, cfg, now, sink);
        }
        Ok(copied)
    }

    /// Initiates graceful FIN close (or immediate close when not established).
    pub fn close<P: PacketPool, S: TxSink>(
        &mut self,
        cfg: &EngineConfig,
        pool: &mut P,
        now: u64,
        sink: &mut S,
    ) {
        match self.state {
            StreamState::Established => {
                if self.close_pending.is_none() {
                    self.start_close(StreamState::FinWait, cfg, pool, now, sink);
                }
            }
            StreamState::Closed | StreamState::SynSent | StreamState::SynRecv => {
                self.state = StreamState::Closed;
                self.cleanup(pool);
            }
            StreamState::FinWait | StreamState::LastAck => {}
        }
    }

    /// Processes a verified incoming SSCP packet (`hdr` already validated by [`SscpHeader::decode_and_verify`]).
    pub fn on_packet<P: PacketPool, S: TxSink>(
        &mut self,
        hdr: &SscpHeader,
        pkt: &[u8],
        server_iss: u32,
        cfg: &EngineConfig,
        pool: &mut P,
        now: u64,
        sink: &mut S,
    ) {
        if self.freed {
            return;
        }
        self.last_active = now;
        self.idle_failures = 0;

        match self.state {
            StreamState::Closed => {
                if self.close_pending.is_none() {
                    self.accept_connect(hdr, pkt, server_iss, cfg, pool, now, sink);
                }
            }
            StreamState::SynSent => {
                self.syn_sent_process(hdr, pkt, cfg, pool, now, sink);
            }
            StreamState::SynRecv => {
                self.syn_recv_process(hdr, pkt, cfg, pool, now, sink);
            }
            StreamState::Established | StreamState::FinWait | StreamState::LastAck => {
                self.est_process(hdr, pkt, cfg, pool, now, sink);
            }
        }
    }

    /// Fires a specific expired timer (`Retrans`, `Persist`, `Pacing`, `Ack`, `Rack`).
    pub fn on_timer<P: PacketPool, S: TxSink>(
        &mut self,
        kind: u8,
        cfg: &EngineConfig,
        pool: &mut P,
        now: u64,
        sink: &mut S,
    ) {
        if self.freed {
            return;
        }
        match kind {
            0 => {
                self.timers.retrans = None;
                self.on_timer_retrans(cfg, pool, now, sink);
            }
            1 => {
                self.timers.persist = None;
                self.on_timer_persist(cfg, pool, now, sink);
            }
            2 => {
                self.output_run(cfg, pool, now, sink);
                self.tlp_arm(cfg, now);
            }
            3 => {
                self.timers.ack = None;
                self.on_timer_ack(cfg, now, sink);
            }
            4 => {
                self.timers.rack = None;
                self.on_timer_rack(cfg, pool, now, sink);
            }
            _ => {}
        }
    }

    /// Fires every armed timer whose deadline is `<= now`.
    pub fn poll_timers<P: PacketPool, S: TxSink>(
        &mut self,
        cfg: &EngineConfig,
        pool: &mut P,
        now: u64,
        sink: &mut S,
    ) {
        let mut fired = true;
        while fired && !self.freed {
            fired = false;
            let checks = [
                (0u8, self.timers.retrans),
                (1u8, self.timers.persist),
                (2u8, self.timers.pacing),
                (3u8, self.timers.ack),
                (4u8, self.timers.rack),
            ];
            for (kind, exp) in checks {
                if let Some(deadline) = exp {
                    if deadline <= now {
                        self.on_timer(kind, cfg, pool, now, sink);
                        fired = true;
                        break;
                    }
                }
            }
        }
    }

    fn enqueue<P: PacketPool>(
        &mut self,
        buf: &[u8],
        first_mss: usize,
        cfg: &EngineConfig,
        pool: &mut P,
    ) -> bool {
        let mss = cfg.mss().min(pool.slot_size());
        if mss == 0
            || first_mss == 0
            || buf.len() > (cfg.send_mem_max.saturating_sub(self.snd_wmem)) as usize
        {
            return false;
        }
        let mut off = 0usize;
        let base_seq = self.snd_seq_q;
        let pushed_start = self.snd.len();
        let saved_pkt_seq = self.snd_pkt_seq;
        let mut added_bytes = 0u32;

        while off < buf.len() {
            let max_frag = if off == 0 { first_mss.min(mss) } else { mss };
            let frag = (buf.len() - off).min(max_frag);
            let Some(handle) = pool.alloc(frag) else {
                self.rollback_enqueue(pushed_start, saved_pkt_seq, pool);
                return false;
            };
            pool.get_mut(handle)[..frag].copy_from_slice(&buf[off..off + frag]);
            let next_id = self.snd_pkt_seq.wrapping_add(1);
            if !self.snd.push(
                base_seq.wrapping_add(off as u32),
                frag as u16,
                next_id,
                handle,
            ) {
                pool.free(handle);
                self.rollback_enqueue(pushed_start, saved_pkt_seq, pool);
                return false;
            }
            self.snd_pkt_seq = next_id;
            added_bytes = added_bytes.saturating_add(frag as u32);
            off += frag;
        }

        self.snd_seq_q = self.snd_seq_q.wrapping_add(added_bytes);
        self.snd_wmem = self.snd_wmem.saturating_add(added_bytes);
        true
    }

    fn rollback_enqueue<P: PacketPool>(
        &mut self,
        target_len: usize,
        saved_pkt_seq: u32,
        pool: &mut P,
    ) {
        self.snd.truncate_tail(target_len, pool);
        self.snd_pkt_seq = saved_pkt_seq;
    }

    fn output_hs<P: PacketPool, S: TxSink>(
        &mut self,
        flags: u16,
        pkt_id: u32,
        early: &[u8],
        _cfg: &EngineConfig,
        _pool: &mut P,
        sink: &mut S,
    ) {
        let total = SSCP_HDR_LEN + 4 + early.len();
        let mut buf = [0u8; MAX_MTU_BUF];
        if total > buf.len() {
            return;
        }
        buf[SSCP_HDR_LEN..SSCP_HDR_LEN + 4].copy_from_slice(&self.cookie.to_be_bytes());
        if !early.is_empty() {
            buf[SSCP_HDR_LEN + 4..total].copy_from_slice(early);
        }
        let hdr = SscpHeader {
            seq: self.iss,
            ack: if flags == SscpFlags::CONNECT {
                0
            } else {
                self.rcv_nxt
            },
            pkt_id,
            fd: self.dst_fd,
            wnd: self.rcv_wnd,
            len: (4 + early.len()) as u16,
            cksum: 0,
            flags,
            time_val: 0,
        };
        hdr.encode_and_checksum(&mut buf[..total]);
        let _ = sink.send_packet(&buf[..total]);
    }

    fn output_fin<S: TxSink>(&self, sink: &mut S) {
        let mut buf = [0u8; SSCP_HDR_LEN];
        let hdr = SscpHeader {
            seq: self.snd_seq_q,
            ack: self.rcv_nxt,
            pkt_id: 0,
            fd: self.dst_fd,
            wnd: self.rcv_wnd,
            len: 0,
            cksum: 0,
            flags: SscpFlags::FIN | SscpFlags::ACK,
            time_val: 0,
        };
        hdr.encode_and_checksum(&mut buf);
        let _ = sink.send_packet(&buf);
    }

    fn output_ping<S: TxSink>(&self, sink: &mut S) {
        let mut buf = [0u8; SSCP_HDR_LEN];
        let hdr = SscpHeader {
            seq: self.snd_nxt,
            ack: self.rcv_nxt,
            pkt_id: 0,
            fd: self.dst_fd,
            wnd: self.rcv_wnd,
            len: 0,
            cksum: 0,
            flags: SscpFlags::PING,
            time_val: 0,
        };
        hdr.encode_and_checksum(&mut buf);
        let _ = sink.send_packet(&buf);
    }

    fn output_ctrl<P: PacketPool, S: TxSink>(
        &mut self,
        cfg: &EngineConfig,
        pool: &mut P,
        now: u64,
        sink: &mut S,
    ) {
        let timeout = (self
            .rto
            .saturating_mul(1u32.checked_shl(u32::from(self.retry)).unwrap_or(u32::MAX)))
        .min(cfg.rto_max());
        self.timers.retrans = Some(now.saturating_add(u64::from(timeout)));

        match self.state {
            StreamState::SynSent => {
                if self.cookie != 0 && self.retry == 0 {
                    if let Some(seg) = self.snd.front() {
                        let mut early_buf = [0u8; MAX_MTU_BUF];
                        let len = usize::from(seg.len);
                        if len > early_buf.len() {
                            return;
                        }
                        early_buf[..len].copy_from_slice(&pool.get(seg.handle)[..len]);
                        self.output_hs(
                            SscpFlags::CONNECT,
                            seg.pkt_id,
                            &early_buf[..len],
                            cfg,
                            pool,
                            sink,
                        );
                        return;
                    }
                }
                self.output_hs(SscpFlags::CONNECT, 0, &[], cfg, pool, sink);
            }
            StreamState::SynRecv => {
                self.output_hs(SscpFlags::CONNECT_ACK, 0, &[], cfg, pool, sink);
            }
            StreamState::FinWait | StreamState::LastAck => {
                self.output_fin(sink);
            }
            _ => {}
        }
    }

    fn output_ack<S: TxSink>(
        &mut self,
        echo_hdr: Option<(u32, u32)>,
        anchor_seq: Option<u32>,
        _cfg: &EngineConfig,
        _now: u64,
        sink: &mut S,
    ) {
        let mut pkt = [0u8; SSCP_ACK_PKT_MAX];
        let (tv, pid) = echo_hdr.unwrap_or((0, 0));
        self.ack_pending = 0;
        self.ack_echo_time = 0;
        self.ack_echo_pkt_id = 0;
        self.ack_recv_time = 0;
        self.timers.ack = None;

        let mut flags = SscpFlags::ACK;
        let mut ext_len = 0usize;
        if let Some(sack) = self.rcv.build_sack(anchor_seq, pid) {
            ext_len = sack.encode(&mut pkt[SSCP_HDR_LEN..]);
            flags |= SscpFlags::SACK;
        }
        let total = SSCP_HDR_LEN + ext_len;
        let hdr = SscpHeader {
            seq: self.snd_nxt,
            ack: self.rcv_nxt,
            pkt_id: if tv != 0 { pid } else { 0 },
            fd: self.dst_fd,
            wnd: self.rcv_wnd,
            len: ext_len as u16,
            cksum: 0,
            flags,
            time_val: tv,
        };
        hdr.encode_and_checksum(&mut pkt[..total]);
        let _ = sink.send_packet(&pkt[..total]);
    }

    fn ack_delay(&self, cfg: &EngineConfig) -> u32 {
        let mut delay = cfg.ack_delay_max();
        if self.srtt > 0 {
            delay = delay.min(self.srtt >> 2);
        }
        delay.max(cfg.tick_scale)
    }

    fn schedule_ack<S: TxSink>(
        &mut self,
        seq: u32,
        pkt_id: u32,
        time_val: u32,
        immediate: bool,
        cfg: &EngineConfig,
        now: u64,
        sink: &mut S,
    ) {
        if time_val != 0 {
            self.ack_echo_time = time_val;
            self.ack_echo_pkt_id = pkt_id;
            self.ack_recv_time = now;
        }
        self.ack_pending = self.ack_pending.saturating_add(1);
        if immediate || self.fr_active || self.ack_pending >= SSCP_ACK_BATCH_MAX {
            let echo = (time_val != 0).then_some((time_val, pkt_id));
            self.output_ack(echo, Some(seq), cfg, now, sink);
            return;
        }
        if self.timers.ack.is_none() {
            self.timers.ack = Some(now.saturating_add(u64::from(self.ack_delay(cfg))));
        }
    }

    fn on_timer_ack<S: TxSink>(&mut self, cfg: &EngineConfig, now: u64, sink: &mut S) {
        if self.state == StreamState::Closed || self.ack_pending == 0 {
            return;
        }
        if self.ack_echo_time != 0 {
            let diff = now.saturating_sub(self.ack_recv_time);
            let hold = diff.min(u64::from(cfg.ack_delay_max())) as u32;
            let tv = self.ack_echo_time.wrapping_add(hold);
            let pid = self.ack_echo_pkt_id;
            self.output_ack(Some((tv, pid)), None, cfg, now, sink);
        } else {
            self.output_ack(None, None, cfg, now, sink);
        }
    }

    fn send_data_seg<P: PacketPool, S: TxSink>(
        &self,
        seg: &crate::proto::send_win::SegView,
        pool: &P,
        now: u64,
        sink: &mut S,
    ) -> bool {
        let len = usize::from(seg.len);
        let total = SSCP_HDR_LEN + len;
        let mut buf = [0u8; MAX_MTU_BUF];
        if total > buf.len() {
            return false;
        }
        let tv = {
            let t = now as u32;
            if t == 0 { 1 } else { t }
        };
        let hdr = SscpHeader {
            seq: seg.seq,
            ack: self.rcv_nxt,
            pkt_id: seg.pkt_id,
            fd: self.dst_fd,
            wnd: self.rcv_wnd,
            len: seg.len,
            cksum: 0,
            flags: SscpFlags::DATA,
            time_val: tv,
        };
        buf[SSCP_HDR_LEN..total].copy_from_slice(&pool.get(seg.handle)[..len]);
        hdr.encode_and_checksum(&mut buf[..total]);
        sink.send_packet(&buf[..total])
    }

    #[inline]
    fn can_send_next(&self) -> bool {
        let Some(rel) = self.snd.tx_next_rel() else {
            return false;
        };
        let Some(seg) = self.snd.get(rel) else {
            return false;
        };
        if self.flight >= self.cwnd() && seg.flags & SEG_RTO_PROBE == 0 {
            return false;
        }
        let end_seq = seg.seq.wrapping_add(u32::from(seg.len));
        !(seq_gt(end_seq, self.snd_nxt) && seg.seq.wrapping_sub(self.snd_una) >= self.snd_wnd)
    }

    #[inline]
    fn pacing_advance(&mut self, interval_q32: u64, packet_id: u32) {
        let ticks = interval_q32 >> 32;
        let initial_timeout = self.timeout_count != 0 && self.delivered_cnt == 0;
        let phase = if (self.fr_active || initial_timeout)
            && self.cc.algo() == CongestionAlgo::Prob
            && u64::from(self.rtt_jitter) < ticks
        {
            let seed = packet_id ^ self.iss ^ self.src_fd.rotate_left(16);
            let mixed = seed.wrapping_mul(0x9E37_79B9);
            let sample = (mixed ^ (mixed >> 16)).wrapping_mul(0x85EB_CA6B);
            (ticks * 3 / 4 * u64::from(sample)) >> 32
        } else {
            0
        };
        let frac = u64::from(self.pacing_frac_q32) + (interval_q32 & 0xFFFF_FFFF);
        let delay = ticks + (frac >> 32) + u64::from(self.pacing_phase_ticks) - phase;
        self.pacing_next_time = self.pacing_next_time.saturating_add(delay);
        self.pacing_phase_ticks = phase as u32;
        self.pacing_frac_q32 = frac as u32;
    }

    fn output_tlp<P: PacketPool, S: TxSink>(
        &mut self,
        cfg: &EngineConfig,
        pool: &P,
        now: u64,
        sink: &mut S,
    ) -> bool {
        if !self.tlp_pending || self.pacing_next_time > now {
            return true;
        }
        let Some(rel) = self.snd.tlp_tail_rel(self.snd_nxt) else {
            self.tlp_pending = false;
            return true;
        };
        let Some(seg) = self.snd.get(rel) else {
            self.tlp_pending = false;
            return true;
        };
        if !self.send_data_seg(&seg, pool, now, sink) {
            return false;
        }
        self.tlp_pending = false;
        self.tlp_sent = true;
        self.snd.mark_tlp_sent(rel, now);
        self.rtx_cnt = self.rtx_cnt.saturating_add(1);
        let (_, interval) = self.cc.pacing_time(
            cfg.prob_params(),
            self.snap(now),
            self.snd_wnd,
            u32::from(seg.len),
            false,
        );
        self.pacing_advance(interval, seg.pkt_id);
        true
    }

    fn output_run<P: PacketPool, S: TxSink>(
        &mut self,
        cfg: &EngineConfig,
        pool: &P,
        now: u64,
        sink: &mut S,
    ) {
        if self.timers.pacing.is_none()
            && self
                .pacing_next_time
                .saturating_add(u64::from(self.pacing_phase_ticks))
                < now
        {
            self.pacing_next_time = now;
            self.pacing_frac_q32 = 0;
            self.pacing_phase_ticks = 0;
            if self.flight == 0 {
                self.cc.on_tx_start();
            }
        }

        if !self.output_tlp(cfg, pool, now, sink) {
            self.timers.pacing = Some(now.saturating_add(u64::from(cfg.tick_scale)));
            return;
        }

        let mut sent_any = false;
        while self.can_send_next() {
            if self.pacing_next_time > now {
                break;
            }
            let Some(rel) = self.snd.tx_next_rel() else {
                break;
            };
            let Some(seg) = self.snd.get(rel) else {
                break;
            };
            if !self.send_data_seg(&seg, pool, now, sink) {
                self.timers.pacing = Some(now.saturating_add(u64::from(cfg.tick_scale)));
                return;
            }
            let frag_len = u32::from(seg.len);
            let end_seq = seg.seq.wrapping_add(frag_len);
            let inflight_after = self.flight.saturating_add(frag_len);
            let (work, interval) = self.cc.pacing_time(
                cfg.prob_params(),
                self.snap(now),
                self.snd_wnd,
                frag_len,
                true,
            );
            let was_sent = self.snd.mark_sent(rel, now, inflight_after, work);
            if was_sent {
                self.rtx_cnt = self.rtx_cnt.saturating_add(1);
                if self.timeout_count == 0 {
                    self.retrans_timer_reset(now);
                }
            }
            if seq_gt(end_seq, self.snd_nxt) {
                self.snd_nxt = end_seq;
            }
            self.pacing_advance(interval, seg.pkt_id);
            self.flight = inflight_after;
            sent_any = true;
        }

        if sent_any {
            self.tlp_sent = false;
            if self.timers.retrans.is_none() && self.snd_una != self.snd_nxt {
                self.timers.retrans = Some(now.saturating_add(u64::from(self.rto)));
            }
        }

        if self.tlp_pending || self.can_send_next() {
            let delay = self.pacing_next_time.saturating_sub(now).max(1);
            self.timers.pacing = Some(now.saturating_add(delay));
        } else {
            self.timers.pacing = None;
        }
    }

    fn retrans_timer_reset(&mut self, now: u64) {
        if self.snd_una == self.snd_nxt {
            self.timers.retrans = None;
        } else {
            self.timers.retrans = Some(now.saturating_add(u64::from(self.rto)));
        }
    }

    fn update_rtt_base(&mut self, cfg: &EngineConfig, now: u64) {
        let rtt = self.rtt_sample;
        if rtt == 0 {
            return;
        }
        if self.rtt_base == 0
            || rtt <= self.rtt_base
            || now.saturating_sub(self.rtt_base_ts) >= cfg.rtt_base_expire()
        {
            self.rtt_base = rtt;
            self.rtt_base_ts = now;
        }
    }

    fn update_rtt(&mut self, cfg: &EngineConfig, now: u64) {
        let sample = self.rtt_sample;
        if self.srtt == 0 {
            self.srtt = sample;
            self.rttvar = (sample >> 1).max(1);
            self.rtt_jitter = 0;
        } else {
            let delta = (sample as i32).wrapping_sub(self.srtt as i32);
            self.srtt = (self.srtt as i32).wrapping_add(delta >> 3).max(1) as u32;
            let abs_d = delta.unsigned_abs() as i32;
            let rv = (self.rttvar as i32)
                .wrapping_add((abs_d - self.rttvar as i32) >> 2)
                .max(1);
            self.rttvar = rv as u32;
            let jit = (self.rtt_jitter as i32)
                .wrapping_add((abs_d - self.rtt_jitter as i32) >> 2)
                .max(0);
            self.rtt_jitter = jit as u32;
        }
        self.cc.on_rtt(cfg.prob_params(), self.snap(now));
        let rto = self.srtt.saturating_add(self.rttvar << 2);
        self.rto = rto.clamp(cfg.rto_min(), cfg.rto_max());
    }

    fn rack_pto(&self, cfg: &EngineConfig) -> u32 {
        let min_rtt = if self.rtt_base != 0 {
            self.rtt_base
        } else {
            self.srtt
        };
        let hi = self.rto.saturating_add(cfg.ack_delay_max());
        if self.srtt == 0 {
            return hi;
        }
        let jit = (self.rttvar << 1).saturating_add(cfg.ack_delay_max());
        let margin = (min_rtt >> 2).max(jit);
        self.srtt.saturating_add(margin).min(hi)
    }

    fn rack_detect_loss(&mut self, cfg: &EngineConfig, now: u64) -> u32 {
        if !self.rack.active || self.snd.is_empty() {
            self.timers.rack = None;
            return 0;
        }
        let min_rtt = if self.rtt_base != 0 {
            self.rtt_base
        } else {
            self.srtt
        };
        let reo_normal = (min_rtt >> 2).max(cfg.tick_scale).min(if self.srtt > 0 {
            self.srtt
        } else {
            u32::MAX
        });
        let jit = (self.rttvar << 1).saturating_add(cfg.ack_delay_max());
        let reo_rtx = (min_rtt >> 2).max(jit).min(self.rto);
        let pto = self.rack_pto(cfg);
        let fast_3dup = (!self.rack.reord).then_some(3u32.saturating_mul(cfg.mss() as u32));

        let (marked, freed_bytes, freed_work, min_rem) = self.snd.rack_detect_loss(
            self.snd_una,
            self.snd_nxt,
            self.rack.fack,
            self.rack.xmit_ts,
            self.rack.end_seq,
            now,
            self.rack.rtt,
            reo_normal,
            reo_rtx,
            pto,
            fast_3dup,
        );
        if marked > 0 {
            self.flight = self.flight.saturating_sub(freed_bytes);
            self.cc.on_pkt_free(freed_work);
            self.lost_cnt = self.lost_cnt.saturating_add(marked);
            self.cc.record_outcomes(0, marked);
        }
        self.timers.rack = (min_rem > 0).then_some(now.saturating_add(u64::from(min_rem)));
        marked
    }

    fn tlp_arm(&mut self, cfg: &EngineConfig, now: u64) {
        if self.state != StreamState::Established
            || self.timers.rack.is_some()
            || self.fr_active
            || self.tlp_sent
            || self.tlp_pending
            || self.timeout_count != 0
            || self.timers.pacing.is_some()
            || self.flight == 0
            || self.srtt == 0
        {
            return;
        }
        let Some(rto_exp) = self.timers.retrans else {
            return;
        };
        let Some(tail_rel) = self.snd.tlp_tail_rel(self.snd_nxt) else {
            return;
        };
        let Some(tail) = self.snd.get(tail_rel) else {
            return;
        };
        let pto = self.rack_pto(cfg).max(10u32.saturating_mul(cfg.tick_scale));
        let expire = tail.last_tx_time.saturating_add(u64::from(pto));
        if expire >= rto_exp {
            return;
        }
        let delay = expire.saturating_sub(now).max(1);
        self.timers.rack = Some(now.saturating_add(delay));
    }

    fn enter_recovery(&mut self, cfg: &EngineConfig, now: u64) {
        if self.fr_active {
            return;
        }
        self.fr_active = true;
        self.recover_seq = self.snd_nxt;
        self.cc.on_loss(cfg.prob_params(), now as u32);
    }

    fn on_timer_rack<P: PacketPool, S: TxSink>(
        &mut self,
        cfg: &EngineConfig,
        pool: &P,
        now: u64,
        sink: &mut S,
    ) {
        if self.state != StreamState::Established || self.snd.is_empty() {
            return;
        }
        if self.rack_detect_loss(cfg, now) > 0 {
            self.enter_recovery(cfg, now);
            self.output_run(cfg, pool, now, sink);
            return;
        }
        if self.timers.rack.is_none()
            && !self.fr_active
            && !self.tlp_sent
            && !self.tlp_pending
            && self.timeout_count == 0
            && self.timers.pacing.is_none()
            && self.flight > 0
        {
            if let Some(tail_rel) = self.snd.tlp_tail_rel(self.snd_nxt) {
                if let Some(tail) = self.snd.get(tail_rel) {
                    let pto = self.rack_pto(cfg).max(10u32.saturating_mul(cfg.tick_scale));
                    let expire = tail.last_tx_time.saturating_add(u64::from(pto));
                    if now < expire {
                        self.tlp_arm(cfg, now);
                    } else {
                        self.tlp_pending = true;
                        self.output_run(cfg, pool, now, sink);
                    }
                }
            }
        }
    }

    fn on_timer_retrans<P: PacketPool, S: TxSink>(
        &mut self,
        cfg: &EngineConfig,
        pool: &mut P,
        now: u64,
        sink: &mut S,
    ) {
        match self.state {
            StreamState::SynSent
            | StreamState::SynRecv
            | StreamState::FinWait
            | StreamState::LastAck => {
                self.retry = self.retry.saturating_add(1);
                if self.retry > cfg.ctrl_retrans_count_max {
                    self.state = StreamState::Closed;
                    self.cleanup(pool);
                    return;
                }
                self.output_ctrl(cfg, pool, now, sink);
            }
            StreamState::Established => {
                self.timers.rack = None;
                self.dup_acks = 0;
                self.fr_active = false;
                self.tlp_sent = false;
                self.tlp_pending = false;
                self.recover_seq = 0;
                self.cc.on_timeout(cfg.prob_params(), now as u32);

                let (marked, freed_bytes, freed_work) =
                    self.snd.mark_rto_ready(self.snd_nxt, now, self.rto);
                if marked > 0 {
                    self.flight = self.flight.saturating_sub(freed_bytes);
                    self.cc.on_pkt_free(freed_work);
                    self.lost_cnt = self.lost_cnt.saturating_add(marked);
                    self.cc.record_outcomes(0, 1);
                }

                self.timeout_count = self.timeout_count.saturating_add(1);
                if self.timeout_count > cfg.retrans_count_max {
                    self.state = StreamState::Closed;
                    self.cleanup(pool);
                    return;
                }
                self.pacing_next_time = now;
                self.pacing_frac_q32 = 0;
                self.pacing_phase_ticks = 0;
                self.rto = self.rto.saturating_mul(2).min(cfg.rto_max());
                self.timers.retrans = Some(now.saturating_add(u64::from(self.rto)));
                self.output_run(cfg, pool, now, sink);
            }
            StreamState::Closed => {}
        }
    }

    fn on_timer_persist<P: PacketPool, S: TxSink>(
        &mut self,
        cfg: &EngineConfig,
        pool: &mut P,
        now: u64,
        sink: &mut S,
    ) {
        let idle_s =
            now.saturating_sub(self.last_active) / (1000 * u64::from(cfg.tick_scale.max(1)));
        if (self.close_pending.is_some()
            || (self.state == StreamState::FinWait && self.timers.retrans.is_none()))
            && idle_s >= CLOSE_TIMEOUT_S
        {
            self.state = StreamState::Closed;
            self.cleanup(pool);
            return;
        }
        let mut need_probe = false;
        if self.snd.is_empty()
            && idle_s >= KEEPALIVE_TIME_S + KEEPALIVE_INTVL_S * u64::from(self.idle_failures)
        {
            need_probe = true;
            self.idle_failures = self.idle_failures.saturating_add(1);
            if self.idle_failures > KEEPALIVE_PROBES {
                self.state = StreamState::Closed;
                self.cleanup(pool);
                return;
            }
        }
        if !self.snd.is_empty()
            && (self.snd_wnd <= 2 * cfg.mtu as u32 || self.cwnd() <= 2 * cfg.mtu as u32)
        {
            need_probe = true;
        }
        if need_probe {
            self.output_ping(sink);
        }
        self.timers.persist = Some(now.saturating_add(u64::from(cfg.persist_interval())));
    }

    fn start_close<P: PacketPool, S: TxSink>(
        &mut self,
        target: StreamState,
        cfg: &EngineConfig,
        pool: &mut P,
        now: u64,
        sink: &mut S,
    ) {
        self.close_pending = Some(target);
        if self.snd.is_empty() {
            self.send_fin(cfg, pool, now, sink);
        }
    }

    fn send_fin<P: PacketPool, S: TxSink>(
        &mut self,
        cfg: &EngineConfig,
        pool: &mut P,
        now: u64,
        sink: &mut S,
    ) {
        if let Some(target) = self.close_pending.take() {
            self.state = target;
            self.snd_nxt = self.snd_nxt.wrapping_add(1);
            self.output_ctrl(cfg, pool, now, sink);
        }
    }

    fn finish_close<P: PacketPool>(&mut self, pool: &mut P) {
        self.state = StreamState::Closed;
        if self.rcv.deliv_is_empty() {
            self.cleanup(pool);
            return;
        }
        self.close_pending = Some(StreamState::Closed);
        self.timers = TimerDeadlines::default();
        self.rcv.clear_ooo(pool);
    }

    fn hs_rtt_sample(&mut self, cfg: &EngineConfig, now: u64) {
        if self.retry != 0 || self.srtt != 0 {
            return;
        }
        let mut sample = 1u32;
        if now > self.hs_tx_time {
            let diff = now - self.hs_tx_time;
            if diff > cfg.rtt_sample_max() {
                return;
            }
            sample = diff as u32;
        }
        self.rtt_sample = sample;
        self.update_rtt_base(cfg, now);
        self.update_rtt(cfg, now);
    }

    fn enter_established(&mut self, hdr: &SscpHeader, cfg: &EngineConfig, now: u64) {
        self.hs_rtt_sample(cfg, now);
        self.timers.retrans = None;
        self.retry = 0;
        self.snd_wnd = hdr.wnd;
        self.state = StreamState::Established;
        self.timers.persist = Some(now.saturating_add(u64::from(cfg.persist_interval())));
    }

    fn accept_connect<P: PacketPool, S: TxSink>(
        &mut self,
        hdr: &SscpHeader,
        pkt: &[u8],
        server_iss: u32,
        cfg: &EngineConfig,
        pool: &mut P,
        now: u64,
        sink: &mut S,
    ) {
        if pkt.len() < SSCP_HDR_LEN + 4 || hdr.flags != SscpFlags::CONNECT {
            return;
        }
        self.irs = hdr.seq;
        self.rcv_nxt = hdr.seq;
        self.snd_wnd = hdr.wnd;
        self.cookie = cfg.cookie_gen(self.peer);
        let client_cookie = u32::from_be_bytes([
            pkt[SSCP_HDR_LEN],
            pkt[SSCP_HDR_LEN + 1],
            pkt[SSCP_HDR_LEN + 2],
            pkt[SSCP_HDR_LEN + 3],
        ]);
        let early = &pkt[SSCP_HDR_LEN + 4..];

        self.iss = server_iss;
        self.snd_seq_q = server_iss;
        self.snd_una = server_iss;
        self.snd_nxt = server_iss;

        // Validate cookie BEFORE accepting early data (matches C short-circuit in sscp_accept_connect).
        if client_cookie != self.cookie {
            self.state = StreamState::SynRecv;
            self.hs_tx_time = now;
            self.output_ctrl(cfg, pool, now, sink);
            return;
        }

        let early_ok = if early.is_empty() {
            true
        } else if early.len() <= self.rcv_wnd as usize {
            if self.rcv.push_delivered(self.irs, hdr.pkt_id, early, pool) {
                self.rcv_nxt = self.rcv_nxt.wrapping_add(early.len() as u32);
                self.sb_cc = self.sb_cc.saturating_add(early.len() as u32);
                self.update_rcv_wnd();
                true
            } else {
                false
            }
        } else {
            false
        };

        if !early_ok {
            self.state = StreamState::SynRecv;
            self.hs_tx_time = now;
            self.output_ctrl(cfg, pool, now, sink);
            return;
        }

        self.state = StreamState::Established;
        self.output_hs(SscpFlags::CONNECT_ACK, 0, &[], cfg, pool, sink);
        self.timers.persist = Some(now.saturating_add(u64::from(cfg.persist_interval())));
    }

    fn syn_sent_process<P: PacketPool, S: TxSink>(
        &mut self,
        hdr: &SscpHeader,
        pkt: &[u8],
        cfg: &EngineConfig,
        pool: &mut P,
        now: u64,
        sink: &mut S,
    ) {
        let mut early_end = self.snd_una;
        if self.cookie != 0 {
            if let Some(seg0) = self.snd.front() {
                early_end = seg0.seq.wrapping_add(u32::from(seg0.len));
            }
        }
        let valid = match hdr.flags {
            SscpFlags::CONNECT_ACK => {
                if pkt.len() != SSCP_HDR_LEN + 4
                    || (hdr.ack != self.snd_una && hdr.ack != early_end)
                {
                    false
                } else {
                    self.cookie = u32::from_be_bytes([
                        pkt[SSCP_HDR_LEN],
                        pkt[SSCP_HDR_LEN + 1],
                        pkt[SSCP_HDR_LEN + 2],
                        pkt[SSCP_HDR_LEN + 3],
                    ]);
                    true
                }
            }
            SscpFlags::DATA => early_end != self.snd_una && hdr.ack == early_end && hdr.pkt_id == 1,
            _ => false,
        };
        if !valid {
            return;
        }

        self.enter_established(hdr, cfg, now);
        self.irs = hdr.seq;
        self.rcv_nxt = hdr.seq;

        if seq_gt(hdr.ack, self.snd_una) {
            self.confirm_ack(hdr.ack, None, None, cfg, pool, now);
            self.snd_una = hdr.ack;
            self.snd_nxt = hdr.ack;
        }

        if !self.snd.is_empty() {
            self.output_run(cfg, pool, now, sink);
        }

        if hdr.flags == SscpFlags::DATA {
            self.process_data(hdr, &pkt[SSCP_HDR_LEN..], cfg, pool, now, sink);
        } else if self.snd.is_empty() {
            self.output_ack(None, None, cfg, now, sink);
        }
    }

    fn syn_recv_process<P: PacketPool, S: TxSink>(
        &mut self,
        hdr: &SscpHeader,
        pkt: &[u8],
        cfg: &EngineConfig,
        pool: &mut P,
        now: u64,
        sink: &mut S,
    ) {
        if hdr.flags == SscpFlags::CONNECT && hdr.seq == self.irs {
            if self.retry == 0 {
                self.retry = 1;
            }
            self.output_ctrl(cfg, pool, now, sink);
            return;
        }
        let expected = SscpFlags::ACK | SscpFlags::DATA;
        if (hdr.flags & expected) == 0 || hdr.ack != self.snd_nxt {
            return;
        }
        self.enter_established(hdr, cfg, now);
        self.snd_una = hdr.ack;
        if (hdr.flags & SscpFlags::DATA) != 0 {
            self.process_data(hdr, &pkt[SSCP_HDR_LEN..], cfg, pool, now, sink);
        } else if (hdr.flags & SscpFlags::FIN) != 0 {
            self.process_fin(hdr, cfg, pool, now, sink);
        }
    }

    fn est_process<P: PacketPool, S: TxSink>(
        &mut self,
        hdr: &SscpHeader,
        pkt: &[u8],
        cfg: &EngineConfig,
        pool: &mut P,
        now: u64,
        sink: &mut S,
    ) {
        match hdr.flags {
            SscpFlags::CONNECT => {
                if hdr.seq == self.irs {
                    self.output_hs(SscpFlags::CONNECT_ACK, 0, &[], cfg, pool, sink);
                }
                return;
            }
            SscpFlags::CONNECT_ACK => {
                if hdr.seq == self.irs {
                    self.output_ack(None, None, cfg, now, sink);
                }
                return;
            }
            _ => {}
        }

        if (hdr.flags & SscpFlags::ACK) != 0 {
            self.est_handle_ack(hdr, &pkt[SSCP_HDR_LEN..], cfg, pool, now, sink);
        }
        if (hdr.flags & SscpFlags::DATA) != 0 {
            self.process_data(hdr, &pkt[SSCP_HDR_LEN..], cfg, pool, now, sink);
            return;
        }
        if (hdr.flags & SscpFlags::PING) != 0 {
            self.output_ack(None, None, cfg, now, sink);
        }
        if (hdr.flags & SscpFlags::FIN) != 0 {
            self.process_fin(hdr, cfg, pool, now, sink);
        }
        if self.state == StreamState::LastAck && self.timers.retrans.is_none() {
            self.finish_close(pool);
        }
    }

    fn confirm_ack<P: PacketPool>(
        &mut self,
        ack: u32,
        sack: Option<&SscpSackBlock>,
        echo: Option<u32>,
        cfg: &EngineConfig,
        pool: &mut P,
        now: u64,
    ) -> (u32, bool) {
        let mut on_rack = |info| {
            self.rack
                .update(info, self.timeout_count, self.rtt_base, self.srtt, cfg, now);
        };
        let id = echo.unwrap_or_default();
        let cumulative = self
            .snd
            .ack_cumulative(ack, id, pool, &mut self.flight, &mut on_rack);
        let (applied, selective) = if let Some(block) = sack {
            self.snd.apply_sack(
                block,
                self.snd_nxt,
                self.snd_pkt_seq,
                id,
                pool,
                &mut self.flight,
                on_rack,
            )
        } else {
            (false, AckReleaseSummary::default())
        };
        let bytes = cumulative
            .delivered_bytes
            .saturating_add(selective.delivered_bytes);
        let segs = cumulative
            .delivered_segs
            .saturating_add(selective.delivered_segs);
        self.cc.on_pkt_free(
            cumulative
                .released_work_q32
                .saturating_add(selective.released_work_q32),
        );
        self.snd_wmem = self.snd_wmem.saturating_sub(bytes);
        self.delivered_cnt = self.delivered_cnt.saturating_add(segs);
        if segs > 0 {
            self.cc.record_outcomes(segs, 0);
        }
        if self.snd.is_empty() {
            self.timers.rack = None;
            self.timers.pacing = None;
            self.rack.active = false;
        }
        let matched = cumulative.matched_flight.or(selective.matched_flight);
        if let Some(flight) = matched.or_else(|| {
            (echo == Some(0) && cumulative.last_clean_flight > 0)
                .then_some(cumulative.last_clean_flight)
        }) {
            self.cc.on_sample(cfg.prob_params(), self.snap(now), flight);
        }
        (bytes, applied)
    }

    fn est_handle_ack<P: PacketPool, S: TxSink>(
        &mut self,
        hdr: &SscpHeader,
        ext: &[u8],
        cfg: &EngineConfig,
        pool: &mut P,
        now: u64,
        sink: &mut S,
    ) {
        if self.state == StreamState::FinWait || self.state == StreamState::LastAck {
            if self.timers.retrans.is_some() && hdr.ack == self.snd_nxt {
                self.timers.retrans = None;
                self.retry = 0;
                self.snd_una = hdr.ack;
            }
            return;
        }

        let mut echo = None;
        let in_window = !seq_lt(hdr.ack, self.snd_una) && !seq_gt(hdr.ack, self.snd_nxt);
        if in_window && self.timeout_count == 0 && hdr.flags().is_pure_ack() && hdr.time_val != 0 {
            let now32 = now as u32;
            let sample = if seq_gt(now32, hdr.time_val) {
                now32.wrapping_sub(hdr.time_val)
            } else {
                1
            };
            if u64::from(sample) <= cfg.rtt_sample_max() {
                self.rtt_sample = sample;
                echo = Some(hdr.pkt_id);
                self.update_rtt_base(cfg, now);
                self.update_rtt(cfg, now);
            }
        }

        if in_window {
            let old_una = self.snd_una;
            self.snd_una = hdr.ack;
            self.snd_wnd = hdr.wnd;

            let sack = if hdr.flags().contains(SscpFlags::SACK) {
                SscpSackBlock::decode(ext)
            } else {
                None
            };
            let (delivered, has_sack) =
                self.confirm_ack(hdr.ack, sack.as_ref(), echo, cfg, pool, now);

            if seq_gt(self.snd_una, old_una) {
                if self.fr_active && seq_geq(hdr.ack, self.recover_seq) {
                    self.fr_active = false;
                    self.recover_seq = 0;
                }
                self.timeout_count = 0;
                self.dup_acks = 0;
                self.tlp_sent = false;
                self.tlp_pending = false;
                self.retrans_timer_reset(now);
            }

            let mut newly_lost = self.rack_detect_loss(cfg, now);
            if self.snd_una == old_una && !has_sack {
                newly_lost = newly_lost.saturating_add(self.dupack_detect_loss());
            }
            if newly_lost > 0 {
                self.enter_recovery(cfg, now);
            }
            if delivered > 0 {
                self.cc.on_ack(
                    cfg.prob_params(),
                    self.snap(now),
                    delivered,
                    self.fr_active,
                    self.timeout_count,
                );
            }
        }

        if !self.snd.is_empty() {
            self.output_run(cfg, pool, now, sink);
            self.tlp_arm(cfg, now);
        } else if self.close_pending.is_some() {
            self.send_fin(cfg, pool, now, sink);
        }
    }

    fn dupack_detect_loss(&mut self) -> u32 {
        if !seq_lt(self.snd_una, self.snd_nxt) {
            return 0;
        }
        self.dup_acks = self.dup_acks.saturating_add(1);
        if self.dup_acks < 3 || self.fr_active {
            return 0;
        }
        self.dup_acks = 0;
        if let Some((b, w)) = self.snd.mark_first_inflight_ready(self.snd_nxt) {
            self.flight = self.flight.saturating_sub(b);
            self.cc.on_pkt_free(w);
            self.lost_cnt = self.lost_cnt.saturating_add(1);
            self.cc.record_outcomes(0, 1);
            return 1;
        }
        0
    }

    fn process_data<P: PacketPool, S: TxSink>(
        &mut self,
        hdr: &SscpHeader,
        payload: &[u8],
        cfg: &EngineConfig,
        pool: &mut P,
        now: u64,
        sink: &mut S,
    ) {
        if payload.is_empty() {
            return;
        }
        let end = hdr.seq.wrapping_add(payload.len() as u32);
        self.rcv.drop_obsolete(self.rcv_nxt, pool);

        if seq_leq(end, self.rcv_nxt) {
            let echo = (hdr.time_val != 0).then_some((hdr.time_val, hdr.pkt_id));
            self.output_ack(echo, Some(hdr.seq), cfg, now, sink);
            return;
        }

        let (eff_seq, eff_payload) = if seq_lt(hdr.seq, self.rcv_nxt) {
            let trim = self.rcv_nxt.wrapping_sub(hdr.seq) as usize;
            if trim >= payload.len() {
                let echo = (hdr.time_val != 0).then_some((hdr.time_val, hdr.pkt_id));
                self.output_ack(echo, Some(hdr.seq), cfg, now, sink);
                return;
            }
            (self.rcv_nxt, &payload[trim..])
        } else {
            (hdr.seq, payload)
        };

        let rel_end = end.wrapping_sub(self.rcv_nxt);
        let next_mem = self
            .sb_cc
            .saturating_add(self.rcv.ooo_bytes())
            .saturating_add(eff_payload.len() as u32);
        if rel_end > self.rcv_wnd || next_mem > cfg.recv_mem_max {
            self.output_ack(None, None, cfg, now, sink);
            return;
        }

        if eff_seq == self.rcv_nxt {
            if !self
                .rcv
                .push_delivered(eff_seq, hdr.pkt_id, eff_payload, pool)
            {
                return;
            }
            self.rcv_nxt = self.rcv_nxt.wrapping_add(eff_payload.len() as u32);
            self.sb_cc = self.sb_cc.saturating_add(eff_payload.len() as u32);
            let (ooo_bytes, mut immediate) = self.rcv.drain_ooo(&mut self.rcv_nxt, pool);
            self.sb_cc = self.sb_cc.saturating_add(ooo_bytes);
            self.update_rcv_wnd();
            if payload.len() < cfg.mss() {
                immediate = true;
            }
            self.schedule_ack(eff_seq, hdr.pkt_id, hdr.time_val, immediate, cfg, now, sink);
            return;
        }

        let (dup, mut new_hole, stored) =
            self.rcv
                .insert_ooo(self.rcv_nxt, eff_seq, hdr.pkt_id, eff_payload, pool);
        if dup {
            let echo = (hdr.time_val != 0).then_some((hdr.time_val, hdr.pkt_id));
            self.output_ack(echo, Some(hdr.seq), cfg, now, sink);
            return;
        }
        if stored {
            if payload.len() < cfg.mss() {
                new_hole = true;
            }
            self.schedule_ack(eff_seq, hdr.pkt_id, hdr.time_val, new_hole, cfg, now, sink);
        }
    }

    fn process_fin<P: PacketPool, S: TxSink>(
        &mut self,
        hdr: &SscpHeader,
        cfg: &EngineConfig,
        pool: &mut P,
        now: u64,
        sink: &mut S,
    ) {
        if hdr.seq != self.rcv_nxt {
            self.output_ack(None, None, cfg, now, sink);
            return;
        }
        self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
        self.output_ack(None, None, cfg, now, sink);
        if self.state == StreamState::Established {
            self.start_close(StreamState::LastAck, cfg, pool, now, sink);
        } else {
            self.state = StreamState::LastAck;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_flight_timeout_breaks_synchronized_retries() {
        let cfg = EngineConfig::WAN_BENCH_DEFAULT;
        let mut first = Stream::new(1, 2, CongestionAlgo::Prob, &cfg, 0);
        let mut second = Stream::new(3, 4, CongestionAlgo::Prob, &cfg, 0);
        for stream in [&mut first, &mut second] {
            stream.timeout_count = 1;
            stream.pacing_advance(10_000 << 32, 1);
        }
        assert_ne!(first.pacing_next_time, second.pacing_next_time);
        first.delivered_cnt = 1;
        first.pacing_advance(10_000 << 32, 2);
        assert_eq!(first.pacing_next_time, 20_000);
    }

    #[test]
    fn recovery_phase_is_bounded_and_repaid_without_clock_drift() {
        let cfg = EngineConfig::WAN_BENCH_DEFAULT;
        for algo in [
            CongestionAlgo::Prob,
            CongestionAlgo::Cubic,
            CongestionAlgo::Aimd,
        ] {
            let mut stream = Stream::new(1, 2, algo, &cfg, 0);
            stream.fr_active = true;
            let mut budget = 0u64;
            let mut shifted = false;
            for packet in 1..=256 {
                let interval = if packet % 4 == 0 { 17 } else { 510 };
                let work = (interval << 32) + (1 << 31);
                budget += work;
                stream.pacing_advance(work, packet);
                let offset = (budget >> 32) - stream.pacing_next_time;
                assert!(offset <= interval * 3 / 4);
                shifted |= offset > 0;
            }
            assert_eq!(shifted, algo == CongestionAlgo::Prob);
            stream.rtt_jitter = 510;
            stream.pacing_advance(510 << 32, 257);
            budget += 510 << 32;
            assert_eq!(stream.pacing_next_time, budget >> 32);
            stream.fr_active = false;
            stream.rtt_jitter = 0;
            stream.pacing_advance(1 << 32, 258);
            assert_eq!(stream.pacing_next_time, (budget >> 32) + 1);
        }
    }
}
