//! 12-case virtual protocol verification suite for `windlord-proto`.

use std::collections::VecDeque;

use windlord::proto::{
    CongestionAlgo, Endpoint, EngineConfig, PacketPool, SSCP_HDR_LEN, SscpFlags, SscpHeader,
    SscpSackBlock, StaticSlab, Stream, StreamState,
};

type TxHook = Box<dyn FnMut(bool, &[u8], u64) -> Option<Vec<(u64, Vec<u8>)>>>;

struct VNet {
    now: u64,
    one_way: u64,
    /// Pending packets: `(deliver_tick, to_b, bytes)`.
    in_flight: VecDeque<(u64, bool, Vec<u8>)>,
    tx_hook: Option<TxHook>,
}

impl VNet {
    fn new(one_way_ticks: u64) -> Self {
        Self {
            now: 1,
            one_way: one_way_ticks,
            in_flight: VecDeque::new(),
            tx_hook: None,
        }
    }

    fn enqueue(&mut self, to_b: bool, pkt: &[u8]) {
        if let Some(hook) = self.tx_hook.as_mut() {
            if let Some(scheduled) = hook(to_b, pkt, self.now) {
                for (delay, bytes) in scheduled {
                    self.in_flight.push_back((self.now + delay, to_b, bytes));
                }
                return;
            }
            return;
        }
        self.in_flight
            .push_back((self.now + self.one_way, to_b, pkt.to_vec()));
    }

    fn step(&mut self, ep: &mut Endpoint, step_ticks: u64) {
        self.now += step_ticks;
        let mut ready = Vec::new();
        let mut keep = VecDeque::new();
        while let Some(item) = self.in_flight.pop_front() {
            if item.0 <= self.now {
                ready.push(item);
            } else {
                keep.push_back(item);
            }
        }
        self.in_flight = keep;
        for (_, to_b, pkt) in ready {
            let mut out = Vec::new();
            let mut sink = |p: &[u8]| {
                out.push(p.to_vec());
                true
            };
            let _ = ep.on_datagram(&pkt, self.now, &mut sink);
            for p in out {
                self.enqueue(!to_b, &p);
            }
        }
        let mut out = Vec::new();
        let mut sink = |p: &[u8]| {
            out.push(p.to_vec());
            true
        };
        ep.poll_timers(self.now, &mut sink);
        for p in out {
            let to_b = SscpHeader::decode_unchecked(&p).is_some_and(|h| h.fd == 2);
            self.enqueue(to_b, &p);
        }
    }
}

fn pattern_bytes(len: usize) -> Vec<u8> {
    (0..len).map(|i| ((i * 31 + 7) ^ (i >> 8)) as u8).collect()
}

fn transfer_pair(
    cfg: EngineConfig,
    cc: CongestionAlgo,
    data: &[u8],
    vnet: &mut VNet,
    max_ticks: u64,
    step_ticks: u64,
) -> (usize, usize, u32) {
    let mut ep = Endpoint::new(cfg, 8, vnet.now);
    ep.alloc_stream(1, 2, cc, vnet.now)
        .unwrap_or_else(|_| panic!("alloc 1"));
    ep.alloc_stream(2, 1, CongestionAlgo::Aimd, vnet.now)
        .unwrap_or_else(|_| panic!("alloc 2"));
    let mut out = Vec::new();
    let _ = ep.connect(1, 0, &[], vnet.now, &mut |p: &[u8]| {
        out.push(p.to_vec());
        true
    });
    for p in out {
        vnet.enqueue(true, &p);
    }

    let mut sent = 0usize;
    let mut recvd = Vec::with_capacity(data.len());
    let mut buf = [0u8; 8192];
    let mut closed = false;
    let start = vnet.now;

    while vnet.now - start < max_ticks {
        vnet.step(&mut ep, step_ticks);
        if ep.state(1) == StreamState::Established && sent < data.len() {
            let chunk = (data.len() - sent).min(16_384);
            let mut tx = Vec::new();
            if ep
                .send(1, &data[sent..sent + chunk], vnet.now, &mut |p: &[u8]| {
                    tx.push(p.to_vec());
                    true
                })
                .is_ok()
            {
                sent += chunk;
            }
            for p in tx {
                vnet.enqueue(true, &p);
            }
        }
        if !ep.is_closed(2) {
            loop {
                let mut tx = Vec::new();
                match ep.recv(2, &mut buf, vnet.now, &mut |p: &[u8]| {
                    tx.push(p.to_vec());
                    true
                }) {
                    Ok(n) if n > 0 => {
                        recvd.extend_from_slice(&buf[..n]);
                        for p in tx {
                            vnet.enqueue(false, &p);
                        }
                    }
                    _ => break,
                }
            }
        }
        if recvd.len() == data.len() && !closed {
            closed = true;
            let mut tx = Vec::new();
            ep.close(1, vnet.now, &mut |p: &[u8]| {
                tx.push(p.to_vec());
                true
            });
            for p in tx {
                vnet.enqueue(true, &p);
            }
        }
        if closed && ep.is_closed(1) && ep.is_closed(2) {
            break;
        }
    }
    assert_eq!(recvd, data, "payload integrity mismatch");
    let rtx = ep.stream(1).map_or(0, |s| s.rtx_cnt);
    (sent, recvd.len(), rtx)
}

#[test]
fn wire_header_and_sack_roundtrip_golden() {
    assert_eq!(SSCP_HDR_LEN, 30);
    let mut pkt = [0u8; SSCP_HDR_LEN + 13];
    pkt[SSCP_HDR_LEN..].copy_from_slice(b"hello-windlor");
    let hdr = SscpHeader {
        seq: 0x0102_0304,
        ack: 0x0506_0708,
        pkt_id: 42,
        fd: 7,
        wnd: 1 << 20,
        len: 13,
        cksum: 0,
        flags: SscpFlags::DATA,
        time_val: 0xDEAD_BEEF,
    };
    hdr.encode_and_checksum(&mut pkt);
    let decoded = SscpHeader::decode_and_verify(&pkt, 1460);
    assert!(decoded.is_some());
    if let Some(d) = decoded {
        assert_eq!(d.seq, hdr.seq);
        assert_eq!(d.ack, hdr.ack);
        assert_eq!(d.pkt_id, hdr.pkt_id);
        assert_eq!(d.fd, hdr.fd);
        assert_eq!(d.wnd, hdr.wnd);
        assert_eq!(d.len, hdr.len);
        assert_eq!(d.flags, hdr.flags);
        assert_eq!(d.time_val, hdr.time_val);
    }

    // Corrupt 1 byte -> verify rejects.
    pkt[SSCP_HDR_LEN + 5] ^= 0x01;
    assert!(SscpHeader::decode_and_verify(&pkt, 1460).is_none());

    // 64-word SACK encode/decode roundtrip.
    let mut words = [0u32; 64];
    words[0] = 0b1010_0101;
    words[31] = 1 << 17;
    words[63] = 1 << 31;
    let block = SscpSackBlock {
        base_id: 1000,
        map_words: 64,
        words,
    };
    let mut ext = [0u8; 6 + 64 * 4];
    let n = block.encode(&mut ext);
    assert_eq!(n, 262);
    let dec = SscpSackBlock::decode(&ext);
    assert!(dec.is_some());
    if let Some(d) = dec {
        assert_eq!(d.base_id, 1000);
        assert_eq!(d.map_words, 64);
        assert_eq!(d.words, words);
        assert_eq!(d.highest_id(5000), Some(1000 + 63 * 32 + 31));
    }
}

#[test]
fn handshake_ack_loss_1_and_2() {
    for drops in [1u32, 2u32] {
        let cfg = EngineConfig::WAN_BENCH_DEFAULT;
        let mut ep = Endpoint::new(cfg, 4, 1);
        ep.alloc_stream(1, 2, CongestionAlgo::Aimd, 1)
            .unwrap_or_else(|_| panic!("alloc"));
        ep.alloc_stream(2, 1, CongestionAlgo::Aimd, 1)
            .unwrap_or_else(|_| panic!("alloc"));
        let mut left = drops;
        let mut vnet = VNet::new(100);
        vnet.tx_hook = Some(Box::new(move |to_b, pkt, _now| {
            if to_b {
                if let Some(h) = SscpHeader::decode_unchecked(pkt) {
                    if h.flags == SscpFlags::ACK && left > 0 {
                        left -= 1;
                        return None;
                    }
                }
            }
            Some(vec![(100, pkt.to_vec())])
        }));
        let mut out = Vec::new();
        let _ = ep.connect(1, 0, &[], 1, &mut |p: &[u8]| {
            out.push(p.to_vec());
            true
        });
        for p in out {
            vnet.enqueue(true, &p);
        }
        for _ in 0..30_000 {
            vnet.step(&mut ep, 10);
            if ep.state(1) == StreamState::Established && ep.state(2) == StreamState::Established {
                break;
            }
        }
        assert_eq!(ep.state(1), StreamState::Established, "drops={drops}");
        assert_eq!(ep.state(2), StreamState::Established, "drops={drops}");
    }
}

#[test]
fn handshake_rescue_with_data() {
    let cfg = EngineConfig::WAN_BENCH_DEFAULT;
    let mut ep = Endpoint::new(cfg, 4, 1);
    ep.alloc_stream(1, 2, CongestionAlgo::Aimd, 1)
        .unwrap_or_else(|_| panic!("alloc"));
    ep.alloc_stream(2, 1, CongestionAlgo::Aimd, 1)
        .unwrap_or_else(|_| panic!("alloc"));
    let mut dropped = false;
    let mut vnet = VNet::new(100);
    vnet.tx_hook = Some(Box::new(move |to_b, pkt, _now| {
        if to_b && !dropped {
            if let Some(h) = SscpHeader::decode_unchecked(pkt) {
                if h.flags == SscpFlags::ACK {
                    dropped = true;
                    return None;
                }
            }
        }
        Some(vec![(100, pkt.to_vec())])
    }));
    let mut out = Vec::new();
    let _ = ep.connect(1, 0, &[], 1, &mut |p: &[u8]| {
        out.push(p.to_vec());
        true
    });
    for p in out {
        vnet.enqueue(true, &p);
    }
    let mut sent = false;
    for _ in 0..2000 {
        vnet.step(&mut ep, 5);
        if ep.state(1) == StreamState::Established && !sent {
            sent = true;
            let mut tx = Vec::new();
            let _ = ep.send(1, b"rescue-payload", vnet.now, &mut |p: &[u8]| {
                tx.push(p.to_vec());
                true
            });
            for p in tx {
                vnet.enqueue(true, &p);
            }
        }
        if ep.state(1) == StreamState::Established && ep.state(2) == StreamState::Established {
            break;
        }
    }
    assert_eq!(ep.state(2), StreamState::Established);
    assert!(
        vnet.now < 800,
        "handshake rescue took too long: {} ticks",
        vnet.now
    );
}

#[test]
fn handshake_0rtt_cookie_early_data_and_wrong_cookie_fallback() {
    let cfg = EngineConfig::WAN_BENCH_DEFAULT;
    let peer = 0x1020_3040u32;
    let run = |cookie: u32, early: &[u8]| -> (u32, u64) {
        let mut ep = Endpoint::new(cfg, 4, 1);
        ep.alloc_stream(1, 2, CongestionAlgo::Aimd, 1)
            .unwrap_or_else(|_| panic!("alloc"));
        ep.alloc_stream(2, 1, CongestionAlgo::Aimd, 1)
            .unwrap_or_else(|_| panic!("alloc"));
        let _ = ep.set_peer(2, peer);
        let mut vnet = VNet::new(500);
        let mut out = Vec::new();
        let _ = ep.connect(1, cookie, early, 1, &mut |p: &[u8]| {
            out.push(p.to_vec());
            true
        });
        for p in out {
            vnet.enqueue(true, &p);
        }
        let mut rx = Vec::new();
        let mut first_rx = 0u64;
        let mut buf = [0u8; 2048];
        for _ in 0..5000 {
            vnet.step(&mut ep, 10);
            if let Ok(n) = ep.recv(2, &mut buf, vnet.now, &mut |p: &[u8]| {
                vnet.enqueue(false, p);
                true
            }) {
                if n > 0 {
                    if first_rx == 0 {
                        first_rx = vnet.now;
                    }
                    rx.extend_from_slice(&buf[..n]);
                }
            }
            if early.is_empty()
                && ep.state(1) == StreamState::Established
                && ep.state(2) == StreamState::Established
            {
                break;
            }
            if !early.is_empty() && rx == early && ep.state(1) == StreamState::Established {
                break;
            }
        }
        assert_eq!(rx, early);
        (ep.get_cookie(1), first_rx)
    };

    let (cookie, _) = run(0, &[]);
    assert_ne!(cookie, 0);
    let early = pattern_bytes(1000);
    let (c2, t_0rtt) = run(cookie, &early);
    assert_eq!(c2, cookie);
    assert!(t_0rtt <= 650, "0-RTT took too long: {t_0rtt} ticks");

    let (c3, t_fallback) = run(cookie ^ 1, &early);
    assert_eq!(c3, cookie);
    assert!(
        t_fallback >= 1400,
        "wrong cookie should take >= 1.5 RTT: {t_fallback} ticks"
    );
}

#[test]
fn recovery_burst6_drops() {
    let cfg = EngineConfig::WAN_BENCH_DEFAULT;
    let data = pattern_bytes(200_000);
    let mut tx_pkts = 0u32;
    let mut dropped = Vec::<u32>::new();
    let mut vnet = VNet::new(100);
    vnet.tx_hook = Some(Box::new(move |to_b, pkt, _now| {
        if to_b {
            if let Some(h) = SscpHeader::decode_unchecked(pkt) {
                if h.flags == SscpFlags::DATA {
                    if dropped.contains(&h.seq) {
                        return Some(vec![(100, pkt.to_vec())]);
                    }
                    tx_pkts += 1;
                    if tx_pkts >= 15 && dropped.len() < 6 {
                        dropped.push(h.seq);
                        return None;
                    }
                }
            }
        }
        Some(vec![(100, pkt.to_vec())])
    }));
    let (_s, r, _rtx) = transfer_pair(cfg, CongestionAlgo::Prob, &data, &mut vnet, 150_000, 10);
    assert_eq!(r, data.len());
}

#[test]
fn recovery_rexmit_drop_via_rto() {
    let cfg = EngineConfig::WAN_BENCH_DEFAULT;
    let data = pattern_bytes(120_000);
    let mut tx_pkts = 0u32;
    let mut target_seq = None;
    let mut drops = 0u32;
    let mut vnet = VNet::new(100);
    vnet.tx_hook = Some(Box::new(move |to_b, pkt, _now| {
        if to_b {
            if let Some(h) = SscpHeader::decode_unchecked(pkt) {
                if h.flags == SscpFlags::DATA {
                    tx_pkts += 1;
                    if target_seq.is_none() && tx_pkts == 12 {
                        target_seq = Some(h.seq);
                        drops += 1;
                        return None;
                    }
                    if target_seq == Some(h.seq) && drops < 2 {
                        drops += 1;
                        return None;
                    }
                }
            }
        }
        Some(vec![(100, pkt.to_vec())])
    }));
    let (_s, r, _rtx) = transfer_pair(cfg, CongestionAlgo::Aimd, &data, &mut vnet, 200_000, 10);
    assert_eq!(r, data.len());
}

#[test]
fn recovery_multi_hole_sack() {
    let cfg = EngineConfig::WAN_BENCH_DEFAULT;
    let data = pattern_bytes(400_000);
    let targets = [20u32, 35, 55, 80, 110, 145, 180, 215];
    let mut tx_pkts = 0u32;
    let mut dropped = Vec::<u32>::new();
    let mut vnet = VNet::new(100);
    vnet.tx_hook = Some(Box::new(move |to_b, pkt, _now| {
        if to_b {
            if let Some(h) = SscpHeader::decode_unchecked(pkt) {
                if h.flags == SscpFlags::DATA {
                    if dropped.contains(&h.seq) {
                        return Some(vec![(100, pkt.to_vec())]);
                    }
                    tx_pkts += 1;
                    if dropped.len() < targets.len() && tx_pkts == targets[dropped.len()] {
                        dropped.push(h.seq);
                        return None;
                    }
                }
            }
        }
        Some(vec![(100, pkt.to_vec())])
    }));
    let (_s, r, _rtx) = transfer_pair(cfg, CongestionAlgo::Prob, &data, &mut vnet, 250_000, 10);
    assert_eq!(r, data.len());
}

#[test]
fn recovery_tlp_tail_loss() {
    let cfg = EngineConfig::WAN_BENCH_DEFAULT;
    let data = pattern_bytes(4 * cfg.mss());
    let mut tx_pkts = 0u32;
    let mut dropped = false;
    let mut vnet = VNet::new(100);
    vnet.tx_hook = Some(Box::new(move |to_b, pkt, _now| {
        if to_b {
            if let Some(h) = SscpHeader::decode_unchecked(pkt) {
                if h.flags == SscpFlags::DATA {
                    tx_pkts += 1;
                    if !dropped && tx_pkts == 4 {
                        dropped = true;
                        return None;
                    }
                }
            }
        }
        Some(vec![(100, pkt.to_vec())])
    }));
    let (_s, r, _rtx) = transfer_pair(cfg, CongestionAlgo::Aimd, &data, &mut vnet, 30_000, 10);
    assert_eq!(r, data.len());
}

#[test]
fn recovery_reordering_no_spurious_rtx() {
    let cfg = EngineConfig::WAN_BENCH_DEFAULT;
    let data = pattern_bytes(100_000);
    let mut tx_pkts = 0u32;
    let mut delayed = false;
    let mut vnet = VNet::new(100);
    vnet.tx_hook = Some(Box::new(move |to_b, pkt, _now| {
        if to_b && !delayed {
            if let Some(h) = SscpHeader::decode_unchecked(pkt) {
                if h.flags == SscpFlags::DATA {
                    tx_pkts += 1;
                    if tx_pkts == 10 {
                        delayed = true;
                        return Some(vec![(140, pkt.to_vec())]);
                    }
                }
            }
        }
        Some(vec![(100, pkt.to_vec())])
    }));
    let (_s, r, rtx) = transfer_pair(cfg, CongestionAlgo::Prob, &data, &mut vnet, 80_000, 10);
    assert_eq!(r, data.len());
    assert_eq!(rtx, 0, "transient reordering triggered spurious retransmit");
}

#[test]
fn zero_window_persist_and_resume() {
    let mut cfg = EngineConfig::WAN_BENCH_DEFAULT;
    cfg.recv_limit = 8192;
    cfg.recv_win_init = cfg.recv_limit;
    cfg.send_mem_max = 32_768;
    let data = pattern_bytes(32_768);
    let mut ep = Endpoint::new(cfg, 4, 1);
    ep.alloc_stream(1, 2, CongestionAlgo::Aimd, 1)
        .unwrap_or_else(|_| panic!("alloc"));
    ep.alloc_stream(2, 1, CongestionAlgo::Aimd, 1)
        .unwrap_or_else(|_| panic!("alloc"));
    let mut vnet = VNet::new(100);
    let mut out = Vec::new();
    let _ = ep.connect(1, 0, &[], 1, &mut |p: &[u8]| {
        out.push(p.to_vec());
        true
    });
    for p in out {
        vnet.enqueue(true, &p);
    }
    let mut sent = false;
    let mut queued = false;
    let mut recvd = Vec::new();
    let mut buf = [0u8; 4096];
    for step in 0..8000u64 {
        vnet.step(&mut ep, 10);
        if ep.state(1) == StreamState::Established && !sent {
            sent = true;
            let mut tx = Vec::new();
            let _ = ep.send(1, &data[..8192], vnet.now, &mut |p: &[u8]| {
                tx.push(p.to_vec());
                true
            });
            for p in tx {
                vnet.enqueue(true, &p);
            }
        }
        if !queued && ep.stream(1).is_some_and(|s| s.snd_wnd == 0) {
            let mut blocked = |_: &[u8]| panic!("new data crossed a closed window");
            assert_eq!(
                ep.send(1, &data[8192..], vnet.now, &mut blocked),
                Ok(data.len() - 8192)
            );
            assert!(ep.send(1, &data, vnet.now, &mut blocked).is_err());
            queued = true;
        }
        if step >= 500 {
            let mut tx = Vec::new();
            while let Ok(n) = ep.recv(2, &mut buf, vnet.now, &mut |p: &[u8]| {
                tx.push(p.to_vec());
                true
            }) {
                if n == 0 {
                    break;
                }
                recvd.extend_from_slice(&buf[..n]);
            }
            for p in tx {
                vnet.enqueue(false, &p);
            }
        }
        if recvd.len() == data.len() {
            break;
        }
    }
    assert!(queued);
    assert_eq!(recvd, data);
}

#[test]
fn close_fin_bidirectional_and_slow_reader() {
    let cfg = EngineConfig::WAN_BENCH_DEFAULT;
    let data = pattern_bytes(65_536);
    let mut ep = Endpoint::new(cfg, 4, 1);
    ep.alloc_stream(1, 2, CongestionAlgo::Aimd, 1)
        .unwrap_or_else(|_| panic!("alloc"));
    ep.alloc_stream(2, 1, CongestionAlgo::Aimd, 1)
        .unwrap_or_else(|_| panic!("alloc"));
    let mut vnet = VNet::new(100);
    let mut out = Vec::new();
    let _ = ep.connect(1, 0, &[], 1, &mut |p: &[u8]| {
        out.push(p.to_vec());
        true
    });
    for p in out {
        vnet.enqueue(true, &p);
    }
    let mut sent = false;
    for _ in 0..20_000 {
        vnet.step(&mut ep, 10);
        if ep.state(1) == StreamState::Established && !sent {
            sent = true;
            let mut tx = Vec::new();
            let _ = ep.send(1, &data, vnet.now, &mut |p: &[u8]| {
                tx.push(p.to_vec());
                true
            });
            ep.close(1, vnet.now, &mut |p: &[u8]| {
                tx.push(p.to_vec());
                true
            });
            for p in tx {
                vnet.enqueue(true, &p);
            }
        }
        if sent && ep.is_closed(1) {
            break;
        }
    }
    assert!(
        ep.is_closed(1),
        "sender should finish close even before reader drains"
    );
    for _ in 0..100 {
        vnet.step(&mut ep, 10);
    }
    assert!(!ep.is_closed(2), "slow reader must keep unread data alive");

    let mut recvd = Vec::new();
    let mut buf = [0u8; 4096];
    while let Ok(n) = ep.recv(2, &mut buf, vnet.now, &mut |_: &[u8]| true) {
        if n == 0 {
            break;
        }
        recvd.extend_from_slice(&buf[..n]);
    }
    assert_eq!(recvd, data);
    assert!(ep.is_closed(2));
}

#[test]
fn nostd_static_slab_16kib_reliable_transfer() {
    // 12 * 1280 = 15,360 Bytes <= 16 KiB fixed static SRAM budget (zero heap alloc!).
    let cfg = EngineConfig::EMBEDDED_DEFAULT;
    let mut pool_a = StaticSlab::<12, 1280>::new();
    let mut pool_b = StaticSlab::<12, 1280>::new();
    assert!(pool_a.storage_bytes() <= 16 * 1024);

    let mut sa = Stream::new(1, 2, CongestionAlgo::Prob, &cfg, 1);
    let mut sb = Stream::new(2, 1, CongestionAlgo::Aimd, &cfg, 1);
    let mut q_ab = VecDeque::<Vec<u8>>::new();
    let mut q_ba = VecDeque::<Vec<u8>>::new();

    let _ = sa.connect(0, &[], 0x1111, &cfg, &mut pool_a, 1, &mut |p: &[u8]| {
        q_ab.push_back(p.to_vec());
        true
    });

    let payload = pattern_bytes(32 * 1024);
    let mut sent = 0usize;
    let mut recvd = Vec::new();
    let mut rbuf = [0u8; 2048];
    let mut drop_ctr = 0u32;

    for tick in (100..5_000_000u64).step_by(100) {
        while let Some(pkt) = q_ab.pop_front() {
            if let Some(h) = SscpHeader::decode_and_verify(&pkt, cfg.mtu) {
                if h.flags == SscpFlags::DATA {
                    drop_ctr += 1;
                    if drop_ctr.is_multiple_of(20) {
                        continue; // 5% loss
                    }
                }
                sb.on_packet(
                    &h,
                    &pkt,
                    0x2222,
                    &cfg,
                    &mut pool_b,
                    tick,
                    &mut |p: &[u8]| {
                        q_ba.push_back(p.to_vec());
                        true
                    },
                );
            }
        }
        while let Some(pkt) = q_ba.pop_front() {
            if let Some(h) = SscpHeader::decode_and_verify(&pkt, cfg.mtu) {
                sa.on_packet(
                    &h,
                    &pkt,
                    0x1111,
                    &cfg,
                    &mut pool_a,
                    tick,
                    &mut |p: &[u8]| {
                        q_ab.push_back(p.to_vec());
                        true
                    },
                );
            }
        }
        sa.poll_timers(&cfg, &mut pool_a, tick, &mut |p: &[u8]| {
            q_ab.push_back(p.to_vec());
            true
        });
        sb.poll_timers(&cfg, &mut pool_b, tick, &mut |p: &[u8]| {
            q_ba.push_back(p.to_vec());
            true
        });
        if sa.state == StreamState::Established && sent < payload.len() && pool_a.live_slots() < 6 {
            let chunk = (payload.len() - sent).min(cfg.mss());
            if sa
                .send(
                    &payload[sent..sent + chunk],
                    &cfg,
                    &mut pool_a,
                    tick,
                    &mut |p: &[u8]| {
                        q_ab.push_back(p.to_vec());
                        true
                    },
                )
                .is_ok()
            {
                sent += chunk;
            }
        }
        while let Ok(n) = sb.recv(&mut rbuf, &cfg, &mut pool_b, tick, &mut |p: &[u8]| {
            q_ba.push_back(p.to_vec());
            true
        }) {
            if n == 0 {
                break;
            }
            recvd.extend_from_slice(&rbuf[..n]);
        }
        if recvd.len() == payload.len() {
            break;
        }
    }
    assert_eq!(recvd, payload);
    sa.cleanup(&mut pool_a);
    sb.cleanup(&mut pool_b);
    assert_eq!(pool_a.live_slots(), 0);
    assert_eq!(pool_b.live_slots(), 0);
}

#[test]
fn rto_retransmits_only_the_head_over_a_reduced_window() -> Result<(), windlord::proto::ProtoError>
{
    let cfg = EngineConfig::UDP_DEFAULT;
    let mss = cfg.mss();
    for cc in [CongestionAlgo::Aimd, CongestionAlgo::Cubic] {
        let mut ep = Endpoint::new(cfg, 2, 0);
        ep.alloc_stream(1, 2, cc, 0)?;
        ep.alloc_stream(2, 1, cc, 0)?;
        let mut net = VNet::new(25_000);
        ep.connect(1, 0, &[], net.now, &mut |p: &[u8]| {
            net.enqueue(true, p);
            true
        })?;
        for _ in 0..3 {
            net.step(&mut ep, 25_000);
        }
        let mut drop_data = |_: &[u8]| true;
        ep.send(1, &vec![0; 4 * mss], net.now, &mut drop_data)?;
        let deadline = ep
            .stream(1)
            .and_then(|st| st.timers.retrans)
            .unwrap_or_default();
        let second = u64::midpoint(net.now, deadline);
        for t in (net.now..deadline).step_by(100) {
            if t == second {
                ep.send(1, &vec![0; 10 * mss], t, &mut drop_data)?;
            }
            ep.poll_timers(t, &mut drop_data);
        }
        let before = ep
            .stream(1)
            .ok_or(windlord::proto::ProtoError::UnknownStream)?;
        assert_eq!(before.flight, before.cwnd());
        let head = before.snd_una;
        let mut tx = Vec::new();
        ep.poll_timers(deadline, &mut |p: &[u8]| {
            if let Some(h) = SscpHeader::decode_unchecked(p)
                && h.flags == SscpFlags::DATA
            {
                tx.push(h.seq);
            }
            true
        });
        assert_eq!(tx, [head]);
        assert!(ep.stream(1).is_some_and(|s| s.flight > s.cwnd()));
    }
    Ok(())
}
