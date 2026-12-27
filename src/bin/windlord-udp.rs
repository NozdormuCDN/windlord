//! CLI binary `windlord-udp`: 100% wire- and CLI-compatible with C `SSCP/test/common/udp_main.c`.

#![forbid(unsafe_code)]
#![allow(clippy::cast_possible_truncation, clippy::cast_precision_loss)]

use std::fs::File;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol, Socket, Type};
use windlord::prob::CongestionAlgo;
use windlord::proto::{Endpoint, EngineConfig, SSCP_HDR_LEN, SscpFlags, SscpHeader, StreamState};
use windlord::tokio::{ImpairmentConfig, spawn_impairment_proxy};

const FNV_INIT: u64 = 14_695_981_039_346_656_037;
const FNV_PRIME: u64 = 1_099_511_628_211;
const SEND_BACKLOG_BYTES: u32 = 4 * 1024 * 1024;

#[inline]
fn byte_at(offset: u64) -> u8 {
    let mut x = (offset / 8).wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^= x >> 31;
    (x >> ((offset % 8) * 8)) as u8
}

#[inline]
fn fnv1a_update(mut hash: u64, buf: &[u8]) -> u64 {
    for &b in buf {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

fn open_udp(
    sender: bool,
    port: u16,
    peer_ip: Ipv4Addr,
    peer_port: u16,
) -> Result<(UdpSocket, Option<SocketAddr>), String> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
        .map_err(|e| format!("socket: {e}"))?;
    let _ = sock.set_recv_buffer_size(4 * 1024 * 1024);
    let _ = sock.set_send_buffer_size(4 * 1024 * 1024);
    let bind_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port));
    sock.bind(&bind_addr.into())
        .map_err(|e| format!("bind {bind_addr}: {e}"))?;
    sock.set_nonblocking(true)
        .map_err(|e| format!("nonblock: {e}"))?;
    let std_sock: UdpSocket = sock.into();
    let peer = sender.then(|| SocketAddr::V4(SocketAddrV4::new(peer_ip, peer_port)));
    Ok((std_sock, peer))
}

struct FlowApp {
    fd: u32,
    sender: bool,
    started: bool,
    established: bool,
    total: u64,
    sent: u64,
    received: u64,
    hash: u64,
    peer_hash: u64,
    reply: Vec<u8>,
    close_requested: bool,
    checksum_sent: bool,
    done: bool,
    file: Option<File>,
    pending: Vec<u8>,
}

impl FlowApp {
    fn new(fd: u32, sender: bool, total: u64, file: Option<File>) -> Self {
        Self {
            fd,
            sender,
            started: sender,
            established: false,
            total,
            sent: 0,
            received: 0,
            hash: FNV_INIT,
            peer_hash: 0,
            reply: Vec::with_capacity(16),
            close_requested: false,
            checksum_sent: false,
            done: false,
            file,
            pending: Vec::new(),
        }
    }
}

fn run_transfer(
    sender: bool,
    peer_ip: Ipv4Addr,
    bytes: u64,
    cc: CongestionAlgo,
    flows: usize,
    seconds: u32,
    mixed: bool,
    file_path: Option<&str>,
    rx_port_base: Option<u16>,
    peer_port_base: Option<u16>,
) -> ExitCode {
    let cfg = EngineConfig::UDP_DEFAULT;
    let start = Instant::now();
    let now_ticks = || start.elapsed().as_micros() as u64;
    let mut ep = Endpoint::new(cfg, 16, 0);

    let mut sockets = Vec::with_capacity(flows);
    let mut peers: Vec<Option<SocketAddr>> = Vec::with_capacity(flows);
    let mut apps = Vec::with_capacity(flows);

    for i in 0..flows {
        let local_port = rx_port_base.unwrap_or(if sender { 5000 } else { 6000 }) + i as u16;
        let dst_port = peer_port_base.unwrap_or(6000) + i as u16;
        let (sock, peer) = match open_udp(sender, local_port, peer_ip, dst_port) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("[windlord-udp] {e}");
                return ExitCode::FAILURE;
            }
        };
        let fd = (i + 1) as u32;
        let flow_cc = if mixed && i == 1 {
            CongestionAlgo::Aimd
        } else {
            cc
        };
        if ep.alloc_stream(fd, fd, flow_cc, 0).is_err() {
            return ExitCode::FAILURE;
        }
        let file = match file_path {
            Some(path) => {
                let res = if sender {
                    File::open(path)
                } else {
                    File::create(path)
                };
                match res {
                    Ok(f) => Some(f),
                    Err(e) => {
                        eprintln!("[windlord-udp] open {path}: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            }
            None => None,
        };
        if sender {
            let mut out = Vec::new();
            let _ = ep.connect(fd, 0, &[], now_ticks(), &mut |p: &[u8]| {
                out.push(p.to_vec());
                true
            });
            if let Some(pa) = peer {
                for p in out {
                    let _ = sock.send_to(&p, pa);
                }
            }
        }
        sockets.push(sock);
        peers.push(peer);
        apps.push(FlowApp::new(fd, sender, bytes, file));
        println!(
            "[{}][WINDLORD] waiting for ESTABLISHED; bytes={bytes}",
            if sender { 'A' } else { 'B' }
        );
    }

    let tps = 1_000_000u64;
    let deadline_ticks = if seconds > 0 {
        u64::from(seconds + 120) * tps
    } else {
        36_000 * tps
    };
    let mut last_report = now_ticks();
    let mut counts = [0u64; 2];
    let mut measured = [0u64; 2];
    let mut measurement = 0u64;
    let mut measuring = false;
    let mut stopping = false;
    let mut stop_sent = false;
    let mut elapsed_ticks = 0u64;

    let mut pkt_buf = [0u8; 2048];
    let mut io_buf = vec![0u8; 65_536];
    let mut tx_pkts: Vec<Vec<u8>> = Vec::with_capacity(64);
    let mss = cfg.mss();

    while now_ticks() < deadline_ticks {
        let now = now_ticks();
        ep.poll_timers(now, &mut |p: &[u8]| {
            tx_pkts.push(p.to_vec());
            true
        });
        for p in tx_pkts.drain(..) {
            if let Some(h) = SscpHeader::decode_unchecked(&p) {
                let idx = (h.fd.saturating_sub(1)) as usize;
                if idx < flows {
                    if let Some(pa) = peers[idx] {
                        let _ = sockets[idx].send_to(&p, pa);
                    }
                }
            }
        }

        for i in 0..flows {
            loop {
                match sockets[i].recv_from(&mut pkt_buf) {
                    Ok((n, src)) => {
                        if peers[i].is_none() {
                            peers[i] = Some(src);
                        }
                        if peers[i] != Some(src) {
                            continue;
                        }
                        if apps[i].started && ep.is_closed(apps[i].fd) {
                            continue;
                        }
                        let pkt = &pkt_buf[..n];
                        let is_conn = n >= SSCP_HDR_LEN
                            && SscpHeader::decode_unchecked(pkt)
                                .is_some_and(|h| (h.flags & SscpFlags::CONNECT) != 0);
                        let now_in = now_ticks();
                        if ep
                            .on_datagram(pkt, now_in, &mut |p: &[u8]| {
                                tx_pkts.push(p.to_vec());
                                true
                            })
                            .is_ok()
                            && is_conn
                        {
                            apps[i].started = true;
                        }
                        if let Some(pa) = peers[i] {
                            for p in tx_pkts.drain(..) {
                                let _ = sockets[i].send_to(&p, pa);
                            }
                        } else {
                            tx_pkts.clear();
                        }
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(e) => {
                        eprintln!("[windlord-udp] recv_from: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            }
        }

        let now = now_ticks();
        if seconds > 0 {
            let mut closed = 0usize;
            for app in &apps {
                if app.started && ep.is_closed(app.fd) {
                    closed += 1;
                }
            }
            if closed > 0 {
                if !stopping {
                    eprintln!("[windlord-udp] premature close");
                    return ExitCode::FAILURE;
                }
                if closed == flows {
                    let elapsed = (elapsed_ticks as f64) / (tps as f64);
                    let a = measured[0] as f64;
                    let b = measured[1] as f64;
                    if a == 0.0 || b == 0.0 || elapsed == 0.0 {
                        return ExitCode::FAILURE;
                    }
                    let jain = (a + b) * (a + b) / (2.0 * (a * a + b * b));
                    println!(
                        "{{\"type\":\"fairness\",\"role\":\"{}\",\"seconds\":{elapsed:.3},\"flow1_bytes\":{},\"flow2_bytes\":{},\"flow1_goodput_mbps\":{:.6},\"flow2_goodput_mbps\":{:.6},\"jain\":{jain:.9},\"status\":\"success\"}}",
                        if sender { 'A' } else { 'B' },
                        measured[0],
                        measured[1],
                        a * 8.0 / elapsed / 1e6,
                        b * 8.0 / elapsed / 1e6
                    );
                    return ExitCode::SUCCESS;
                }
            }

            if !measuring
                && closed == 0
                && ep.state(1) == StreamState::Established
                && ep.state(2) == StreamState::Established
            {
                if measurement == 0 {
                    measurement = now;
                }
                if sender && now.saturating_sub(measurement) >= tps {
                    measurement = now;
                    measuring = true;
                }
            }

            for i in 0..flows {
                let fd = apps[i].fd;
                if ep.state(fd) != StreamState::Established {
                    continue;
                }
                apps[i].established = true;
                if sender {
                    if measuring && !stopping {
                        let backlog = ep
                            .stream(fd)
                            .map_or(u32::MAX, |s| s.snd_seq_q.wrapping_sub(s.snd_nxt));
                        if backlog < SEND_BACKLOG_BYTES {
                            io_buf.fill(fd as u8);
                            if ep
                                .send(fd, &io_buf, now, &mut |p: &[u8]| {
                                    tx_pkts.push(p.to_vec());
                                    true
                                })
                                .is_ok()
                            {
                                counts[i] += io_buf.len() as u64;
                            }
                        }
                    }
                } else {
                    while let Ok(n) = ep.recv(fd, &mut io_buf, now, &mut |p: &[u8]| {
                        tx_pkts.push(p.to_vec());
                        true
                    }) {
                        if n == 0 {
                            break;
                        }
                        counts[i] += n as u64;
                    }
                }
                if let Some(pa) = peers[i] {
                    for p in tx_pkts.drain(..) {
                        let _ = sockets[i].send_to(&p, pa);
                    }
                }
            }

            if !sender && !measuring && (counts[0] > 0 || counts[1] > 0) {
                measurement = now;
                measuring = true;
            }
            if !stopping && measuring {
                let got_stop = if sender {
                    let mut b = [0u8; 1];
                    matches!(
                        ep.recv(1, &mut b, now, &mut |p: &[u8]| {
                            tx_pkts.push(p.to_vec());
                            true
                        }),
                        Ok(1)
                    )
                } else {
                    false
                };
                if let Some(pa) = peers[0] {
                    for p in tx_pkts.drain(..) {
                        let _ = sockets[0].send_to(&p, pa);
                    }
                }
                if got_stop
                    || (!sender && now.saturating_sub(measurement) >= u64::from(seconds) * tps)
                {
                    elapsed_ticks = now.saturating_sub(measurement);
                    measured = counts;
                    stopping = true;
                    if sender {
                        for i in 0..flows {
                            ep.close(apps[i].fd, now, &mut |p: &[u8]| {
                                tx_pkts.push(p.to_vec());
                                true
                            });
                            if let Some(pa) = peers[i] {
                                for p in tx_pkts.drain(..) {
                                    let _ = sockets[i].send_to(&p, pa);
                                }
                            }
                        }
                    }
                }
            }
            if !sender && stopping && !stop_sent {
                if ep
                    .send(1, &[1u8], now, &mut |p: &[u8]| {
                        tx_pkts.push(p.to_vec());
                        true
                    })
                    .is_ok()
                {
                    stop_sent = true;
                }
                if let Some(pa) = peers[0] {
                    for p in tx_pkts.drain(..) {
                        let _ = sockets[0].send_to(&p, pa);
                    }
                }
            }
        } else {
            let app = &mut apps[0];
            if app.started && ep.is_closed(app.fd) {
                app.done = if app.sender {
                    app.close_requested
                        && app.sent == app.total
                        && app.reply.len() == 16
                        && app.hash == app.peer_hash
                } else {
                    app.received == app.total && app.checksum_sent
                };
                if app.done {
                    println!(
                        "[{}][WINDLORD] PASS bytes={} checksum={:016x}",
                        if app.sender { 'A' } else { 'B' },
                        app.total,
                        app.hash
                    );
                    return ExitCode::SUCCESS;
                }
                eprintln!(
                    "[{}][WINDLORD] FAIL sent={} received={} hash={:016x} peer={:016x}",
                    if app.sender { 'A' } else { 'B' },
                    app.sent,
                    app.received,
                    app.hash,
                    app.peer_hash
                );
                return ExitCode::FAILURE;
            }
            if ep.state(app.fd) == StreamState::Established {
                if !app.established {
                    app.established = true;
                    println!(
                        "[{}][WINDLORD] established",
                        if app.sender { 'A' } else { 'B' }
                    );
                }
                if app.sender {
                    while app.sent < app.total {
                        let backlog = ep
                            .stream(app.fd)
                            .map_or(u32::MAX, |s| s.snd_seq_q.wrapping_sub(s.snd_nxt));
                        if backlog >= SEND_BACKLOG_BYTES {
                            break;
                        }
                        if app.pending.is_empty() {
                            if let Some(f) = app.file.as_mut() {
                                let count = (app.total - app.sent).min(65_536) as usize;
                                app.pending.resize(count, 0);
                                if f.read_exact(&mut app.pending).is_err() {
                                    return ExitCode::FAILURE;
                                }
                            } else {
                                let avail = (SEND_BACKLOG_BYTES - backlog) as usize;
                                let max_aligned = (65_536 / mss) * mss;
                                let mut count =
                                    (app.total - app.sent).min(max_aligned as u64) as usize;
                                if count > avail {
                                    count = (avail / mss) * mss;
                                }
                                if count == 0 {
                                    break;
                                }
                                app.pending.clear();
                                app.pending.reserve(count);
                                for k in 0..count {
                                    app.pending.push(byte_at(app.sent + k as u64));
                                }
                            }
                        }
                        let send_res = ep.send(app.fd, &app.pending, now, &mut |p: &[u8]| {
                            tx_pkts.push(p.to_vec());
                            true
                        });
                        if let Some(pa) = peers[0] {
                            for p in tx_pkts.drain(..) {
                                let _ = sockets[0].send_to(&p, pa);
                            }
                        }
                        if send_res.is_ok() {
                            app.hash = fnv1a_update(app.hash, &app.pending);
                            app.sent += app.pending.len() as u64;
                            app.pending.clear();
                        } else {
                            break;
                        }
                    }
                    while let Ok(n) = ep.recv(app.fd, &mut io_buf, now, &mut |p: &[u8]| {
                        tx_pkts.push(p.to_vec());
                        true
                    }) {
                        if n == 0 {
                            break;
                        }
                        app.reply.extend_from_slice(&io_buf[..n]);
                    }
                    if app.reply.len() == 16 && !app.close_requested {
                        let mut b8 = [0u8; 8];
                        let mut h8 = [0u8; 8];
                        b8.copy_from_slice(&app.reply[0..8]);
                        h8.copy_from_slice(&app.reply[8..16]);
                        let peer_bytes = u64::from_le_bytes(b8);
                        app.peer_hash = u64::from_le_bytes(h8);
                        if peer_bytes != app.total
                            || app.peer_hash != app.hash
                            || app.sent != app.total
                        {
                            eprintln!(
                                "[A][WINDLORD] checksum mismatch: peer_bytes={peer_bytes} hash={:016x} peer_hash={:016x}",
                                app.hash, app.peer_hash
                            );
                            return ExitCode::FAILURE;
                        }
                        app.close_requested = true;
                        ep.close(app.fd, now, &mut |p: &[u8]| {
                            tx_pkts.push(p.to_vec());
                            true
                        });
                    }
                } else {
                    while let Ok(n) = ep.recv(app.fd, &mut io_buf, now, &mut |p: &[u8]| {
                        tx_pkts.push(p.to_vec());
                        true
                    }) {
                        if n == 0 {
                            break;
                        }
                        if app.received + (n as u64) > app.total {
                            return ExitCode::FAILURE;
                        }
                        if let Some(f) = app.file.as_mut() {
                            if f.write_all(&io_buf[..n]).is_err() {
                                return ExitCode::FAILURE;
                            }
                        } else {
                            for (k, &b) in io_buf[..n].iter().enumerate() {
                                if b != byte_at(app.received + k as u64) {
                                    eprintln!(
                                        "[B][WINDLORD] byte mismatch at offset {}",
                                        app.received + k as u64
                                    );
                                    return ExitCode::FAILURE;
                                }
                            }
                        }
                        app.hash = fnv1a_update(app.hash, &io_buf[..n]);
                        app.received += n as u64;
                    }
                    if app.received == app.total && !app.checksum_sent {
                        if let Some(f) = app.file.as_mut() {
                            let _ = f.flush();
                        }
                        let mut reply = [0u8; 16];
                        reply[0..8].copy_from_slice(&app.total.to_le_bytes());
                        reply[8..16].copy_from_slice(&app.hash.to_le_bytes());
                        if ep
                            .send(app.fd, &reply, now, &mut |p: &[u8]| {
                                tx_pkts.push(p.to_vec());
                                true
                            })
                            .is_ok()
                        {
                            app.checksum_sent = true;
                        }
                    }
                }
                if let Some(pa) = peers[0] {
                    for p in tx_pkts.drain(..) {
                        let _ = sockets[0].send_to(&p, pa);
                    }
                }
            }
        }

        if now.saturating_sub(last_report) >= tps {
            if seconds > 0 {
                println!(
                    "[{}][WINDLORD] fairness bytes1={} bytes2={}",
                    if sender { 'A' } else { 'B' },
                    counts[0],
                    counts[1]
                );
            } else {
                let st = ep.stream(1);
                println!(
                    "[{}][WINDLORD] progress sent={} received={} cwnd={} flight={}",
                    if sender { 'A' } else { 'B' },
                    apps[0].sent,
                    apps[0].received,
                    st.map_or(0, windlord::proto::Stream::cwnd),
                    st.map_or(0, |s| s.flight)
                );
            }
            last_report = now;
        }
        std::thread::sleep(Duration::from_micros(50));
    }

    eprintln!("[windlord-udp] timeout");
    ExitCode::FAILURE
}

fn run_proxy_cmd(args: &[String]) -> ExitCode {
    if args.len() < 5 {
        eprintln!(
            "usage: windlord-udp proxy <listen_a_port> <listen_b_port> <target_b_port> [rate_mbps] [delay_ms] [loss_prob] [reorder_prob]"
        );
        return ExitCode::from(2);
    }
    let la: u16 = args[2].parse().unwrap_or(0);
    let lb: u16 = args[3].parse().unwrap_or(0);
    let tb: u16 = args[4].parse().unwrap_or(0);
    let cfg = ImpairmentConfig {
        rate_mbps: args.get(5).and_then(|s| s.parse().ok()).unwrap_or(80.0),
        one_way_delay_ms: args.get(6).and_then(|s| s.parse().ok()).unwrap_or(10.0),
        loss_prob: args.get(7).and_then(|s| s.parse().ok()).unwrap_or(0.01),
        reorder_prob: args.get(8).and_then(|s| s.parse().ok()).unwrap_or(0.005),
        reorder_extra_ms: 4.0,
        seed: 0x9E37_79B9_7F4A_7C15,
    };
    let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    else {
        return ExitCode::FAILURE;
    };
    rt.block_on(async move {
        let la_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, la));
        let lb_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, lb));
        let tb_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, tb));
        match spawn_impairment_proxy(la_addr, lb_addr, tb_addr, cfg).await {
            Ok((a, b, h)) => {
                println!("PROXY READY a={a} b={b} target_b={tb_addr}");
                let _ = h.await;
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("proxy err: {e}");
                ExitCode::FAILURE
            }
        }
    })
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("proxy") {
        return run_proxy_cmd(&args);
    }
    if args.len() < 2 || (args[1] != "A" && args[1] != "B") {
        eprintln!(
            "usage: windlord-udp A|B [peer-ip] [bytes|seconds] [aimd|prob|cubic|pacing|prob-prob|prob-aimd] [--file path] [--rx-port N] [--peer-port N]"
        );
        return ExitCode::from(2);
    }

    let sender = args[1] == "A";
    let peer_ip: Ipv4Addr = args
        .get(2)
        .and_then(|s| s.parse().ok())
        .unwrap_or(Ipv4Addr::LOCALHOST);
    let amount: u64 = args
        .get(3)
        .and_then(|s| s.parse().ok())
        .unwrap_or(1_073_741_824);
    let mode = args.get(4).map_or("aimd", String::as_str);

    let (flows, seconds, cc, mixed, bytes) = match mode {
        "prob-prob" => (
            2,
            amount.min(86_400) as u32,
            CongestionAlgo::Prob,
            false,
            amount,
        ),
        "prob-aimd" => (
            2,
            amount.min(86_400) as u32,
            CongestionAlgo::Prob,
            true,
            amount,
        ),
        "prob" => (1, 0, CongestionAlgo::Prob, false, amount),
        "cubic" => (1, 0, CongestionAlgo::Cubic, false, amount),
        "aimd" | "pacing" => (1, 0, CongestionAlgo::Aimd, false, amount),
        _ => {
            eprintln!("unknown mode: {mode}");
            return ExitCode::from(2);
        }
    };

    let mut file_path: Option<String> = None;
    let mut rx_port: Option<u16> = None;
    let mut peer_port: Option<u16> = None;
    let mut i = 5;
    while i < args.len() {
        match args[i].as_str() {
            "--file" if i + 1 < args.len() => {
                file_path = Some(args[i + 1].clone());
                i += 2;
            }
            "--rx-port" if i + 1 < args.len() => {
                rx_port = args[i + 1].parse().ok();
                i += 2;
            }
            "--peer-port" if i + 1 < args.len() => {
                peer_port = args[i + 1].parse().ok();
                i += 2;
            }
            _ => i += 1,
        }
    }

    run_transfer(
        sender,
        peer_ip,
        bytes,
        cc,
        flows,
        seconds,
        mixed,
        file_path.as_deref(),
        rx_port,
        peer_port,
    )
}
