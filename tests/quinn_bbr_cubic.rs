//! Head-to-head deterministic end-to-end `quinn-proto` simulation comparing
//! `H3CongestionAlgo::Prob` against `quinn-proto`'s built-in `Bbr` and `Cubic`.

use std::any::Any;
use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::BytesMut;
use quinn_proto::crypto::{
    AeadKey, ClientConfig as CryptoClientConfig, CryptoError, ExportKeyingMaterialError,
    HandshakeTokenKey, HeaderKey, HmacKey, KeyPair, Keys, PacketKey,
    ServerConfig as CryptoServerConfig, Session, UnsupportedVersion,
};
use quinn_proto::transport_parameters::TransportParameters;
use quinn_proto::{
    ClientConfig, Connection, ConnectionId, DatagramEvent, Endpoint, EndpointConfig, Event,
    ServerConfig, Side, Transmit, TransportConfig, TransportError, TransportErrorCode, VarInt,
};
use windlord::quinn::{H3CongestionAlgo, H3TransportOptions, build_controller_factory};

struct NoopPacketKey;
impl PacketKey for NoopPacketKey {
    fn encrypt(&self, _packet: u64, _buf: &mut [u8], _header_len: usize) {}
    fn decrypt(
        &self,
        _packet: u64,
        _header: &[u8],
        _payload: &mut BytesMut,
    ) -> Result<(), CryptoError> {
        Ok(())
    }
    fn tag_len(&self) -> usize {
        0
    }
    fn confidentiality_limit(&self) -> u64 {
        u64::MAX
    }
    fn integrity_limit(&self) -> u64 {
        u64::MAX
    }
}

struct NoopHeaderKey;
impl HeaderKey for NoopHeaderKey {
    fn decrypt(&self, _pn_offset: usize, _packet: &mut [u8]) {}
    fn encrypt(&self, _pn_offset: usize, _packet: &mut [u8]) {}
    fn sample_size(&self) -> usize {
        16
    }
}

fn noop_keys() -> Keys {
    Keys {
        header: KeyPair {
            local: Box::new(NoopHeaderKey),
            remote: Box::new(NoopHeaderKey),
        },
        packet: KeyPair {
            local: Box::new(NoopPacketKey),
            remote: Box::new(NoopPacketKey),
        },
    }
}

struct NoopHmacKey;
impl HmacKey for NoopHmacKey {
    fn sign(&self, _data: &[u8], signature_out: &mut [u8]) {
        signature_out.fill(0xA5);
    }
    fn signature_len(&self) -> usize {
        32
    }
    fn verify(&self, _data: &[u8], _signature: &[u8]) -> Result<(), CryptoError> {
        Ok(())
    }
}

struct NoopAeadKey;
impl AeadKey for NoopAeadKey {
    fn seal(&self, _data: &mut Vec<u8>, _additional_data: &[u8]) -> Result<(), CryptoError> {
        Ok(())
    }
    fn open<'a>(
        &self,
        data: &'a mut [u8],
        _additional_data: &[u8],
    ) -> Result<&'a mut [u8], CryptoError> {
        Ok(data)
    }
}

struct NoopTokenKey;
impl HandshakeTokenKey for NoopTokenKey {
    fn aead_from_hkdf(&self, _random_bytes: &[u8]) -> Box<dyn AeadKey> {
        Box::new(NoopAeadKey)
    }
}

struct NoopSession {
    side: Side,
    params_bytes: Vec<u8>,
    peer_params: Option<TransportParameters>,
    got_initial: bool,
    stage: u8,
    handshaking: bool,
    reported_data: bool,
}

impl NoopSession {
    fn new(side: Side, params: &TransportParameters) -> Self {
        let mut params_bytes = Vec::new();
        params.write(&mut params_bytes);
        Self {
            side,
            params_bytes,
            peer_params: None,
            got_initial: false,
            stage: 0,
            handshaking: true,
            reported_data: false,
        }
    }
}

impl Session for NoopSession {
    fn initial_keys(&self, _dst_cid: &ConnectionId, _side: Side) -> Keys {
        noop_keys()
    }
    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        self.reported_data.then(|| Box::new(()) as Box<dyn Any>)
    }
    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        None
    }
    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        None
    }
    fn early_data_accepted(&self) -> Option<bool> {
        None
    }
    fn is_handshaking(&self) -> bool {
        self.handshaking
    }
    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, TransportError> {
        if buf.is_empty() {
            return Ok(false);
        }
        match self.side {
            Side::Server => {
                if self.peer_params.is_none() {
                    let mut cursor = buf;
                    let tp =
                        TransportParameters::read(Side::Server, &mut cursor).map_err(|_| {
                            TransportError {
                                code: TransportErrorCode::TRANSPORT_PARAMETER_ERROR,
                                frame: None,
                                reason: "bad client params".into(),
                            }
                        })?;
                    self.peer_params = Some(tp);
                    self.got_initial = true;
                    self.reported_data = true;
                    return Ok(true);
                }
                if buf == [0x03] {
                    self.handshaking = false;
                }
                Ok(false)
            }
            Side::Client => {
                if !self.got_initial && buf == [0x02] {
                    self.got_initial = true;
                    return Ok(false);
                }
                if self.peer_params.is_none() {
                    let mut cursor = buf;
                    let tp =
                        TransportParameters::read(Side::Client, &mut cursor).map_err(|_| {
                            TransportError {
                                code: TransportErrorCode::TRANSPORT_PARAMETER_ERROR,
                                frame: None,
                                reason: "bad server params".into(),
                            }
                        })?;
                    self.peer_params = Some(tp);
                    self.reported_data = true;
                    return Ok(true);
                }
                Ok(false)
            }
        }
    }
    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        Ok(self.peer_params)
    }
    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        match (self.side, self.stage) {
            // Client Initial: send client TransportParameters in Initial space.
            (Side::Client, 0) => {
                self.stage = 1;
                buf.extend_from_slice(&self.params_bytes);
                None
            }
            // Client received Server Initial [0x02]: upgrade Initial -> Handshake.
            (Side::Client, 1) if self.got_initial => {
                self.stage = 2;
                Some(noop_keys())
            }
            // Client received Server Handshake params: send Finished [0x03] in Handshake space & upgrade -> Data.
            (Side::Client, 2) if self.peer_params.is_some() => {
                self.stage = 3;
                self.handshaking = false;
                buf.push(0x03);
                Some(noop_keys())
            }
            // Server received Client Initial params: send ServerHello [0x02] in Initial & upgrade -> Handshake.
            (Side::Server, 0) if self.got_initial => {
                self.stage = 1;
                buf.push(0x02);
                Some(noop_keys())
            }
            // Server Handshake space: send server TransportParameters in Handshake & upgrade -> Data.
            (Side::Server, 1) => {
                self.stage = 2;
                buf.extend_from_slice(&self.params_bytes);
                Some(noop_keys())
            }
            _ => None,
        }
    }
    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        Some(KeyPair {
            local: Box::new(NoopPacketKey),
            remote: Box::new(NoopPacketKey),
        })
    }
    fn is_valid_retry(&self, _orig: &ConnectionId, _hdr: &[u8], _payload: &[u8]) -> bool {
        true
    }
    fn export_keying_material(
        &self,
        output: &mut [u8],
        _label: &[u8],
        _context: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        output.fill(0);
        Ok(())
    }
}

struct NoopClientCrypto;
impl CryptoClientConfig for NoopClientCrypto {
    fn start_session(
        self: Arc<Self>,
        _version: u32,
        _server_name: &str,
        params: &TransportParameters,
    ) -> Result<Box<dyn Session>, quinn_proto::ConnectError> {
        Ok(Box::new(NoopSession::new(Side::Client, params)))
    }
}

struct NoopServerCrypto;
impl CryptoServerConfig for NoopServerCrypto {
    fn initial_keys(
        &self,
        _version: u32,
        _dst_cid: &ConnectionId,
    ) -> Result<Keys, UnsupportedVersion> {
        Ok(noop_keys())
    }
    fn retry_tag(&self, _version: u32, _orig: &ConnectionId, _packet: &[u8]) -> [u8; 16] {
        [0; 16]
    }
    fn start_session(
        self: Arc<Self>,
        _version: u32,
        params: &TransportParameters,
    ) -> Box<dyn Session> {
        Box::new(NoopSession::new(Side::Server, params))
    }
}

#[derive(Clone, Copy)]
struct LinkProfile {
    name: &'static str,
    mtu: u16,
    rate_bps: f64,
    one_way_us: f64,
    buffer_bytes: f64,
    policer_burst_bytes: Option<f64>,
    random_loss_prob: f64,
    dur_us: u64,
}

#[derive(Clone, Copy, Debug)]
struct SimMetrics {
    goodput_mbps: f64,
    loss_rate: f64,
    q95_ms: f64,
}

struct WireEvent {
    deliver_us: u64,
    seq: u64,
    to_server: bool,
    data: Vec<u8>,
}

impl PartialEq for WireEvent {
    fn eq(&self, other: &Self) -> bool {
        (self.deliver_us, self.seq) == (other.deliver_us, other.seq)
    }
}
impl Eq for WireEvent {}
impl PartialOrd for WireEvent {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for WireEvent {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.deliver_us, self.seq).cmp(&(other.deliver_us, other.seq))
    }
}

struct XorShift64(u64);
impl XorShift64 {
    fn next_f64(&mut self) -> f64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        ((x >> 11) as f64) * (1.0 / ((1u64 << 53) as f64))
    }
}

struct LinkState {
    wire: BinaryHeap<Reverse<WireEvent>>,
    next_seq: u64,
    queue_end_us: f64,
    tokens: f64,
    last_tok_us: f64,
    rng: XorShift64,
    sent_pkts: u64,
    lost_pkts: u64,
    queue_samples_ms: Vec<f64>,
}

fn run_sim(profile: LinkProfile, algo: H3CongestionAlgo) -> SimMetrics {
    let origin = Instant::now();
    let at = |us: u64| origin + Duration::from_micros(us);

    let mut transport = TransportConfig::default();
    transport.congestion_controller_factory(build_controller_factory(H3TransportOptions {
        congestion: algo,
        max_window_bytes: 32 * 1024 * 1024,
    }));
    transport.initial_mtu(profile.mtu);
    transport.mtu_discovery_config(None);
    transport.stream_receive_window(VarInt::from_u32(16 * 1024 * 1024));
    transport.receive_window(VarInt::from_u32(32 * 1024 * 1024));
    transport.send_window(32 * 1024 * 1024);
    transport.keep_alive_interval(None);
    let transport = Arc::new(transport);

    let mut server_cfg = ServerConfig::new(Arc::new(NoopServerCrypto), Arc::new(NoopTokenKey));
    server_cfg.transport_config(Arc::clone(&transport));

    let mut client_cfg = ClientConfig::new(Arc::new(NoopClientCrypto));
    client_cfg.transport_config(Arc::clone(&transport));

    let mut client_ep = Endpoint::new(
        Arc::new(EndpointConfig::new(Arc::new(NoopHmacKey))),
        None,
        true,
        None,
    );
    let mut server_ep = Endpoint::new(
        Arc::new(EndpointConfig::new(Arc::new(NoopHmacKey))),
        Some(Arc::new(server_cfg)),
        true,
        None,
    );

    let client_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 12345);
    let server_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 443);

    let (client_ch, mut client_conn) =
        match client_ep.connect(origin, client_cfg, server_addr, "bench") {
            Ok(pair) => pair,
            Err(e) => panic!("connect failed: {e}"),
        };
    let mut server_ch = None;
    let mut server_conn: Option<Connection> = None;

    let mut stream_id = None;
    let send_payload = vec![0xABu8; 64 * 1024];
    let steady_start = profile.dur_us / 4;
    let mut steady_bytes = 0u64;

    let mut link_state = LinkState {
        wire: BinaryHeap::new(),
        next_seq: 0,
        queue_end_us: 0.0,
        tokens: profile.policer_burst_bytes.unwrap_or(0.0),
        last_tok_us: 0.0,
        rng: XorShift64(0x9E37_79B9_7F4A_7C15),
        sent_pkts: 0,
        lost_pkts: 0,
        queue_samples_ms: Vec::with_capacity(4096),
    };

    let enqueue_tx =
        |now_us: u64, to_server: bool, t: Transmit, pkt: Vec<u8>, st: &mut LinkState| {
            let seg_size = t.segment_size.unwrap_or(pkt.len());
            for chunk in pkt.chunks(seg_size.max(1)) {
                if to_server {
                    st.sent_pkts += 1;
                    let now_f = now_us as f64;
                    let tx_time_us = ((chunk.len() + 42) as f64 * 8.0 * 1e6) / profile.rate_bps;
                    let mut lost = false;
                    let mut q_delay_us = 0.0f64;
                    if let Some(burst) = profile.policer_burst_bytes {
                        let dt_s = (now_f - st.last_tok_us).max(0.0) * 1e-6;
                        st.last_tok_us = now_f;
                        st.tokens = (st.tokens + dt_s * (profile.rate_bps / 8.0)).min(burst);
                        if st.tokens >= (chunk.len() + 42) as f64 {
                            st.tokens -= (chunk.len() + 42) as f64;
                        } else {
                            lost = true;
                        }
                    } else {
                        let q_wait = (st.queue_end_us - now_f).max(0.0);
                        let q_bytes = q_wait * (profile.rate_bps / 8.0) * 1e-6;
                        if q_bytes + chunk.len() as f64 > profile.buffer_bytes {
                            lost = true;
                        } else {
                            st.queue_end_us = st.queue_end_us.max(now_f) + tx_time_us;
                            q_delay_us = q_wait;
                        }
                    }
                    if !lost
                        && profile.random_loss_prob > 0.0
                        && st.rng.next_f64() < profile.random_loss_prob
                    {
                        lost = true;
                    }
                    if lost {
                        st.lost_pkts += 1;
                        continue;
                    }
                    if now_us >= steady_start {
                        st.queue_samples_ms.push(q_delay_us / 1000.0);
                    }
                    let deliver_us = (now_f + profile.one_way_us + q_delay_us).round() as u64;
                    st.wire.push(Reverse(WireEvent {
                        deliver_us,
                        seq: st.next_seq,
                        to_server: true,
                        data: chunk.to_vec(),
                    }));
                    st.next_seq += 1;
                } else {
                    let deliver_us = (now_us as f64 + profile.one_way_us).round() as u64;
                    st.wire.push(Reverse(WireEvent {
                        deliver_us,
                        seq: st.next_seq,
                        to_server: false,
                        data: chunk.to_vec(),
                    }));
                    st.next_seq += 1;
                }
            }
        };

    let mut now_us = 0u64;
    let mut tx_buf = Vec::with_capacity(65536);

    while now_us < profile.dur_us {
        let now = at(now_us);

        // Deliver all packets due at now_us
        while let Some(Reverse(ev)) = link_state.wire.peek() {
            if ev.deliver_us > now_us {
                break;
            }
            let Some(Reverse(ev)) = link_state.wire.pop() else {
                break;
            };
            let bm = BytesMut::from(ev.data.as_slice());
            if ev.to_server {
                if let Some(evt) = server_ep.handle(now, client_addr, None, None, bm, &mut tx_buf) {
                    if !tx_buf.is_empty() {
                        let _ = tx_buf.drain(..);
                    }
                    match evt {
                        DatagramEvent::NewConnection(incoming) => {
                            let (h, conn) = match server_ep.accept(incoming, now, &mut tx_buf, None)
                            {
                                Ok(pair) => pair,
                                Err(e) => panic!("accept failed: {e:?}"),
                            };
                            server_ch = Some(h);
                            server_conn = Some(conn);
                        }
                        DatagramEvent::ConnectionEvent(ch, ce) => {
                            if let Some(sc) = server_conn.as_mut() {
                                if server_ch == Some(ch) {
                                    sc.handle_event(ce);
                                }
                            }
                        }
                        DatagramEvent::Response(t) => {
                            enqueue_tx(now_us, false, t, Vec::new(), &mut link_state);
                        }
                    }
                }
            } else if let Some(evt) =
                client_ep.handle(now, server_addr, None, None, bm, &mut tx_buf)
            {
                match evt {
                    DatagramEvent::ConnectionEvent(_ch, ce) => client_conn.handle_event(ce),
                    DatagramEvent::NewConnection(_) | DatagramEvent::Response(_) => {}
                }
            }
        }

        client_conn.handle_timeout(now);
        if let Some(sc) = server_conn.as_mut() {
            sc.handle_timeout(now);
        }

        // Write bulk stream data from client
        if let Some(sid) = stream_id {
            let mut ws = client_conn.send_stream(sid);
            loop {
                match ws.write(&send_payload) {
                    Ok(n) if n > 0 => {}
                    _ => break,
                }
            }
        }

        // Poll client events
        while let Some(ev) = client_conn.poll() {
            match ev {
                Event::Connected => {
                    if stream_id.is_none() {
                        stream_id = client_conn.streams().open(quinn_proto::Dir::Uni);
                    }
                }
                Event::ConnectionLost { reason } => {
                    eprintln!("client lost: {reason:?}");
                }
                _ => {}
            }
        }
        while let Some(ee) = client_conn.poll_endpoint_events() {
            if let Some(ce) = client_ep.handle_event(client_ch, ee) {
                client_conn.handle_event(ce);
            }
        }

        // Poll server events & drain received stream data
        if let Some(sc) = server_conn.as_mut() {
            while let Some(ev) = sc.poll() {
                if let Event::ConnectionLost { reason } = ev {
                    eprintln!("server lost: {reason:?}");
                }
            }
            while let Some(sid) = sc.streams().accept(quinn_proto::Dir::Uni) {
                let _ = sid;
            }
            if let Some(sid) = stream_id {
                let mut rs = sc.recv_stream(sid);
                if let Ok(mut chunks) = rs.read(true) {
                    while let Ok(Some(chunk)) = chunks.next(64 * 1024) {
                        if now_us >= steady_start {
                            steady_bytes += chunk.bytes.len() as u64;
                        }
                    }
                    let _ = chunks.finalize();
                }
            }
            while let Some(ee) = sc.poll_endpoint_events() {
                if let Some(sh) = server_ch {
                    if let Some(ce) = server_ep.handle_event(sh, ee) {
                        sc.handle_event(ce);
                    }
                }
            }
        }

        // Drain outbound transmits from client & server
        while let Some(t) = client_conn.poll_transmit(now, 16, &mut tx_buf) {
            let pkt = std::mem::take(&mut tx_buf);
            enqueue_tx(now_us, true, t, pkt, &mut link_state);
        }
        if let Some(sc) = server_conn.as_mut() {
            while let Some(t) = sc.poll_transmit(now, 16, &mut tx_buf) {
                let pkt = std::mem::take(&mut tx_buf);
                enqueue_tx(now_us, false, t, pkt, &mut link_state);
            }
        }

        // Advance simulation clock to earliest pending event
        let next_wire = link_state.wire.peek().map(|Reverse(e)| e.deliver_us);
        let next_client = client_conn
            .poll_timeout()
            .map(|t| t.saturating_duration_since(origin).as_micros() as u64);
        let next_server = server_conn
            .as_mut()
            .and_then(Connection::poll_timeout)
            .map(|t| t.saturating_duration_since(origin).as_micros() as u64);

        let next = [next_wire, next_client, next_server]
            .into_iter()
            .flatten()
            .min()
            .unwrap_or(profile.dur_us);
        now_us = next.max(now_us + 1).min(profile.dur_us);
    }

    let steady_s = (profile.dur_us - steady_start) as f64 * 1e-6;
    let queue_samples_ms = &mut link_state.queue_samples_ms;
    let sent_pkts = link_state.sent_pkts;
    let lost_pkts = link_state.lost_pkts;
    queue_samples_ms.sort_by(f64::total_cmp);
    let q95_ms = if queue_samples_ms.is_empty() {
        0.0
    } else {
        queue_samples_ms[queue_samples_ms.len() * 95 / 100]
    };

    SimMetrics {
        goodput_mbps: (steady_bytes as f64 * 8.0) / (steady_s * 1e6),
        loss_rate: if sent_pkts > 0 {
            lost_pkts as f64 / sent_pkts as f64
        } else {
            0.0
        },
        q95_ms,
    }
}

#[test]
fn quinn_prob_outperforms_bbr_and_cubic_across_profiles() {
    let profiles = [
        LinkProfile {
            name: "dc_40g_shallow",
            mtu: 1448,
            rate_bps: 20e9,
            one_way_us: 20.0,
            buffer_bytes: 1.5 * 1024.0 * 1024.0,
            policer_burst_bytes: None,
            random_loss_prob: 0.0,
            dur_us: 50_000,
        },
        LinkProfile {
            name: "policer_50m_48k",
            mtu: 1280,
            rate_bps: 50e6,
            one_way_us: 20_000.0,
            buffer_bytes: 0.0,
            policer_burst_bytes: Some(48.0 * 1024.0),
            random_loss_prob: 0.0,
            dur_us: 10_000_000,
        },
        LinkProfile {
            name: "lossy_wan_8pct",
            mtu: 1280,
            rate_bps: 100e6,
            one_way_us: 20_000.0,
            buffer_bytes: 375_000.0,
            policer_burst_bytes: None,
            random_loss_prob: 0.08,
            dur_us: 10_000_000,
        },
        LinkProfile {
            name: "clean_wan_100m_100ms",
            mtu: 1280,
            rate_bps: 100e6,
            one_way_us: 50_000.0,
            buffer_bytes: 375_000.0,
            policer_burst_bytes: None,
            random_loss_prob: 0.0,
            dur_us: 10_000_000,
        },
    ];

    for p in profiles {
        let prob = run_sim(p, H3CongestionAlgo::Prob);
        let bbr = run_sim(p, H3CongestionAlgo::Bbr);
        let cubic = run_sim(p, H3CongestionAlgo::Cubic);
        eprintln!(
            "{:22} | PROB: {:8.2} Mbps loss={:5.2}% q95={:6.2}ms | BBR: {:8.2} Mbps loss={:5.2}% q95={:6.2}ms | CUBIC: {:8.2} Mbps loss={:5.2}% q95={:6.2}ms",
            p.name,
            prob.goodput_mbps,
            prob.loss_rate * 100.0,
            prob.q95_ms,
            bbr.goodput_mbps,
            bbr.loss_rate * 100.0,
            bbr.q95_ms,
            cubic.goodput_mbps,
            cubic.loss_rate * 100.0,
            cubic.q95_ms,
        );
        assert!(prob.goodput_mbps > 0.0, "{}: PROB stalled", p.name);
        match p.name {
            "dc_40g_shallow" => {
                assert!(
                    prob.goodput_mbps > bbr.goodput_mbps * 1.5
                        && prob.loss_rate < cubic.loss_rate
                        && prob.q95_ms < cubic.q95_ms,
                    "dc_40g_shallow: PROB={prob:?} BBR={bbr:?} CUBIC={cubic:?}"
                );
            }
            "policer_50m_48k" => {
                assert!(
                    prob.goodput_mbps > cubic.goodput_mbps && prob.loss_rate < bbr.loss_rate * 0.25,
                    "policer_50m_48k: PROB={prob:?} BBR={bbr:?} CUBIC={cubic:?}"
                );
            }
            "lossy_wan_8pct" => {
                assert!(
                    prob.goodput_mbps > cubic.goodput_mbps * 5.0
                        && prob.loss_rate < bbr.loss_rate
                        && prob.q95_ms < bbr.q95_ms,
                    "lossy_wan_8pct: PROB={prob:?} BBR={bbr:?} CUBIC={cubic:?}"
                );
            }
            "clean_wan_100m_100ms" => {
                assert!(
                    prob.goodput_mbps > cubic.goodput_mbps && prob.loss_rate < bbr.loss_rate * 0.25,
                    "clean_wan_100m_100ms: PROB={prob:?} BBR={bbr:?} CUBIC={cubic:?}"
                );
            }
            _ => {}
        }
    }
}
