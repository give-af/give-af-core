use crate::config::Config;
use crate::metrics::{self, DropReason};
use crate::netutil::{self, Family};
use crate::plugin::{FlowPtr, Plugin};
use crate::rules::{self, Rules, Verdict};
use crate::quake3;
use crate::raknet;
use crate::reassemble::{Reassembler, SplitFrag};
use crate::source::{self, DatagramKind, SINGLE_HEADER};
use crate::ue4;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::net::UdpSocket;

const MAX_DATAGRAM: usize = 65536;
const MAX_SESSIONS: usize = 1024;
const MAX_PLUGIN_FLOWS: usize = 16;
/// Cap on concurrently handled datagrams; excess is dropped (backpressure).
const MAX_IN_FLIGHT: u64 = 1024;

struct Session {
    client: SocketAddr,
    upstream: Arc<UdpSocket>,
    generation: u64,
    last_seen: i64,
    pkt_count: u32,
    window_start: i64,
    flows: Vec<Option<FlowPtr>>,
    source_reassembler: Reassembler<source::SplitHeader>,
    rak_reassembler: Reassembler<raknet::Fragment>,
}

struct UdpCtx {
    rules: Arc<Vec<Rules>>,
    plugins: Arc<Vec<Plugin>>,
    listen_sock: Arc<UdpSocket>,
    upstream_addr: SocketAddr,
    sessions: Mutex<HashMap<SocketAddr, usize>>,
    session_list: Mutex<Vec<Session>>,
    next_generation: AtomicU64,
    in_flight: AtomicU64,
    server_mode: bool,
}

/// Lock a mutex, recovering the guard if a previous holder panicked.
fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

pub async fn run(cfg: &Config, rules: Arc<Vec<Rules>>, plugins: Arc<Vec<Plugin>>, family: Family) -> Result<(), String> {
    let listen_addr = netutil::parse_addr_checked(&cfg.listen, family)?;
    let upstream_addr = netutil::parse_addr_checked(&cfg.upstream, family)?;
    let listen_sock = UdpSocket::bind(listen_addr).await.map_err(|e| format!("bind {listen_addr}: {e}"))?;
    let server_mode = cfg.mode == "server";
    crate::log_info!("udp listening on {listen_addr}, forwarding to {upstream_addr} (protocol={}, mode={})", cfg.protocol, cfg.mode);

    let ctx = Arc::new(UdpCtx {
        rules,
        plugins,
        listen_sock: Arc::new(listen_sock),
        upstream_addr,
        sessions: Mutex::new(HashMap::new()),
        session_list: Mutex::new(Vec::new()),
        next_generation: AtomicU64::new(0),
        in_flight: AtomicU64::new(0),
        server_mode,
    });

    let mut buf = vec![0u8; MAX_DATAGRAM];
    loop {
        let (n, from) = match ctx.listen_sock.recv_from(&mut buf).await {
            Ok(x) => x,
            Err(_) => continue,
        };
        if ctx.in_flight.fetch_add(1, Ordering::SeqCst) >= MAX_IN_FLIGHT {
            ctx.in_flight.fetch_sub(1, Ordering::SeqCst);
            metrics::GLOBAL.packet_dropped(DropReason::Backpressure);
            continue;
        }
        let data = buf[..n].to_vec();
        let ctx2 = ctx.clone();
        tokio::spawn(async move {
            handle_datagram(&ctx2, from, &data).await;
            ctx2.in_flight.fetch_sub(1, Ordering::SeqCst);
        });
    }
}

fn now_secs() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}


struct ParsedPkt {
    state: &'static str,
    id: u32,
    payload: Vec<u8>,
}

/// Parses a datagram according to the ruleset's protocol. Returns the packets
/// to rule-check (a frame-set datagram yields its datagram-level view plus one
/// entry per reassembled split). Source supports split reassembly
/// (per-session); Err(()) means "already logged + counted, drop".
async fn parse_by_protocol(
    proto: &str,
    ctx: &Arc<UdpCtx>,
    from: SocketAddr,
    data: &[u8],
    now: i64,
) -> Result<Vec<ParsedPkt>, ()> {
    match proto {
        "source" | "goldsrc" => parse_source(ctx, from, data, now).await,
        // Frostbite in-game UDP: undocumented + encrypted handshake, so no
        // header parsing — rules enforce size/rate caps only.
        "frostbite" => Ok(vec![ParsedPkt { state: "play", id: 0, payload: data.to_vec() }]),
        // UE4/UE5: bit-packed game packets, bunches may be encrypted/compressed
        // by PacketHandler components — classify handshake bit, enforce caps only.
        "ue4" | "ue5" => match ue4::parse_datagram(data) {
            Ok(p) => {
                let (state, id) = ue4::rules_view(&p);
                Ok(vec![ParsedPkt { state, id, payload: data.to_vec() }])
            }
            Err(_) => {
                crate::log_warn!("dropping malformed datagram from {from}");
                metrics::GLOBAL.packet_dropped(DropReason::MalformedDatagram);
                Err(())
            }
        },
        "raknet" => match raknet::parse_datagram(data) {
            Ok(p @ (raknet::RakPacket::Offline { .. } | raknet::RakPacket::Game { .. })) => {
                let (state, id) = raknet::rules_view(&p);
                let payload = match &p {
                    raknet::RakPacket::Offline { payload, .. } | raknet::RakPacket::Game { payload, .. } => payload.clone(),
                    _ => Vec::new(),
                };
                Ok(vec![ParsedPkt { state, id, payload }])
            }
            Ok(raknet::RakPacket::FrameSet { header, frames, .. }) => {
                let mut out = vec![ParsedPkt { state: "play", id: header as u32, payload: data.to_vec() }];
                let idx = match find_or_create_session(ctx, from, now).await {
                    Ok(i) => i,
                    Err(()) => return Err(()),
                };
                for fr in frames {
                    if let Some(frag) = fr.fragment {
                        let body = {
                            let mut list = lock(&ctx.session_list);
                            match add_fragment(&mut list[idx].rak_reassembler, frag, now, from) {
                                Ok(b) => b,
                                Err(()) => return Err(()),
                            }
                        };
                        if let Some(b) = body {
                            let id = b.first().copied().unwrap_or(0) as u32;
                            out.push(ParsedPkt { state: "play", id, payload: b });
                        }
                    }
                }
                Ok(out)
            }
            Ok(raknet::RakPacket::OfflineBadMagic { .. }) => {
                crate::log_warn!("dropping raknet datagram with bad offline magic from {from}");
                metrics::GLOBAL.packet_dropped(DropReason::MalformedDatagram);
                Err(())
            }
            Err(_) => {
                crate::log_warn!("dropping malformed datagram from {from}");
                metrics::GLOBAL.packet_dropped(DropReason::MalformedDatagram);
                Err(())
            }
        },
        "quake3" => match quake3::parse_datagram(data) {
            Ok(p) => {
                let (state, id, payload) = quake3::rules_view(&p);
                Ok(vec![ParsedPkt { state, id, payload: payload.to_vec() }])
            }
            Err(_) => {
                crate::log_warn!("dropping malformed datagram from {from}");
                metrics::GLOBAL.packet_dropped(DropReason::MalformedDatagram);
                Err(())
            }
        },
        other => {
            crate::log_err!("unsupported udp protocol '{other}'");
            Err(())
        }
    }
}

async fn parse_source(ctx: &Arc<UdpCtx>, from: SocketAddr, data: &[u8], now: i64) -> Result<Vec<ParsedPkt>, ()> {
    match source::parse_datagram_header(data) {
        DatagramKind::Single(p) => Ok(vec![ParsedPkt { state: p.state, id: p.id as u32, payload: p.payload }]),
        DatagramKind::Invalid => {
            crate::log_warn!("dropping malformed datagram from {from}");
            metrics::GLOBAL.packet_dropped(DropReason::MalformedDatagram);
            Err(())
        }
        DatagramKind::Split(h) => {
            // Fragments are always forwarded immediately (transparent proxy);
            // the reassembled body is only a side-channel rule check.
            let (id, state) = (h.id, if h.id == source::A2S_INFO { "query" } else { "play" });
            let mut out = vec![ParsedPkt { state, id: id as u32, payload: data.to_vec() }];
            let idx = match find_or_create_session(ctx, from, now).await {
                Ok(i) => i,
                Err(()) => return Err(()),
            };
            let body = {
                let mut list = lock(&ctx.session_list);
                match add_fragment(&mut list[idx].source_reassembler, h, now, from) {
                    Ok(b) => b,
                    Err(()) => return Err(()),
                }
            };
            if let Some(b) = body {
                if b.len() + 4 > MAX_DATAGRAM {
                    metrics::GLOBAL.packet_dropped(DropReason::SplitInvalid);
                    return Err(());
                }
                let mut single = Vec::with_capacity(4 + b.len());
                single.extend_from_slice(&SINGLE_HEADER.to_le_bytes());
                single.extend_from_slice(&b);
                if let DatagramKind::Single(p) = source::parse_datagram_header(&single) {
                    out.push(ParsedPkt { state: p.state, id: p.id as u32, payload: p.payload });
                }
            }
            Ok(out)
        }
    }
}

/// Header-level verdict for a server->client datagram in client mode.
/// Split fragments of replies are passed through (the c2s direction polices
/// the session); malformed datagrams drop.
fn reply_verdict(proto: &str, r: &Rules, data: &[u8]) -> Verdict {
    let (state, id): (&'static str, u32) = match proto {
        "source" | "goldsrc" => match source::parse_datagram_header(data) {
            DatagramKind::Single(p) => (p.state, p.id as u32),
            _ => return Verdict::Pass,
        },
        "raknet" => match raknet::parse_datagram(data) {
            Ok(p) => raknet::rules_view(&p),
            Err(_) => return Verdict::Drop,
        },
        "quake3" => match quake3::parse_datagram(data) {
            Ok(p) => {
                let (s, i, _) = quake3::rules_view(&p);
                (s, i)
            }
            Err(_) => return Verdict::Drop,
        },
        "ue4" | "ue5" => match ue4::parse_datagram(data) {
            Ok(p) => ue4::rules_view(&p),
            Err(_) => return Verdict::Drop,
        },
        _ => ("play", 0),
    };
    r.verdict(state, id, data.len() as u32)
}

/// Feeds one split fragment into the session reassembler. Returns the
/// reassembled body when the split just completed. Err(()) = fragment invalid
/// (already logged + counted), drop the datagram.
fn add_fragment<F: SplitFrag>(r: &mut Reassembler<F>, frag: F, now: i64, from: SocketAddr) -> Result<Option<Vec<u8>>, ()> {
    match r.add(frag, now) {
        Ok(b) => Ok(b),
        Err(e) => {
            crate::log_warn!("dropping split datagram from {from}: {e:?}");
            metrics::GLOBAL.packet_dropped(DropReason::SplitInvalid);
            Err(())
        }
    }
}

async fn handle_datagram(ctx: &Arc<UdpCtx>, from: SocketAddr, data: &[u8]) {
    let r = &ctx.rules[0];
    let now = now_secs();

    let proto = ctx.rules[0].protocol.clone();
    let pkts = match parse_by_protocol(&proto, ctx, from, data, now).await {
        Ok(p) => p,
        Err(()) => return,
    };

    for pkt in &pkts {
        let len = data.len().max(pkt.payload.len()) as u32;
        if r.verdict(pkt.state, pkt.id, len) == Verdict::Drop {
            crate::log_warn!("ruleset '{}' dropped datagram id=0x{:x} len={} state={}", r.name, pkt.id, data.len(), pkt.state);
            metrics::GLOBAL.packet_dropped(DropReason::RuleDrop);
            return;
        }
        if let Some(fr) = r.field_rules_for(pkt.state, pkt.id) {
            if let Err(e) = rules::validate_fields(fr, &pkt.payload) {
                crate::log_warn!("ruleset '{}' dropped datagram id=0x{:x}: invalid fields: {e:?}", r.name, pkt.id);
                metrics::GLOBAL.packet_dropped(DropReason::FieldInvalid);
                return;
            }
        }
    }
    let pkt = &pkts[0];

    let idx = match find_or_create_session(ctx, from, now).await {
        Ok(i) => i,
        Err(()) => return,
    };
    let (upstream_sock, drop_pkt) = {
        let mut list = lock(&ctx.session_list);
        let s = &mut list[idx];
        if now != s.window_start {
            s.window_start = now;
            s.pkt_count = 0;
        }
        s.pkt_count = s.pkt_count.saturating_add(1);
        if s.pkt_count > r.rate_limit_packets_per_sec {
            crate::log_warn!("rate limit exceeded ({} pkt/s) from {from}, dropping", r.rate_limit_packets_per_sec);
            metrics::GLOBAL.packet_dropped(DropReason::RateLimit);
            return;
        }
        s.last_seen = now;
        let mut drop = false;
        for (i, p) in ctx.plugins.iter().enumerate() {
            if i >= MAX_PLUGIN_FLOWS {
                break;
            }
            let flow = s.flows.get(i).copied().flatten();
            if p.on_packet(flow, 0, pkt.id, 0, data) {
                crate::log_warn!("plugin '{}' dropped datagram id=0x{:x} len={}", p.name(), pkt.id, data.len());
                metrics::GLOBAL.packet_dropped(DropReason::PluginDrop);
                drop = true;
                break;
            }
        }
        (s.upstream.clone(), drop)
    };
    if drop_pkt {
        return;
    }
    if let Err(e) = upstream_sock.send_to(data, ctx.upstream_addr).await {
        crate::log_warn!("upstream send failed: {e}");
    } else {
        metrics::GLOBAL.packet_passed(data.len() as u64);
    }
}

async fn find_or_create_session(ctx: &Arc<UdpCtx>, from: SocketAddr, now: i64) -> Result<usize, ()> {
    {
        let map = lock(&ctx.sessions);
        if let Some(&idx) = map.get(&from) {
            return Ok(idx);
        }
    }
    {
        let mut map = lock(&ctx.sessions);
        let mut list = lock(&ctx.session_list);
        if let Some(&idx) = map.get(&from) {
            return Ok(idx);
        }
        if list.len() >= MAX_SESSIONS {
            // evict oldest; its response pump stops via the generation check
            let oldest = list.iter().enumerate().min_by_key(|(_, s)| s.last_seen).map(|(i, _)| i).unwrap();
            let old = list.remove(oldest);
            map.remove(&old.client);
            metrics::GLOBAL.sessions_active.fetch_sub(1, Ordering::SeqCst);
            for v in map.values_mut() {
                if *v > oldest {
                    *v -= 1;
                }
            }
        }
    }
    insert_session(ctx, from, now).await
}

async fn insert_session(ctx: &Arc<UdpCtx>, from: SocketAddr, now: i64) -> Result<usize, ()> {
    let gen = ctx.next_generation.fetch_add(1, Ordering::SeqCst) + 1;
    let upstream = match UdpSocket::bind(SocketAddr::from(([0, 0, 0, 0], 0))).await {
        Ok(s) => Arc::new(s),
        Err(e) => {
            crate::log_warn!("udp upstream bind failed for {from}: {e}");
            metrics::GLOBAL.packet_dropped(DropReason::Backpressure);
            return Err(());
        }
    };
    let mut flows = Vec::with_capacity(ctx.plugins.len().min(MAX_PLUGIN_FLOWS));
    for p in ctx.plugins.iter().take(MAX_PLUGIN_FLOWS) {
        flows.push(p.flow_open());
    }
    let r = &ctx.rules[0];
    let mut map = lock(&ctx.sessions);
    let mut list = lock(&ctx.session_list);
    let idx = list.len();
    list.push(Session {
        client: from,
        upstream: upstream.clone(),
        generation: gen,
        last_seen: now,
        pkt_count: 0,
        window_start: now,
        flows,
        source_reassembler: Reassembler::new(r.max_split_fragments as u32, r.max_reassembled_bytes as usize),
        rak_reassembler: Reassembler::new(r.max_split_fragments as u32, r.max_reassembled_bytes as usize),
    });
    map.insert(from, idx);
    metrics::GLOBAL.sessions_active.fetch_add(1, Ordering::SeqCst);

    // response pump: forward upstream replies back to the client; stops when
    // the session slot is evicted/reused (generation mismatch)
    let ctx2 = ctx.clone();
    let listen = ctx.listen_sock.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; MAX_DATAGRAM];
        loop {
            {
                let list = lock(&ctx2.session_list);
                match list.get(idx) {
                    Some(s) if s.generation == gen => {}
                    _ => break, // slot evicted or reused
                }
            }
            let n = match upstream.recv_from(&mut buf).await {
                Ok((n, _src)) => n,
                Err(_) => break,
            };
            let client = {
                let list = lock(&ctx2.session_list);
                match list.get(idx) {
                    Some(s) if s.generation == gen => s.client,
                    _ => break,
                }
            };
            if !ctx2.server_mode {
                // client mode: validate server->client datagrams with the
                // configured protocol's dissector too (header-level only;
                // reply fragments are not reassembled here)
                let proto = ctx2.rules[0].protocol.clone();
                if reply_verdict(&proto, &ctx2.rules[0], &buf[..n]) == Verdict::Drop {
                    continue;
                }
            }
            let _ = listen.send_to(&buf[..n], client).await;
        }
    });
    Ok(idx)
}
