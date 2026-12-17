use crate::config::Config;
use crate::dissector::{codec_for_protocol, Codec, ParseError, Parser};
use crate::metrics::{self, DropReason};
use crate::minecraft::{self, State};
use crate::netutil::{self, Family};
use crate::plugin::{FlowPtr, Plugin};
use crate::rules::{self, Rules, Verdict};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const MAX_PLUGIN_FLOWS: usize = 16;

pub struct ConnCtx {
    rules: Arc<Vec<Rules>>,
    plugins: Arc<Vec<Plugin>>,
    flows: Vec<Option<FlowPtr>>,
    state: AtomicU32,
    rate: Mutex<RateWindow>,
}

struct RateWindow {
    window_start: i64,
    pkt_count: u32,
}

impl ConnCtx {
    fn new(rules: Arc<Vec<Rules>>, plugins: Arc<Vec<Plugin>>, now: i64) -> ConnCtx {
        let initial_state = if rules[0].protocol == "minecraft" {
            State::Handshake as u32
        } else {
            State::Play as u32
        };
        let mut flows = Vec::with_capacity(plugins.len().min(MAX_PLUGIN_FLOWS));
        for p in plugins.iter().take(MAX_PLUGIN_FLOWS) {
            flows.push(p.flow_open());
        }
        ConnCtx {
            rules,
            plugins,
            flows,
            state: AtomicU32::new(initial_state),
            rate: Mutex::new(RateWindow { window_start: now, pkt_count: 0 }),
        }
    }

    fn rate_limit_tick(&self, now: i64, limit: u32) -> bool {
        let mut r = self.rate.lock().unwrap_or_else(|e| e.into_inner());
        if now != r.window_start {
            r.window_start = now;
            r.pkt_count = 0;
        }
        r.pkt_count = r.pkt_count.saturating_add(1);
        r.pkt_count <= limit
    }
}

impl Drop for ConnCtx {
    fn drop(&mut self) {
        for (i, p) in self.plugins.iter().enumerate() {
            if i < MAX_PLUGIN_FLOWS {
                p.flow_close(self.flows[i]);
            }
        }
    }
}

pub async fn run(cfg: &Config, rules: Arc<Vec<Rules>>, plugins: Arc<Vec<Plugin>>, family: Family) -> Result<(), String> {
    let listen_addr = netutil::parse_addr_checked(&cfg.listen, family)?;
    let upstream_addr = netutil::parse_addr_checked(&cfg.upstream, family)?;
    let listener = TcpListener::bind(listen_addr).await.map_err(|e| format!("bind {listen_addr}: {e}"))?;
    let server_mode = cfg.mode == "server";
    crate::log_info!(
        "listening on {listen_addr}, forwarding to {upstream_addr} (protocol={}, transport=tcp, mode={})",
        cfg.protocol, cfg.mode
    );
    if codec_for_protocol(&cfg.protocol).is_none() {
        crate::log_warn!("protocol '{}' has no TCP codec — using generic raw relay (rate limit only)", cfg.protocol);
    }
    loop {
        let (client, _peer) = listener.accept().await.map_err(|e| e.to_string())?;
        let ctx = Arc::new(ConnCtx::new(rules.clone(), plugins.clone(), now_secs()));
        let rules2 = rules.clone();
        let plugins2 = plugins.clone();
        tokio::spawn(async move {
            handle_connection(client, upstream_addr, ctx, rules2, plugins2, server_mode).await;
        });
    }
}

fn now_secs() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

async fn handle_connection(
    client: TcpStream,
    upstream_addr: SocketAddr,
    ctx: Arc<ConnCtx>,
    _rules: Arc<Vec<Rules>>,
    _plugins: Arc<Vec<Plugin>>,
    server_mode: bool,
) {
    metrics::GLOBAL.connections_active.fetch_add(1, Ordering::SeqCst);
    let upstream = match TcpStream::connect(upstream_addr).await {
        Ok(s) => s,
        Err(e) => {
            crate::log_err!("upstream connect failed: {e}");
            metrics::GLOBAL.connections_active.fetch_sub(1, Ordering::SeqCst);
            return;
        }
    };
    let (mut cr, mut cw) = client.into_split();
    let (mut ur, mut uw) = upstream.into_split();

    // c2s pump always inspects; s2c pump inspects too in client mode
    let ctx2 = ctx.clone();
    let c2s = tokio::spawn(async move { pump(&mut cr, &mut uw, &ctx2, true, 0).await });
    let ctx3 = ctx.clone();
    let s2c = tokio::spawn(async move { pump(&mut ur, &mut cw, &ctx3, !server_mode, 1).await });

    let _ = c2s.await;
    let _ = s2c.await;
    metrics::GLOBAL.connections_active.fetch_sub(1, Ordering::SeqCst);
}

/// Reads frames from `from`, inspects (if `inspect`), forwards to `to`.
/// Returns when the connection should close.
async fn pump(
    from: &mut tokio::net::tcp::OwnedReadHalf,
    to: &mut tokio::net::tcp::OwnedWriteHalf,
    ctx: &Arc<ConnCtx>,
    inspect: bool,
    direction: u8,
) {
    let mut buf = vec![0u8; 65536];
    if !inspect {
        // server mode, server->client: trusted, forward raw
        loop {
            match from.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if to.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
        return;
    }
    let r = &ctx.rules[0];
    let Some(codec) = codec_for_protocol(&r.protocol) else {
        // Generic fallback for protocols without a TCP codec: forward raw
        // chunks, applying only the rate limit and per-chunk size cap.
        loop {
            let n = match from.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            if !ctx.rate_limit_tick(now_secs(), r.rate_limit_packets_per_sec) {
                crate::log_warn!("rate limit exceeded ({} pkt/s), closing connection", r.rate_limit_packets_per_sec);
                metrics::GLOBAL.packet_dropped(DropReason::RateLimit);
                return;
            }
            if n as u32 > r.max_frame_bytes {
                crate::log_warn!("chunk of {n} bytes exceeds max_frame_bytes, closing connection");
                metrics::GLOBAL.packet_dropped(DropReason::RuleDrop);
                return;
            }
            if to.write_all(&buf[..n]).await.is_err() {
                return;
            }
            metrics::GLOBAL.packet_passed(n as u64);
        }
        return;
    };
    let mut parser = Parser::new(r.max_frame_bytes as usize + 8, codec);
    loop {
        let n = match from.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        if parser.feed(&buf[..n]).is_err() {
            break;
        }
        let state = State::from_u32(ctx.state.load(Ordering::SeqCst));
        loop {
            let frame = match parser.next_frame(r.max_frame_bytes) {
                Ok(Some(f)) => f,
                Ok(None) => break,
                Err(e) => {
                    crate::log_warn!("closing connection, parse error: {e:?}");
                    metrics::GLOBAL.packet_dropped(DropReason::ParseError);
                    return;
                }
            };
            let now = now_secs();
            if !ctx.rate_limit_tick(now, r.rate_limit_packets_per_sec) {
                crate::log_warn!("rate limit exceeded ({} pkt/s), closing connection", r.rate_limit_packets_per_sec);
                metrics::GLOBAL.packet_dropped(DropReason::RateLimit);
                return;
            }
            let state_name = state.name();
            if r.verdict(state_name, frame.packet_id, frame.raw.len() as u32) == Verdict::Drop {
                crate::log_warn!(
                    "ruleset '{}' dropped packet id=0x{:x} len={} state={}",
                    r.name, frame.packet_id, frame.raw.len(), state_name
                );
                metrics::GLOBAL.packet_dropped(DropReason::RuleDrop);
                return;
            }
            if let Some(fr) = r.field_rules_for(state_name, frame.packet_id) {
                if let Err(e) = rules::validate_fields(fr, &frame.payload) {
                    crate::log_warn!(
                        "ruleset '{}' dropped packet id=0x{:x}: invalid fields: {e:?}",
                        r.name, frame.packet_id
                    );
                    metrics::GLOBAL.packet_dropped(DropReason::FieldInvalid);
                    return;
                }
            }
            let mut drop = false;
            for (i, p) in ctx.plugins.iter().enumerate() {
                if i >= MAX_PLUGIN_FLOWS {
                    break;
                }
                let flow = ctx.flows.get(i).copied().flatten();
                if p.on_packet(flow, state as u32, frame.packet_id, direction, &frame.raw) {
                    crate::log_warn!("plugin '{}' dropped packet id=0x{:x} len={}", p.name(), frame.packet_id, frame.raw.len());
                    metrics::GLOBAL.packet_dropped(DropReason::PluginDrop);
                    drop = true;
                    break;
                }
            }
            if drop {
                return;
            }
            if r.protocol == "minecraft" && state == State::Handshake && frame.packet_id == 0 {
                if let Ok(hs) = minecraft::parse_handshake(&frame.payload) {
                    ctx.state.store(hs.next_state as u32, Ordering::SeqCst);
                    crate::log_info!("handshake: protocol={} next_state={}", hs.protocol_version, hs.next_state.name());
                }
            }
            if to.write_all(&frame.raw).await.is_err() {
                return;
            }
            metrics::GLOBAL.packet_passed(frame.raw.len() as u64);
            parser.compact();
        }
    }
}

// keep ParseError referenced for docs/tests
#[allow(unused)]
fn _unused(_: ParseError) {}
