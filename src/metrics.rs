use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropReason {
    RuleDrop = 0,
    FieldInvalid = 1,
    RateLimit = 2,
    PluginDrop = 3,
    ParseError = 4,
    MalformedDatagram = 5,
    SplitInvalid = 6,
    Backpressure = 7,
}

pub const DROP_REASON_COUNT: usize = 8;

impl DropReason {
    pub fn name(self) -> &'static str {
        match self {
            DropReason::RuleDrop => "rule_drop",
            DropReason::FieldInvalid => "field_invalid",
            DropReason::RateLimit => "rate_limit",
            DropReason::PluginDrop => "plugin_drop",
            DropReason::ParseError => "parse_error",
            DropReason::MalformedDatagram => "malformed_datagram",
            DropReason::SplitInvalid => "split_invalid",
            DropReason::Backpressure => "backpressure",
        }
    }
    pub fn all() -> [DropReason; DROP_REASON_COUNT] {
        [
            DropReason::RuleDrop,
            DropReason::FieldInvalid,
            DropReason::RateLimit,
            DropReason::PluginDrop,
            DropReason::ParseError,
            DropReason::MalformedDatagram,
            DropReason::SplitInvalid,
            DropReason::Backpressure,
        ]
    }
}

pub struct Metrics {
    pub packets_total: AtomicU64,
    pub bytes_total: AtomicU64,
    pub packets_dropped: AtomicU64,
    pub drops_by_reason: [AtomicU64; DROP_REASON_COUNT],
    pub connections_active: AtomicU64,
    pub sessions_active: AtomicU64,
}

impl Metrics {
    pub const fn new() -> Self {
        const Z: AtomicU64 = AtomicU64::new(0);
        Metrics {
            packets_total: Z,
            bytes_total: Z,
            packets_dropped: Z,
            drops_by_reason: [Z; DROP_REASON_COUNT],
            connections_active: Z,
            sessions_active: Z,
        }
    }

    pub fn packet_passed(&self, bytes: u64) {
        self.packets_total.fetch_add(1, Ordering::SeqCst);
        self.bytes_total.fetch_add(bytes, Ordering::SeqCst);
    }

    pub fn packet_dropped(&self, reason: DropReason) {
        self.packets_dropped.fetch_add(1, Ordering::SeqCst);
        self.drops_by_reason[reason as usize].fetch_add(1, Ordering::SeqCst);
    }
}

pub static GLOBAL: Metrics = Metrics::new();

pub fn render() -> String {
    let g = &GLOBAL;
    let mut out = String::with_capacity(1024);
    out.push_str("# HELP give_af_packets_total Packets passed.\n# TYPE give_af_packets_total counter\n");
    out.push_str(&format!("give_af_packets_total {}\n", g.packets_total.load(Ordering::SeqCst)));
    out.push_str("# HELP give_af_bytes_total Bytes processed.\n# TYPE give_af_bytes_total counter\n");
    out.push_str(&format!("give_af_bytes_total {}\n", g.bytes_total.load(Ordering::SeqCst)));
    out.push_str("# HELP give_af_packets_dropped_total Packets dropped.\n# TYPE give_af_packets_dropped_total counter\n");
    out.push_str(&format!("give_af_packets_dropped_total {}\n", g.packets_dropped.load(Ordering::SeqCst)));
    for r in DropReason::all() {
        out.push_str(&format!(
            "give_af_drops_total{{reason=\"{}\"}} {}\n",
            r.name(),
            g.drops_by_reason[r as usize].load(Ordering::SeqCst)
        ));
    }
    out.push_str(&format!("give_af_connections_active {}\n", g.connections_active.load(Ordering::SeqCst)));
    out.push_str(&format!("give_af_sessions_active {}\n", g.sessions_active.load(Ordering::SeqCst)));
    out
}

/// Starts a minimal HTTP server exposing /metrics (Prometheus format).
/// No authentication — bind to loopback.
pub async fn start_server(addr: SocketAddr) -> std::io::Result<()> {
    let listener = tokio::net::TcpListener::bind(addr).await?;
    crate::log_info!("metrics endpoint on http://{addr}/metrics");
    loop {
        let (mut stream, _peer) = listener.accept().await?;
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut buf = vec![0u8; 4096];
            let n = match stream.read(&mut buf).await {
                Ok(n) => n,
                Err(_) => return,
            };
            let req = String::from_utf8_lossy(&buf[..n]);
            let is_metrics = req
                .lines()
                .next()
                .map(|l| l.contains("/metrics"))
                .unwrap_or(false);
            let body = render();
            let resp = if is_metrics {
                format!(
                    "HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                )
            } else {
                "HTTP/1.0 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
            };
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drop_counters_per_reason() {
        let before = GLOBAL.drops_by_reason[DropReason::RateLimit as usize].load(Ordering::SeqCst);
        let before_total = GLOBAL.packets_dropped.load(Ordering::SeqCst);
        GLOBAL.packet_dropped(DropReason::RateLimit);
        assert_eq!(before + 1, GLOBAL.drops_by_reason[DropReason::RateLimit as usize].load(Ordering::SeqCst));
        assert_eq!(before_total + 1, GLOBAL.packets_dropped.load(Ordering::SeqCst));
    }

    #[test]
    fn render_contains_counters_and_reasons() {
        GLOBAL.packet_passed(100);
        GLOBAL.packet_dropped(DropReason::RuleDrop);
        let out = render();
        assert!(out.contains("give_af_packets_total"));
        assert!(out.contains("give_af_drops_total{reason=\"rule_drop\"}"));
        for r in DropReason::all() {
            assert!(out.contains(&format!("reason=\"{}\"", r.name())));
        }
        assert!(out.contains("give_af_sessions_active"));
    }
}
