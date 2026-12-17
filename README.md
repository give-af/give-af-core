# give-af — Game Application Firewall (GAF)

**THIS PROJECT IS IN DEVELOPMENT AND NOT FIT FOR PRODUCTION USE!**

`give-af` is an open-source firewall for network traffic from video games. Like a WAF for HTTP,
it sits **in the middle** of the connection and validates every packet before it
reaches the game — malformed or oversized packets are dropped before they can
trigger memory corruption or logic bugs in the game engine.

## How it works

```
game client ──► give-af (inspect + enforce) ──► game server
                (or reverse: give-af in front of your server protects all players)
```

- **Client mode (v1):** run `give-af` locally; point your game at the local
  listen address. `give-af` validates and forwards traffic to the real server.
- **Server mode (planned):** run `give-af` in front of a dedicated server to
  protect all connected players.

## Architecture

| Module | File | Responsibility |
|---|---|---|
| TCP proxy | `src/proxy.rs` | accept/forward, per-connection state, rate limiting |
| UDP proxy | `src/udp_proxy.rs` | per-client sessions, datagram validation + forwarding |
| Protocol dissectors | `src/dissector.rs`, `src/minecraft.rs`, `src/terraria.rs`, `src/stardew.rs`, `src/factorio.rs`, `src/source.rs`, `src/quake3.rs`, `src/raknet.rs`, `src/reassemble.rs` (shared split reassembly), `src/ue4.rs`, `src/frostbite.rs` | Minecraft: streaming VarInt framing (TCP); Terraria: u16-LE length + id framing (TCP); Stardew Valley: u32-LE length + id framing (TCP); Factorio: u32-LE length + u8 id (TCP); Source/GoldSrc: UDP datagram header + split reassembly; Quake III: UDP OOB/game datagrams; RakNet: UDP offline magic + id validation, frame-set parsing with per-session split (compound) reassembly caps; no decryption; UE4/UE5: UDP handshake-bit classification + size/rate caps (bunches bit-packed, not parsed); Frostbite: UDP size/rate caps only; RSP admin: TCP (u32-LE size + seq + type) |
| Rule engine | `src/rules.rs` | Human-readable JSON rulesets, compiled/loaded at startup: size limits, packet-ID allowlists, rate limits |

One ruleset is active per instance: the one whose `protocol` matches the config, else the first loaded (with a warning).
| Plugin host | `src/plugin.rs`, `include/gaf_plugin.h` | Optional native rules (stable C ABI) for complex stateful matching |
| Config | `src/config.rs` | JSON runtime config |

## Repositories

- **`give-af/give-af-core`** (this repo) — the engine.
- **[`give-af/give-af-rules-main`](https://github.com/give-af/give-af-rules-main)** — curated rulesets + registry. Community
  rulesets are distributed as signed bundles from any git remote/URL, so
  contributors don't need to open PRs here.

## Quickstart

Requires a recent stable Rust toolchain (edition 2021).

```sh
cargo build test          # run unit tests
cargo build                 # build ./target/debug/give-af
git clone https://github.com/give-af/give-af-rules-main
cargo run -- --config examples/config.json   # rules_dir points at the rules repo
```

Example `config.json`:

```json
{
  "listen": "127.0.0.1:25565",
  "upstream": "203.0.113.10:25565",
  "protocol": "minecraft",
  "transport": "tcp",
  "rules_dir": "../give-af-rules-main/rules",
  "plugins": [],
  "log_level": "info"
}
```

For UDP games (e.g. Source engine) set `"transport": "udp"` and
`"protocol": "source"` with a Source ruleset.

## Server-side gateway mode

Set `"mode": "server"` to run give-af in front of a dedicated game server
instead of on a player's machine:

```json
{
  "listen": "0.0.0.0:25565",
  "upstream": "127.0.0.1:25566",
  "protocol": "minecraft",
  "transport": "tcp",
  "mode": "server",
  "rules_dir": "../give-af-rules-main/rules",
  "log_level": "info"
}
```

In server mode, untrusted player traffic (client → server) is fully validated
against the rulesets; server → client traffic is trusted and forwarded raw.
Rate limits are applied per player (per connection / per UDP session). Works
for both `tcp` and `udp` transports.

Point your game at `127.0.0.1:25565`; `give-af` forwards to the upstream server.

## Rulesets (v1 format)

Human-readable JSON, loaded from `rules_dir`. Fully auditable — no code
execution. See `give-af/give-af-rules-main/schema/rules.schema.json`.

**Hybrid rule model (decided):** JSON rules are the default and cover
declarative constraints (size caps, packet-ID allowlists, field type/length
checks, rate limits). Stateful, cross-packet logic (tracking values inside
fields and comparing them across packets) is expressed as signed compiled
rule libraries via the C ABI (`include/gaf_plugin.h`), loaded only from
trusted, signature-verified paths. Natural-language rules were considered
and deferred — not expressive enough for exact bounds.

```json
{
  "name": "minecraft-baseline",
  "protocol": "minecraft",
  "max_frame_bytes": 2097152,
  "state_limits": { "handshake": 1024, "status": 4096, "login": 65536, "play": 2097152 },
  "allowed_ids": { "handshake": [0], "status": [0, 1], "login": [0, 1, 2, 3] },
  "rate_limit_packets_per_sec": 200
}
```

- Frames larger than `max_frame_bytes` (or the per-state limit) are dropped.
- In `handshake`/`status`/`login`, only allowlisted packet IDs pass; `play`
  allows all IDs by default but is still size- and rate-checked.
- Connections exceeding `rate_limit_packets_per_sec` are closed.
- `field_rules` validate the **contents** of specific packets field by field
  (v1: play state). Each entry targets a `packet_id` and lists typed fields
  parsed sequentially from the payload:
  - `varint` (optional `max_value`), `string` / `bytes` (VarInt-length-prefixed,
    optional `max_len`), fixed ints `u8`/`u16`/`u32`/`i16`/`i32`/`i64`, `boolean`
  - a field that doesn't fit in the payload, exceeds its limit, or leaves
    unexpected trailing bytes (`allow_trailing: false`) drops the packet.

```json
"field_rules": [
  {
    "state": "play",
    "packet_id": 5,
    "packet_name": "chat_message",
    "fields": [{ "type": "string", "max_len": 256 }]
  }
]
```

## Addresses

`listen`, `upstream`, and `metrics_addr` accept IPv4 (`"127.0.0.1:25565"`)
and bracketed IPv6 (`"[::1]:25565"`). Bare IPv6 without brackets is rejected
because the colons are ambiguous with the port separator.

Set `family` to restrict the address family of `listen`, `upstream`, and
`metrics_addr` (`"any"` by default, or `"ipv4"` / `"ipv6"`). A mismatched
address fails at startup with `FamilyMismatch`.

## Metrics (optional, off by default)

Set `metrics_addr` to expose Prometheus-format counters on an HTTP
`/metrics` endpoint (disabled when unset). The endpoint has **no
authentication** — bind it to loopback (e.g. `127.0.0.1:9100` or
`[::1]:9100`); do not expose it on a public interface:

```json
"metrics_addr": "127.0.0.1:9100"
```

Counters: `give_af_packets_total`, `give_af_bytes_total`,
`give_af_packets_dropped_total`, `give_af_drops_total{reason=...}`
(reasons: `rule_drop`, `field_invalid`, `rate_limit`, `plugin_drop`,
`parse_error`, `malformed_datagram`, `split_invalid`),
`give_af_connections_active`, `give_af_sessions_active`.

### Metrics

Point Prometheus at the endpoint, e.g. in `prometheus.yml`:

```yaml
scrape_configs:
  - job_name: give-af
    static_configs:
      - targets: ["127.0.0.1:9100"]
```

### Alerting

give-af itself does not evaluate alert rules — alerting is done externally.
With Prometheus, write Alertmanager rules on the counters above, e.g.
drop-rate spikes:

```yaml
- alert: GiveAfHighDropRate
  expr: rate(give_af_packets_dropped_total[5m]) > 10
  for: 5m
  annotations:
    summary: "give-af dropping >10 packets/s"
```

Useful queries: `rate(give_af_drops_total{reason="rule_drop"}[5m])` per drop
reason, or `give_af_connections_active` for current load.

## Rule libraries (native plugins)

Compiled rule libraries (`libs/*.so` inside a bundle, or paths listed in
`plugins`) are **native code** — loading one executes arbitrary code with the
proxy's privileges. Only load libraries from sources you trust: a
signature-verified `rules_source` bundle, or local paths you control.

## Signed remote rulesets (post-quantum)

Point `rules_dir` at a local directory (trusted, unsigned) **or** set
`rules_source` to fetch a signed bundle over git:

```json
"rules_source": {
  "url": "https://github.com/give-af/give-af-rules-main",
  "pubkey": "<hex ML-DSA-65 public key of the publisher>",
  "cache_dir": ".give-af-cache"
}
```

Bundles are signed with **ML-DSA-65 (FIPS 204)** — NIST's post-quantum
signature standard. Each bundle contains `MANIFEST` (sha256 of every file)
and `MANIFEST.sig`. On load, give-af clones the repo, verifies the signature
against the pinned public key, then verifies every file hash. Tampered or
unsigned bundles are rejected.

Tooling:

```sh
give-af keygen --out publisher          # writes publisher.pub.hex / publisher.sec.hex
give-af sign give-af-rules-main --key publisher.sec.hex   # writes MANIFEST + MANIFEST.sig
give-af verify give-af-rules-main --pubkey <hex>          # standalone verification
```

## Rule libraries (stateful rules)

JSON rules cover declarative checks; **stateful, cross-packet logic** (tracking
a value in one packet and comparing it in another) lives in compiled rule
libraries using the C ABI in `include/gaf_plugin.h`:

- Libraries ship as `libs/*.so` inside a rules bundle — covered by the bundle's
  ML-DSA-65 `MANIFEST.sig`, and loaded **only after signature + hash
  verification**. Local `rules_dir/libs/` works too.
- ABI: `on_flow_open`/`on_flow_close` give each flow (TCP connection / UDP
  session) a plugin-owned context; `on_packet` returns PASS/DROP/LOG per packet.
- Additionally, explicit local plugin paths can be listed in `plugins:`.
- See `give-af-rules-main/libs/` for an example library.

## Roadmap

- [ ] Server-side gateway mode (protect a dedicated server)
- [ ] UDP game protocols (reliable-layer reassembly)
- [x] Signed remote rulesets (ML-DSA-65 / FIPS 204) + registry verification
- [ ] Rule libraries: source in give-af-rules-main (libs/), built + signed there; core loads signed libs opt-in
- [ ] More game dissectors (Source engine, …)
- [ ] Move game-specific dissectors (e.g. `src/minecraft.rs`) out of core into a separate dissectors/plugins repo; keep the core engine game-agnostic (decided: keep in core for v1, restructure later)
- [ ] Metrics/alerting hooks

## Trademarks

All game and product names referenced in this project are trademarks of
their respective owners. give-af is an independent project, not affiliated
with, endorsed by, or sponsored by any game developer or publisher. Games and
products are referenced to state which applications are supported by a
ruleset.
