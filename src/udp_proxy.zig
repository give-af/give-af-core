const std = @import("std");
const config = @import("config.zig");
const netutil = @import("netutil.zig");
const rules_mod = @import("rules.zig");
const source = @import("source.zig");
const plugin_mod = @import("plugin.zig");
const log = @import("log.zig");
const metrics = @import("metrics.zig");

const net = std.Io.net;

const max_sessions = 1024;
const max_datagram = 65536;

const max_plugin_flows = 16;

const Session = struct {
    client: net.IpAddress,
    upstream_sock: net.Socket,
    thread: std.Thread,
    generation: std.atomic.Value(u64),
    last_seen: i64,
    pkt_count: u32,
    window_start: i64,
    flows: [max_plugin_flows]?*anyopaque,
    reassembler: source.Reassembler,
};

const UdpCtx = struct {
    alloc: std.mem.Allocator,
    rules: []const rules_mod.Rules,
    plugins: []const plugin_mod.Plugin,
    listen_sock: *net.Socket,
    listen_io: std.Io,
    upstream_addr: net.IpAddress,
    sessions: []Session,
    n_sessions: usize,
    next_generation: std.atomic.Value(u64),
    server_mode: bool,
};

pub fn run(
    allocator: std.mem.Allocator,
    io: std.Io,
    cfg: config.Config,
    rules: []const rules_mod.Rules,
    plugins: []const plugin_mod.Plugin,
    family: netutil.Family,
) !void {
    const listen_addr = try netutil.parseAddrChecked(cfg.listen, family);
    const upstream_addr = try netutil.parseAddrChecked(cfg.upstream, family);

    const listen_sock = try listen_addr.bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer listen_sock.close(io);
    log.info("udp listening on {s}, forwarding to {s} (protocol={s}, mode={s})", .{
        cfg.listen, cfg.upstream, cfg.protocol, cfg.mode,
    });

    const sessions = try allocator.alloc(Session, max_sessions);
    defer allocator.free(sessions);

    var ctx = UdpCtx{
        .alloc = allocator,
        .rules = rules,
        .plugins = plugins,
        .listen_sock = @constCast(&listen_sock),
        .listen_io = io,
        .upstream_addr = upstream_addr,
        .sessions = sessions,
        .n_sessions = 0,
        .next_generation = std.atomic.Value(u64).init(0),
        .server_mode = std.mem.eql(u8, cfg.mode, "server"),
    };

    var buf: [max_datagram]u8 = undefined;
    while (true) {
        const msg = listen_sock.receive(io, &buf) catch continue;
        handleDatagram(&ctx, msg.from, msg.data[0..msg.data.len]) catch continue;
    }
}

fn handleDatagram(ctx: *UdpCtx, from: net.IpAddress, data: []const u8) !void {
    const r = ctx.rules[0];
    const now = std.Io.Clock.real.now(ctx.listen_io).toSeconds();

    var pkt: source.Packet = undefined;
    switch (source.parseDatagramHeader(data)) {
        .single => |p| pkt = p,
        .invalid => {
            log.warn("dropping malformed datagram from {f}", .{from});
            metrics.global.packetDropped(.malformed_datagram);
            return;
        },
        .split => |h| {
            var si2 = findSession(ctx, from);
            if (si2 == null) si2 = try createSession(ctx, from, now);
            const s2 = &ctx.sessions[si2.?];
            const done = s2.reassembler.add(ctx.alloc, h, now) catch |e| {
                log.warn("dropping split datagram from {f}: {s}", .{ from, @errorName(e) });
                metrics.global.packetDropped(.split_invalid);
                return;
            };
            const body = done orelse return; // fragment stored, nothing to forward yet
            defer ctx.alloc.free(@constCast(body));
            var single: [65536 + 8]u8 = undefined;
            if (body.len + 4 > single.len) {
                log.warn("reassembled datagram too large for stack buffer ({d} bytes), dropping", .{body.len});
                metrics.global.packetDropped(.split_invalid);
                return;
            }
            std.mem.writeInt(u32, single[0..4], source.single_header, .little);
            @memcpy(single[4..][0..body.len], body);
            pkt = source.parseDatagramHeader(single[0 .. 4 + body.len]).single;
        },
    }

    if (rules_mod.verdict(r, pkt.state, pkt.id, @intCast(data.len)) == .drop) {
        log.warn("ruleset '{s}' dropped datagram id=0x{x} len={d} state={s}", .{
            r.name, pkt.id, data.len, pkt.state,
        });
        metrics.global.packetDropped(.rule_drop);
        return;
    }
    if (rules_mod.fieldRulesFor(r, pkt.state, pkt.id)) |fr| {
        rules_mod.validateFields(fr, pkt.payload) catch |e| {
            log.warn("ruleset '{s}' dropped datagram id=0x{x}: invalid fields: {s}", .{
                r.name, pkt.id, @errorName(e),
            });
            metrics.global.packetDropped(.field_invalid);
            return;
        };
    }

    var si = findSession(ctx, from);
    if (si == null) si = try createSession(ctx, from, now);
    const s = &ctx.sessions[si.?];

    if (now != s.window_start) {
        s.window_start = now;
        s.pkt_count = 0;
    }
    s.pkt_count += 1;
    if (s.pkt_count > r.rate_limit_packets_per_sec) {
        log.warn("rate limit exceeded ({d} pkt/s) from {f}, dropping", .{ r.rate_limit_packets_per_sec, from });
        metrics.global.packetDropped(.rate_limit);
        return;
    }
    s.last_seen = now;

    for (ctx.plugins, 0..) |*p, i| {
        const flow = if (i < max_plugin_flows) s.flows[i] else null;
        const pv = p.onPacket(flow, 0, pkt.id, 0, data);
        if (pv == 1) {
            log.warn("plugin '{s}' dropped datagram id=0x{x} len={d}", .{ p.impl.name, pkt.id, data.len });
            metrics.global.packetDropped(.plugin_drop);
            return;
        }
    }

    s.upstream_sock.send(ctx.listen_io, &ctx.upstream_addr, data) catch |e| {
        log.warn("upstream send failed: {s}", .{@errorName(e)});
    };
    metrics.global.packetPassed(data.len);
}

fn findSession(ctx: *UdpCtx, from: net.IpAddress) ?usize {
    for (ctx.sessions[0..ctx.n_sessions], 0..) |*s, i| {
        var a: [64]u8 = undefined;
        var b: [64]u8 = undefined;
        const as = std.mem.print(&a, "{f}", .{s.client}) catch continue;
        const bs = std.mem.print(&b, "{f}", .{from}) catch continue;
        if (std.mem.eql(u8, as, bs)) return i;
    }
    return null;
}

fn createSession(ctx: *UdpCtx, from: net.IpAddress, now: i64) !usize {
    if (ctx.n_sessions >= max_sessions) {
        // evict oldest
        var oldest: usize = 0;
        for (ctx.sessions[0..ctx.n_sessions], 0..) |*s, i| {
            if (s.last_seen < ctx.sessions[oldest].last_seen) oldest = i;
        }
        ctx.sessions[oldest].upstream_sock.close(ctx.listen_io);
        ctx.sessions[oldest].reassembler.deinit(ctx.alloc);
        _ = metrics.global.sessions_active.fetchSub(1, .seq_cst);
        ctx.sessions[oldest] = undefined;
        // compact: move last into slot
        ctx.n_sessions -= 1;
        ctx.sessions[oldest] = ctx.sessions[ctx.n_sessions];
    }
    const upstream_sock = try (net.IpAddress{ .ip4 = net.Ip4Address.unspecified(0) }).bind(ctx.listen_io, .{ .mode = .dgram, .protocol = .udp });
    const idx = ctx.n_sessions;
    ctx.n_sessions += 1;
    _ = metrics.global.sessions_active.fetchAdd(1, .seq_cst);
    ctx.sessions[idx] = .{
        .client = from,
        .upstream_sock = upstream_sock,
        .thread = undefined,
        .generation = std.atomic.Value(u64).init(ctx.next_generation.fetchAdd(1, .seq_cst) + 1),
        .last_seen = now,
        .pkt_count = 0,
        .window_start = now,
        .flows = undefined,
        .reassembler = .{
            .max_count = ctx.rules[0].max_split_fragments,
            .max_reassembled = ctx.rules[0].max_reassembled_bytes,
        },
    };
    @memset(&ctx.sessions[idx].flows, null);
    for (ctx.plugins, 0..) |*p, i| {
        if (i < max_plugin_flows) ctx.sessions[idx].flows[i] = p.flowOpen();
    }
    const gen = ctx.sessions[idx].generation.load(.seq_cst);
    const t = try std.Thread.spawn(.{}, responsePump, .{ ctx, idx, gen });
    ctx.sessions[idx].thread = t;
    return idx;
}

fn responsePump(ctx: *UdpCtx, idx: usize, my_gen: u64) void {
    var threaded: std.Io.Threaded = .init_single_threaded;
    defer threaded.deinit();
    const io = threaded.io();
    var buf: [max_datagram]u8 = undefined;
    outer: while (true) {
        // slot was evicted/reused by another client -> stop touching it
        if (ctx.sessions[idx].generation.load(.seq_cst) != my_gen) break;
        const msg = ctx.sessions[idx].upstream_sock.receive(io, &buf) catch break;
        if (!ctx.server_mode) {
            // client mode: validate server->client datagrams too
            const r = ctx.rules[0];
            const pkt = source.parseDatagram(msg.data[0..msg.data.len]) catch continue;
            if (rules_mod.verdict(r, pkt.state, pkt.id, @intCast(msg.data.len)) == .drop) continue;
            for (ctx.plugins, 0..) |*p, i| {
                const flow = if (i < max_plugin_flows) ctx.sessions[idx].flows[i] else null;
                if (p.onPacket(flow, 0, pkt.id, 1, msg.data[0..msg.data.len]) == 1) continue :outer;
            }
        }
        ctx.listen_sock.send(ctx.listen_io, &ctx.sessions[idx].client, msg.data[0..msg.data.len]) catch break;
    }
}
