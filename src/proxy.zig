const std = @import("std");
const config = @import("config.zig");
const netutil = @import("netutil.zig");
const rules_mod = @import("rules.zig");
const dissector = @import("dissector.zig");
const minecraft = @import("minecraft.zig");
const plugin_mod = @import("plugin.zig");
const log = @import("log.zig");
const metrics = @import("metrics.zig");

const net = std.Io.net;

pub const Direction = enum(u8) { client_to_server = 0, server_to_client = 1 };

const max_plugin_flows = 16;

const ConnCtx = struct {
    rules: []const rules_mod.Rules,
    plugins: []const plugin_mod.Plugin,
    flows: [max_plugin_flows]?*anyopaque,
    state: std.atomic.Value(u32),
    pkt_count: std.atomic.Value(u32),
    window_start: std.atomic.Value(i64),
    rl_lock: std.atomic.Value(u8),
};

/// Returns true if the packet is within the rate limit. Serialized with a
/// spinlock so the window reset + counter increment are atomic across the
/// c2s and s2c pump threads.
fn rateLimitTick(ctx: *ConnCtx, now: i64, limit: u32) bool {
    while (ctx.rl_lock.cmpxchgWeak(0, 1, .seq_cst, .seq_cst) != null) {}
    defer _ = ctx.rl_lock.cmpxchgStrong(1, 0, .seq_cst, .seq_cst);
    if (now != ctx.window_start.load(.seq_cst)) {
        ctx.window_start.store(now, .seq_cst);
        ctx.pkt_count.store(0, .seq_cst);
    }
    const count = ctx.pkt_count.load(.seq_cst) + 1;
    ctx.pkt_count.store(count, .seq_cst);
    return count <= limit;
}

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
    var server = try listen_addr.listen(io, .{ .reuse_address = true });
    defer server.deinit(io);
    const server_mode = std.mem.eql(u8, cfg.mode, "server");
    log.info("listening on {s}, forwarding to {s} (protocol={s}, transport=tcp, mode={s})", .{
        cfg.listen, cfg.upstream, cfg.protocol, cfg.mode,
    });
    while (true) {
        const client = try server.accept(io);
        const t = std.Thread.spawn(.{}, handleConnection, .{
            allocator, client, upstream_addr, rules, plugins, server_mode,
        }) catch {
            client.close(io);
            continue;
        };
        t.detach();
    }
}

fn handleConnection(
    allocator: std.mem.Allocator,
    client: net.Stream,
    upstream_addr: net.IpAddress,
    rules: []const rules_mod.Rules,
    plugins: []const plugin_mod.Plugin,
    server_mode: bool,
) void {
    var threaded: std.Io.Threaded = .init_single_threaded;
    defer threaded.deinit();
    const io = threaded.io();
    defer client.close(io);
    const upstream = upstream_addr.connect(io, .{ .mode = .stream }) catch |e| {
        log.err("upstream connect failed: {s}", .{@errorName(e)});
        return;
    };
    var ctx = ConnCtx{
        .rules = rules,
        .plugins = plugins,
        .flows = undefined,
        .state = std.atomic.Value(u32).init(@as(u32, @intFromEnum(minecraft.State.handshake))),
        .pkt_count = std.atomic.Value(u32).init(0),
        .window_start = std.atomic.Value(i64).init(std.Io.Clock.real.now(io).toSeconds()),
        .rl_lock = std.atomic.Value(u8).init(0),
    };
    @memset(&ctx.flows, null);
    for (plugins, 0..) |*p, i| {
        if (i < max_plugin_flows) ctx.flows[i] = p.flowOpen();
    }
    defer for (plugins, 0..) |*p, i| {
        if (i < max_plugin_flows) p.flowClose(ctx.flows[i]);
    };
    _ = metrics.global.connections_active.fetchAdd(1, .seq_cst);
    var t1 = std.Thread.spawn(.{}, pump, .{ allocator, client, upstream, &ctx, .client_to_server, true }) catch return;
    var t2 = std.Thread.spawn(.{}, pump, .{ allocator, upstream, client, &ctx, .server_to_client, !server_mode }) catch {
        upstream.shutdown(io, .both) catch {};
        t1.join();
        upstream.close(io);
        return;
    };
    t1.join();
    upstream.shutdown(io, .both) catch {}; // unblock the s2c pump without EBADF
    t2.join();
    upstream.close(io);
    _ = metrics.global.connections_active.fetchSub(1, .seq_cst);
}

fn pump(
    allocator: std.mem.Allocator,
    from: net.Stream,
    to: net.Stream,
    ctx: *ConnCtx,
    dir: Direction,
    inspect: bool,
) void {
    _ = dir;
    var threaded: std.Io.Threaded = .init_single_threaded;
    defer threaded.deinit();
    const io = threaded.io();

    var rbuf: [65536]u8 = undefined;
    var reader = from.reader(io, &rbuf);
    var wbuf: [65536]u8 = undefined;
    var writer = to.writer(io, &wbuf);

    if (!inspect) {
        // server mode, server->client direction: trusted, forward raw
        while (true) {
            const chunk = reader.interface.peekGreedy(1) catch break;
            if (chunk.len == 0) break;
            writer.interface.writeAll(chunk) catch break;
            writer.interface.flush() catch break;
            reader.interface.toss(chunk.len);
        }
        return;
    }

    const r = ctx.rules[0];
    const pbuf = allocator.alloc(u8, @as(usize, r.max_frame_bytes) + 8) catch return;
    defer allocator.free(pbuf);
    var parser = dissector.Parser.init(pbuf);

    while (true) {
        const chunk = reader.interface.peekGreedy(1) catch break;
        if (chunk.len == 0) break;
        if (inspectAndForward(ctx, io, &parser, r, chunk, &writer.interface)) {
            reader.interface.toss(chunk.len);
        } else {
            break;
        }
    }
}

fn inspectAndForward(
    ctx: *ConnCtx,
    io: std.Io,
    parser: *dissector.Parser,
    r: rules_mod.Rules,
    chunk: []const u8,
    writer: *std.Io.Writer,
) bool {
    parser.feed(chunk) catch return false;
    const state: minecraft.State = @enumFromInt(ctx.state.load(.seq_cst));
    while (true) {
        const frame = parser.nextFrame(r.max_frame_bytes) catch |e| {
            log.warn("closing connection, parse error: {s}", .{@errorName(e)});
            metrics.global.packetDropped(.parse_error);
            return false;
        } orelse break;

        const now = std.Io.Clock.real.now(io).toSeconds();
        if (!rateLimitTick(ctx, now, r.rate_limit_packets_per_sec)) {
            log.warn("rate limit exceeded ({d} pkt/s), closing connection", .{r.rate_limit_packets_per_sec});
            metrics.global.packetDropped(.rate_limit);
            return false;
        }

        const state_name = minecraft.stateName(state);
        const v = rules_mod.verdict(r, state_name, frame.packet_id, @intCast(frame.raw.len));
        if (v == .drop) {
            log.warn("ruleset '{s}' dropped packet id=0x{x} len={d} state={s}", .{
                r.name, frame.packet_id, frame.raw.len, @tagName(state),
            });
            metrics.global.packetDropped(.rule_drop);
            return false;
        }

        if (rules_mod.fieldRulesFor(r, state_name, frame.packet_id)) |fr| {
            rules_mod.validateFields(fr, frame.payload) catch |e| {
                log.warn("ruleset '{s}' dropped packet id=0x{x} ({s}): invalid fields: {s}", .{
                    r.name, frame.packet_id, fr.packet_name orelse "?", @errorName(e),
                });
                metrics.global.packetDropped(.field_invalid);
                return false;
            };
        }

        for (ctx.plugins, 0..) |*p, i| {
            const flow = if (i < max_plugin_flows) ctx.flows[i] else null;
            const pv = p.onPacket(flow, @intFromEnum(state), frame.packet_id, @intFromEnum(Direction.client_to_server), frame.raw);
            if (pv == 1) {
                log.warn("plugin '{s}' dropped packet id=0x{x} len={d}", .{ p.impl.name, frame.packet_id, frame.raw.len });
                metrics.global.packetDropped(.plugin_drop);
                return false;
            }
        }

        if (state == .handshake and frame.packet_id == 0) {
            if (minecraft.parseHandshake(frame.payload)) |hs| {
                ctx.state.store(@as(u32, @intFromEnum(hs.next_state)), .seq_cst);
                log.info("handshake: protocol={d} next_state={s}", .{ hs.protocol_version, @tagName(hs.next_state) });
            } else |_| {}
        }

        writer.writeAll(frame.raw) catch return false;
        writer.flush() catch return false;
        metrics.global.packetPassed(frame.raw.len);
        parser.compact();
    }
    return true;
}
