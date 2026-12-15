const std = @import("std");
const config = @import("config.zig");
const rules_mod = @import("rules.zig");
const dissector = @import("dissector.zig");
const minecraft = @import("minecraft.zig");
const plugin_mod = @import("plugin.zig");
const log = @import("log.zig");

pub const Direction = enum(u8) { client_to_server = 0, server_to_client = 1 };

const ConnCtx = struct {
    allocator: std.mem.Allocator,
    rules: []const rules_mod.Rules,
    plugins: []const plugin_mod.Plugin,
    state: std.atomic.Value(u32),
    pkt_count: std.atomic.Value(u32),
    window_start: std.atomic.Value(i64),
};

fn parseHostPort(s: []const u8) !struct { host: []const u8, port: u16 } {
    const idx = std.mem.lastIndexOfScalar(u8, s, ':') orelse return error.InvalidAddress;
    return .{
        .host = s[0..idx],
        .port = try std.fmt.parseInt(u16, s[idx + 1 ..], 10),
    };
}

pub fn run(
    allocator: std.mem.Allocator,
    cfg: config.Config,
    rules: []const rules_mod.Rules,
    plugins: []const plugin_mod.Plugin,
) !void {
    const lp = try parseHostPort(cfg.listen);
    const up = try parseHostPort(cfg.upstream);
    const listen_addr = try std.net.Address.parseIp(lp.host, lp.port);
    const upstream_addr = try std.net.Address.parseIp(up.host, up.port);
    var server = try listen_addr.listen(.{ .reuse_address = true });
    defer server.deinit();
    log.info("listening on {s}, forwarding to {s} (protocol={s})", .{ cfg.listen, cfg.upstream, cfg.protocol });
    while (true) {
        const client = try server.accept();
        const t = std.Thread.spawn(.{}, handleConnection, .{
            allocator, client, upstream_addr, rules, plugins,
        }) catch {
            client.close();
            continue;
        };
        t.detach();
    }
}

fn handleConnection(
    allocator: std.mem.Allocator,
    client: std.net.Stream,
    upstream_addr: std.net.Address,
    rules: []const rules_mod.Rules,
    plugins: []const plugin_mod.Plugin,
) void {
    defer client.close();
    const upstream = std.net.tcpConnectToAddress(allocator, upstream_addr, .{}) catch |e| {
        log.err("upstream connect failed: {s}", .{@errorName(e)});
        return;
    };
    defer upstream.close();
    var ctx = ConnCtx{
        .allocator = allocator,
        .rules = rules,
        .plugins = plugins,
        .state = std.atomic.Value(u32).init(@as(u32, @intFromEnum(minecraft.State.handshake))),
        .pkt_count = std.atomic.Value(u32).init(0),
        .window_start = std.atomic.Value(i64).init(std.time.timestamp()),
    };
    var t1 = std.Thread.spawn(.{}, pump, .{ &ctx, client, upstream, .client_to_server }) catch return;
    var t2 = std.Thread.spawn(.{}, pump, .{ &ctx, upstream, client, .server_to_client }) catch {
        t1.join();
        return;
    };
    t1.join();
    t2.join();
}

fn pump(ctx: *ConnCtx, from: std.net.Stream, to: std.net.Stream, dir: Direction) void {
    _ = dir;
    var parser = dissector.Parser.init(ctx.allocator);
    defer parser.deinit();
    var buf: [65536]u8 = undefined;
    const r = ctx.rules[0];
    while (true) {
        const n = from.read(&buf) catch break;
        if (n == 0) break;
        if (!inspectAndForward(ctx, &parser, r, buf[0..n], to)) break;
    }
}

fn inspectAndForward(
    ctx: *ConnCtx,
    parser: *dissector.Parser,
    r: rules_mod.Rules,
    chunk: []const u8,
    to: std.net.Stream,
) bool {
    parser.feed(chunk) catch return false;
    const state: minecraft.State = @enumFromInt(ctx.state.load(.seq_cst));
    while (true) {
        const frame = parser.nextFrame(r.max_frame_bytes) catch |e| {
            log.warn("closing connection, parse error: {s}", .{@errorName(e)});
            return false;
        } orelse break;

        const now = std.time.timestamp();
        if (now != ctx.window_start.load(.seq_cst)) {
            ctx.window_start.store(now, .seq_cst);
            ctx.pkt_count.store(0, .seq_cst);
        }
        const count = ctx.pkt_count.fetchAdd(1, .seq_cst) + 1;
        if (count > r.rate_limit_packets_per_sec) {
            log.warn("rate limit exceeded ({d} pkt/s), closing connection", .{r.rate_limit_packets_per_sec});
            return false;
        }

        const v = rules_mod.verdict(r, state, frame.packet_id, @intCast(frame.raw.len));
        if (v == .drop) {
            log.warn("ruleset '{s}' dropped packet id=0x{x} len={d} state={s}", .{
                r.name, frame.packet_id, frame.raw.len, @tagName(state),
            });
            return false;
        }

        if (state == .handshake and frame.packet_id == 0) {
            if (minecraft.parseHandshake(frame.payload)) |hs| {
                ctx.state.store(@as(u32, @intFromEnum(hs.next_state)), .seq_cst);
                log.info("handshake: protocol={d} next_state={s}", .{ hs.protocol_version, @tagName(hs.next_state) });
            } else |_| {}
        }

        to.writeAll(frame.raw) catch return false;
        parser.compact();
    }
    return true;
}
