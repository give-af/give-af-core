const std = @import("std");
const log = @import("log.zig");
const netutil = @import("netutil.zig");

const net = std.Io.net;

pub const DropReason = enum {
    parse_error,
    rule_drop,
    field_invalid,
    rate_limit,
    plugin_drop,
    malformed_datagram,
    split_invalid,
};

pub fn reasonName(r: DropReason) []const u8 {
    return switch (r) {
        .parse_error => "parse_error",
        .rule_drop => "rule_drop",
        .field_invalid => "field_invalid",
        .rate_limit => "rate_limit",
        .plugin_drop => "plugin_drop",
        .malformed_datagram => "malformed_datagram",
        .split_invalid => "split_invalid",
    };
}

pub const Metrics = struct {
    packets_total: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    bytes_total: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    packets_dropped: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    drops_by_reason: [7]std.atomic.Value(u64) = initDrops(),
    connections_active: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    sessions_active: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),

    pub fn packetPassed(self: *Metrics, bytes: u64) void {
        _ = self.packets_total.fetchAdd(1, .seq_cst);
        _ = self.bytes_total.fetchAdd(bytes, .seq_cst);
    }

    pub fn packetDropped(self: *Metrics, reason: DropReason) void {
        _ = self.packets_dropped.fetchAdd(1, .seq_cst);
        _ = self.drops_by_reason[@intFromEnum(reason)].fetchAdd(1, .seq_cst);
    }
};

fn initDrops() [7]std.atomic.Value(u64) {
    var a: [7]std.atomic.Value(u64) = undefined;
    for (&a) |*x| x.* = std.atomic.Value(u64).init(0);
    return a;
}

pub var global: Metrics = .{};

/// Renders counters in Prometheus text exposition format.
pub fn render(buf: []u8) []const u8 {
    var off: usize = 0;
    const g = &global;
    off += (std.mem.print(buf[off..], "# HELP give_af_packets_total Packets processed.\n# TYPE give_af_packets_total counter\ngive_af_packets_total {d}\n", .{g.packets_total.load(.seq_cst)}) catch return buf[0..off]).len;
    off += (std.mem.print(buf[off..], "# HELP give_af_bytes_total Bytes processed.\n# TYPE give_af_bytes_total counter\ngive_af_bytes_total {d}\n", .{g.bytes_total.load(.seq_cst)}) catch return buf[0..off]).len;
    off += (std.mem.print(buf[off..], "# HELP give_af_packets_dropped_total Packets dropped.\n# TYPE give_af_packets_dropped_total counter\ngive_af_packets_dropped_total {d}\n", .{g.packets_dropped.load(.seq_cst)}) catch return buf[0..off]).len;
    for (0..7) |i| {
        const reason: DropReason = @enumFromInt(i);
        off += (std.mem.print(buf[off..], "give_af_drops_total{{reason=\"{s}\"}} {d}\n", .{ reasonName(reason), g.drops_by_reason[i].load(.seq_cst) }) catch return buf[0..off]).len;
    }
    off += (std.mem.print(buf[off..], "give_af_connections_active {d}\n", .{g.connections_active.load(.seq_cst)}) catch return buf[0..off]).len;
    off += (std.mem.print(buf[off..], "give_af_sessions_active {d}\n", .{g.sessions_active.load(.seq_cst)}) catch return buf[0..off]).len;
    return buf[0..off];
}

/// Starts a minimal HTTP server exposing /metrics (Prometheus format).
pub fn startServer(allocator: std.mem.Allocator, io: std.Io, addr_str: []const u8, family: netutil.Family) !void {
    const addr = try netutil.parseAddrChecked(addr_str, family);
    var server = try addr.listen(io, .{ .reuse_address = true });
    const t = try std.Thread.spawn(.{}, serveLoop, .{ allocator, &server, io });
    t.detach();
    log.info("metrics endpoint on http://{s}/metrics", .{addr_str});
}

fn serveLoop(allocator: std.mem.Allocator, server: *net.Server, io: std.Io) void {
    while (true) {
        const stream = server.accept(io) catch continue;
        const t = std.Thread.spawn(.{}, handleHttp, .{ allocator, stream, io }) catch {
            stream.close(io);
            continue;
        };
        t.detach();
    }
}

fn handleHttp(allocator: std.mem.Allocator, stream: net.Stream, io: std.Io) void {
    defer stream.close(io);
    var rbuf: [4096]u8 = undefined;
    var reader = stream.reader(io, &rbuf);
    const req = reader.interface.peekGreedy(1) catch return;
    if (got0: {
        const nl = std.mem.indexOfScalar(u8, req, '\n') orelse break :got0 false;
        break :got0 std.mem.indexOf(u8, req[0..nl], "/metrics") != null;
    }) {
        var body_buf: [8192]u8 = undefined;
        const body = render(&body_buf);
        var wbuf: [1024]u8 = undefined;
        var writer = stream.writer(io, &wbuf);
        writer.interface.print("HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}", .{ body.len, body }) catch return;
        writer.interface.flush() catch return;
    } else {
        var wbuf: [256]u8 = undefined;
        var writer = stream.writer(io, &wbuf);
        writer.interface.writeAll("HTTP/1.0 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n") catch return;
        writer.interface.flush() catch return;
    }
    _ = allocator;
}

test "render contains counters" {
    global.packetPassed(100);
    global.packetDropped(.rule_drop);
    var buf: [8192]u8 = undefined;
    const out = render(&buf);
    try std.testing.expect(std.mem.indexOf(u8, out, "give_af_packets_total") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "give_af_drops_total{reason=\"rule_drop\"}") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "give_af_sessions_active") != null);
}

test "drop counters increment per reason" {
    const r: DropReason = .rate_limit;
    const i = @intFromEnum(r);
    const before = global.drops_by_reason[i].load(.seq_cst);
    const before_total = global.packets_dropped.load(.seq_cst);
    global.packetDropped(r);
    try std.testing.expectEqual(before + 1, global.drops_by_reason[i].load(.seq_cst));
    try std.testing.expectEqual(before_total + 1, global.packets_dropped.load(.seq_cst));
}

test "render includes every drop reason label" {
    var buf: [8192]u8 = undefined;
    const out = render(&buf);
    for (0..7) |i| {
        const reason: DropReason = @enumFromInt(i);
        var needle_buf: [64]u8 = undefined;
        const needle = std.mem.print(&needle_buf, "reason=\"{s}\"", .{reasonName(reason)}) catch return error.NoSpaceLeft;
        try std.testing.expect(std.mem.indexOf(u8, out, needle) != null);
    }
}
