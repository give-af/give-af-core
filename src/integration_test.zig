const std = @import("std");
const config = @import("config.zig");
const rules_mod = @import("rules.zig");
const proxy = @import("proxy.zig");
const minecraft = @import("minecraft.zig");

const net = std.Io.net;

const listen_port: u16 = 29571;
const upstream_port: u16 = 29572;

var upstream_received: [8192]u8 = undefined;
var upstream_len: std.atomic.Value(usize) = std.atomic.Value(usize).init(0);

fn spinUntil(ok: bool, max: usize) bool {
    var i: usize = 0;
    while (!ok) {
        i += 1;
        if (i > max) return false;
    }
    return true;
}

fn upstreamServer() void {
    var threaded: std.Io.Threaded = .init_single_threaded;
    defer threaded.deinit();
    const io = threaded.io();
    const addr = net.IpAddress.parseIp4("127.0.0.1", upstream_port) catch return;
    var server = addr.listen(io, .{ .reuse_address = true }) catch return;
    defer server.deinit(io);
    const stream = server.accept(io) catch return;
    defer stream.close(io);
    var buf: [8192]u8 = undefined;
    var reader = stream.reader(io, &buf);
    while (true) {
        const chunk = reader.interface.peekGreedy(1) catch break;
        if (chunk.len == 0) break;
        const cur = upstream_len.load(.seq_cst);
        const n = @min(chunk.len, upstream_received.len - cur);
        @memcpy(upstream_received[cur..][0..n], chunk[0..n]);
        upstream_len.store(cur + n, .seq_cst);
        reader.interface.toss(chunk.len);
    }
}

fn proxyThread(io: std.Io, cfg: config.Config, rl: rules_mod.RulesList) void {
    proxy.run(std.heap.page_allocator, io, cfg, rl.slice(), &.{}, .any) catch {};
}

fn buildHandshakeFrame(buf: []u8) []u8 {
    var body: [64]u8 = undefined;
    var off: usize = 0;
    body[off] = 0; // packet id: handshake
    off += 1;
    off += minecraft.writeVarInt(body[off..], 767);
    const host = "localhost";
    off += minecraft.writeVarInt(body[off..], host.len);
    @memcpy(body[off..][0..host.len], host);
    off += host.len;
    std.mem.writeInt(u16, body[off..][0..2], 25565, .big);
    off += 2;
    off += minecraft.writeVarInt(body[off..], 2); // next state: login
    const fl = minecraft.writeVarInt(buf, @intCast(off));
    @memcpy(buf[fl..][0..off], body[0..off]);
    return buf[0 .. fl + off];
}

fn buildFrame(buf: []u8, id: u8, payload_len: usize) []u8 {
    var body: [16]u8 = undefined;
    body[0] = id;
    @memset(body[1..][0..payload_len], 0x41);
    const off: usize = 1 + payload_len;
    const fl = minecraft.writeVarInt(buf, @intCast(off));
    @memcpy(buf[fl..][0..off], body[0..off]);
    return buf[0 .. fl + off];
}

test "tcp proxy: forwards valid packets, drops invalid ones" {
    const ut = std.Thread.spawn(.{}, upstreamServer, .{}) catch return error.SkipZigTest;
    ut.detach();

    var rl: rules_mod.RulesList = .{ .items = undefined };
    rl.items[0] = .{
        .name = "test",
        .max_frame_bytes = 4096,
        .states = &.{
            .{ .name = "handshake", .max_bytes = 1024, .allowed_ids = &.{0} },
            .{ .name = "login", .max_bytes = 4096, .allowed_ids = &.{0, 1, 2, 3} },
            .{ .name = "play", .max_bytes = 4096 },
        },
    };
    rl.len = 1;

    const cfg = config.Config{
        .listen = "127.0.0.1:29571",
        .upstream = "127.0.0.1:29572",
        .protocol = "minecraft",
        .transport = "tcp",
        .mode = "client",
        .rules_dir = "unused",
    };

    var threaded: std.Io.Threaded = .init_single_threaded;
    defer threaded.deinit();
    const io = threaded.io();
    const pt = std.Thread.spawn(.{}, proxyThread, .{ io, cfg, rl }) catch return error.SkipZigTest;
    pt.detach();

    const caddr = try net.IpAddress.parseIp4("127.0.0.1", listen_port);

    // --- connection 1: invalid handshake (id 9 not allowed) -> dropped/closed
    var c1: ?net.Stream = null;
    var tries: usize = 0;
    while (tries < 200) : (tries += 1) {
        c1 = caddr.connect(io, .{ .mode = .stream }) catch null;
        if (c1 != null) break;
    }
    try std.testing.expect(c1 != null);
    defer c1.?.close(io);
    var wbuf1: [256]u8 = undefined;
    var w1 = c1.?.writer(io, &wbuf1);
    var fbuf1: [256]u8 = undefined;
    const bad = buildFrame(&fbuf1, 9, 4);
    try w1.interface.writeAll(bad);
    try w1.interface.flush();
    var rbuf1: [256]u8 = undefined;
    var r1 = c1.?.reader(io, &rbuf1);
    const got1 = r1.interface.peekGreedy(1) catch return; // EOF/error expected
    try std.testing.expectEqual(@as(usize, 0), got1.len);

    // --- connection 2: valid handshake + login packet -> forwarded upstream
    const c2 = try caddr.connect(io, .{ .mode = .stream });
    defer c2.close(io);
    var wbuf2: [256]u8 = undefined;
    var w2 = c2.writer(io, &wbuf2);
    var fbuf2: [256]u8 = undefined;
    const hs = buildHandshakeFrame(&fbuf2);
    try w2.interface.writeAll(hs);
    const pkt = buildFrame(&fbuf2, 0x00, 8);
    try w2.interface.writeAll(pkt);
    try w2.interface.flush();

    // wait for upstream to receive both frames
    const expected = hs.len + pkt.len;
    _ = spinUntil(upstream_len.load(.seq_cst) >= expected, 100_000_000);
    try std.testing.expect(upstream_len.load(.seq_cst) >= expected);
    const got = upstream_received[0..upstream_len.load(.seq_cst)];
    try std.testing.expectEqualSlices(u8, hs, got[0..hs.len]);
    try std.testing.expectEqualSlices(u8, pkt, got[hs.len..]);
}

const udp_proxy = @import("udp_proxy.zig");
const source = @import("source.zig");

const udp_listen_port: u16 = 29581;
const udp_upstream_port: u16 = 29582;

var udp_upstream_received: [8192]u8 = undefined;
var udp_upstream_len: std.atomic.Value(usize) = std.atomic.Value(usize).init(0);

fn udpUpstreamServer() void {
    var threaded: std.Io.Threaded = .init_single_threaded;
    defer threaded.deinit();
    const io = threaded.io();
    const addr = net.IpAddress.parseIp4("127.0.0.1", udp_upstream_port) catch return;
    const sock = addr.bind(io, .{ .mode = .dgram, .protocol = .udp }) catch return;
    defer sock.close(io);
    var buf: [8192]u8 = undefined;
    while (true) {
        const msg = sock.receive(io, &buf) catch break;
        const cur = udp_upstream_len.load(.seq_cst);
        const n = @min(msg.data.len, udp_upstream_received.len - cur);
        @memcpy(udp_upstream_received[cur..][0..n], msg.data[0..n]);
        udp_upstream_len.store(cur + n, .seq_cst);
    }
}

fn buildA2SInfo() [64]u8 {
    var d: [64]u8 = undefined;
    std.mem.writeInt(u32, d[0..4], source.single_header, .little);
    d[4] = source.a2s_info;
    const q = "Source Engine Query\x00";
    @memcpy(d[5..][0..q.len], q);
    return d;
}

test "udp proxy: forwards valid datagram, drops invalid one" {
    const ut = std.Thread.spawn(.{}, udpUpstreamServer, .{}) catch return error.SkipZigTest;
    ut.detach();

    var rl: rules_mod.RulesList = .{ .items = undefined };
    rl.items[0] = .{
        .name = "src",
        .protocol = "source",
        .max_frame_bytes = 2048,
        .states = &.{
            .{ .name = "query", .max_bytes = 2048, .allowed_ids = &.{source.a2s_info} },
            .{ .name = "play", .max_bytes = 2048 },
        },
    };
    rl.len = 1;

    const cfg = config.Config{
        .listen = "127.0.0.1:29581",
        .upstream = "127.0.0.1:29582",
        .protocol = "source",
        .transport = "udp",
        .mode = "server",
        .rules_dir = "unused",
    };

    var threaded: std.Io.Threaded = .init_single_threaded;
    defer threaded.deinit();
    const io = threaded.io();
    const pt = std.Thread.spawn(.{}, struct {
        fn run(io2: std.Io, c: config.Config, r: rules_mod.RulesList) void {
            udp_proxy.run(std.heap.page_allocator, io2, c, r.slice(), &.{}, .any) catch {};
        }
    }.run, .{ io, cfg, rl }) catch return error.SkipZigTest;
    pt.detach();

    const listen_addr = try net.IpAddress.parseIp4("127.0.0.1", udp_listen_port);
    const sock = try (net.IpAddress{ .ip4 = net.Ip4Address.unspecified(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer sock.close(io);

    // invalid datagram (bad header) -> dropped, never reaches upstream
    var bad: [8]u8 = @splat(0x42);
    _ = try sock.send(io, &listen_addr, &bad);

    // valid A2S_INFO datagram -> forwarded; retry because the proxy may not
    // have bound the listen port yet (UDP sends to an unbound port are lost)
    const good = buildA2SInfo();
    const good_len = 5 + "Source Engine Query\x00".len;
    var ok = false;
    var tries: usize = 0;
    while (tries < 200) : (tries += 1) {
        _ = try sock.send(io, &listen_addr, good[0..good_len]);
        var i: usize = 0;
        while (i < 1_000_000) : (i += 1) {
            if (udp_upstream_len.load(.seq_cst) >= good_len) break;
        }
        if (udp_upstream_len.load(.seq_cst) >= good_len) {
            ok = true;
            break;
        }
    }
    try std.testing.expect(ok);
    try std.testing.expectEqualSlices(u8, good[0..good_len], udp_upstream_received[0..good_len]);
}
