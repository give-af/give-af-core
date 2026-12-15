const std = @import("std");

pub const State = enum(u8) {
    handshake = 0,
    status = 1,
    login = 2,
    play = 3,
    unknown = 255,
};

pub const max_varint_bytes = 5;

pub fn stateName(s: State) []const u8 {
    return switch (s) {
        .handshake => "handshake",
        .status => "status",
        .login => "login",
        .play => "play",
        .unknown => "unknown",
    };
}

pub fn stateFromName(name: []const u8) State {
    if (std.mem.eql(u8, name, "handshake")) return .handshake;
    if (std.mem.eql(u8, name, "status")) return .status;
    if (std.mem.eql(u8, name, "login")) return .login;
    if (std.mem.eql(u8, name, "play")) return .play;
    return .unknown;
}

pub const VarInt = struct { value: u32, len: usize };

pub fn readVarInt(buf: []const u8) !VarInt {
    var value: u64 = 0;
    var i: usize = 0;
    while (i < buf.len) : (i += 1) {
        const b = buf[i];
        value |= @as(u64, b & 0x7F) << @intCast(i * 7);
        if (b & 0x80 == 0) {
            if (value > std.math.maxInt(u32)) return error.VarIntOverflow;
            return .{ .value = @intCast(value), .len = i + 1 };
        }
        if (i + 1 >= max_varint_bytes) return error.MalformedVarInt;
    }
    return error.IncompleteVarInt;
}

pub fn writeVarInt(buf: []u8, value: u32) usize {
    var v = value;
    var n: usize = 0;
    while (true) {
        if (v < 0x80) {
            buf[n] = @intCast(v);
            n += 1;
            break;
        }
        buf[n] = @intCast((v & 0x7F) | 0x80);
        n += 1;
        v >>= 7;
    }
    return n;
}

pub const Handshake = struct {
    protocol_version: u32,
    server_address: []const u8,
    port: u16,
    next_state: State,
};

pub fn parseHandshake(payload: []const u8) !Handshake {
    const pv = try readVarInt(payload);
    var off = pv.len;
    if (off >= payload.len) return error.Truncated;
    const slen = try readVarInt(payload[off..]);
    off += slen.len;
    if (off + slen.value > payload.len) return error.Truncated;
    const addr = payload[off .. off + slen.value];
    off += slen.value;
    if (off + 2 > payload.len) return error.Truncated;
    const port = std.mem.readInt(u16, payload[off..][0..2], .big);
    off += 2;
    if (off >= payload.len) return error.Truncated;
    const ns = try readVarInt(payload[off..]);
    const state: State = switch (ns.value) {
        1 => .status,
        2 => .login,
        else => return error.InvalidNextState,
    };
    return .{
        .protocol_version = pv.value,
        .server_address = addr,
        .port = port,
        .next_state = state,
    };
}

test "varint roundtrip" {
    const cases = [_]u32{ 0, 1, 127, 128, 300, 2097151, 2147483647 };
    var buf: [5]u8 = undefined;
    for (cases) |v| {
        const n = writeVarInt(&buf, v);
        const r = try readVarInt(buf[0..n]);
        try std.testing.expectEqual(v, r.value);
        try std.testing.expectEqual(@as(usize, n), r.len);
    }
}

test "varint rejects overlong encoding" {
    const bad = [_]u8{ 0x80, 0x80, 0x80, 0x80, 0x80, 0x01 };
    try std.testing.expectError(error.MalformedVarInt, readVarInt(&bad));
}

test "varint rejects values beyond u32" {
    const bad = [_]u8{ 0xFF, 0xFF, 0xFF, 0xFF, 0x7F };
    try std.testing.expectError(error.VarIntOverflow, readVarInt(&bad));
}

test "varint incomplete" {
    const partial = [_]u8{0x80};
    try std.testing.expectError(error.IncompleteVarInt, readVarInt(&partial));
}

test "parse handshake packet" {
    var payload: [64]u8 = undefined;
    var off: usize = 0;
    off += writeVarInt(payload[off..], 767);
    const host = "localhost";
    off += writeVarInt(payload[off..], host.len);
    @memcpy(payload[off .. off + host.len], host);
    off += host.len;
    std.mem.writeInt(u16, payload[off..][0..2], 25565, .big);
    off += 2;
    off += writeVarInt(payload[off..], 2);

    const hs = try parseHandshake(payload[0..off]);
    try std.testing.expectEqual(@as(u32, 767), hs.protocol_version);
    try std.testing.expectEqualStrings("localhost", hs.server_address);
    try std.testing.expectEqual(@as(u16, 25565), hs.port);
    try std.testing.expectEqual(State.login, hs.next_state);
}

test "varint write/read boundary roundtrip" {
    const values = [_]u32{ 0, 1, 127, 128, 255, 300, 2097151, 2097152, std.math.maxInt(u32) };
    var buf: [8]u8 = undefined;
    for (values) |v| {
        const n = writeVarInt(&buf, v);
        const r = try readVarInt(buf[0..n]);
        try std.testing.expectEqual(v, r.value);
        try std.testing.expectEqual(n, r.len);
    }
}

test "parseHandshake rejects truncated payload" {
    try std.testing.expectError(error.IncompleteVarInt, parseHandshake(&.{0x00, 0xFF}));
    try std.testing.expectError(error.Truncated, parseHandshake(&.{0x00, 0x02, 0xFF, 0x03}));
}
