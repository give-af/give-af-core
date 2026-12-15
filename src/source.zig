const std = @import("std");

/// Source engine UDP datagram.
/// Single (unsplit) packets start with 0xFFFFFFFF (little-endian), followed
/// by a 1-byte packet id. Split packets start with 0xFFFFFFFE and carry a
/// fragmentation header; v1 rejects them (they are the classic attack
/// vector for the known fragmented-packet memory corruptions).
pub const Packet = struct {
    id: u32,
    payload: []const u8,
    state: []const u8,
};

pub const single_header: u32 = 0xFFFFFFFF;
pub const split_header: u32 = 0xFFFFFFFE;
pub const a2s_info: u8 = 0x54; // 'T'

pub fn parseDatagram(d: []const u8) !Packet {
    if (d.len < 5) return error.DatagramTooShort;
    const header = std.mem.readInt(u32, d[0..4], .little);
    switch (header) {
        single_header => {
            const id = d[4];
            const state: []const u8 = if (id == a2s_info) "query" else "play";
            return .{ .id = id, .payload = d[5..], .state = state };
        },
        split_header => return error.SplitPacketRejected,
        else => return error.UnknownHeader,
    }
}

test "parses single packet" {
    const d = [_]u8{ 0xFF, 0xFF, 0xFF, 0xFF, 0x2A, 1, 2, 3 };
    const p = try parseDatagram(&d);
    try std.testing.expectEqual(@as(u32, 0x2A), p.id);
    try std.testing.expectEqualStrings("play", p.state);
    try std.testing.expectEqualSlices(u8, &.{ 1, 2, 3 }, p.payload);
}

test "A2S_INFO maps to query state" {
    const d = [_]u8{ 0xFF, 0xFF, 0xFF, 0xFF, 0x54, 'x' };
    const p = try parseDatagram(&d);
    try std.testing.expectEqualStrings("query", p.state);
}

test "rejects short, split, and unknown datagrams" {
    try std.testing.expectError(error.DatagramTooShort, parseDatagram(&.{ 0xFF, 0xFF, 0xFF }));
    try std.testing.expectError(error.SplitPacketRejected, parseDatagram(&.{ 0xFE, 0xFF, 0xFF, 0xFF, 0x00 }));
    try std.testing.expectError(error.UnknownHeader, parseDatagram(&.{ 0x01, 0x02, 0x03, 0x04, 0x00 }));
}
