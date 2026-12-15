const std = @import("std");
const minecraft = @import("minecraft.zig");

pub const Frame = struct {
    packet_id: u32,
    payload: []const u8,
    raw: []const u8,
};

/// Streaming frame parser over a fixed-capacity buffer (bounded memory, no
/// dynamic allocation on the hot path).
pub const Parser = struct {
    buf: []u8,
    len: usize = 0,
    consumed: usize = 0,

    pub fn init(buf: []u8) Parser {
        return .{ .buf = buf };
    }

    pub fn feed(self: *Parser, data: []const u8) !void {
        if (self.len + data.len > self.buf.len) return error.BufferFull;
        @memcpy(self.buf[self.len..][0..data.len], data);
        self.len += data.len;
    }

    pub fn nextFrame(self: *Parser, max_frame: u32) !?Frame {
        if (self.consumed >= self.len) return null;
        const avail = self.buf[self.consumed..self.len];
        const len = minecraft.readVarInt(avail) catch |e| switch (e) {
            error.IncompleteVarInt => return null,
            else => return e,
        };
        if (len.value == 0) return error.EmptyFrame;
        if (len.value > max_frame) return error.FrameTooLarge;
        if (avail.len < len.len + len.value) return null;
        const body = avail[len.len .. len.len + len.value];
        const pid = try minecraft.readVarInt(body);
        self.consumed += len.len + len.value;
        return Frame{
            .packet_id = pid.value,
            .payload = body[pid.len..],
            .raw = avail[0 .. len.len + len.value],
        };
    }

    pub fn compact(self: *Parser) void {
        if (self.consumed == 0) return;
        const remaining = self.buf[self.consumed..self.len];
        std.mem.copyForwards(u8, self.buf[0..remaining.len], remaining);
        self.len = remaining.len;
        self.consumed = 0;
    }
};

test "parses frame split across chunks" {
    var backing: [64]u8 = undefined;
    var p = Parser.init(&backing);
    const raw = [_]u8{ 5, 0x00, 1, 2, 3, 4 };
    try p.feed(raw[0..3]);
    try std.testing.expect((try p.nextFrame(1024)) == null);
    try p.feed(raw[3..]);
    const f = (try p.nextFrame(1024)).?;
    try std.testing.expectEqual(@as(u32, 0), f.packet_id);
    try std.testing.expectEqualSlices(u8, &.{ 1, 2, 3, 4 }, f.payload);
    p.compact();
    try std.testing.expect((try p.nextFrame(1024)) == null);
}

test "oversized frame is rejected" {
    var backing: [64]u8 = undefined;
    var p = Parser.init(&backing);
    try p.feed(&.{ 0xFF, 0xFF, 0x7F });
    try std.testing.expectError(error.FrameTooLarge, p.nextFrame(1024));
}

test "multiple frames in one chunk" {
    var backing: [64]u8 = undefined;
    var p = Parser.init(&backing);
    try p.feed(&.{ 2, 1, 0xAA, 2, 2, 0xBB });
    const f1 = (try p.nextFrame(1024)).?;
    try std.testing.expectEqual(@as(u32, 1), f1.packet_id);
    try std.testing.expectEqualSlices(u8, &.{0xAA}, f1.payload);
    const f2 = (try p.nextFrame(1024)).?;
    try std.testing.expectEqual(@as(u32, 2), f2.packet_id);
    try std.testing.expect((try p.nextFrame(1024)) == null);
}

test "frame exactly at max size is accepted" {
    var backing: [64]u8 = undefined;
    var p = Parser.init(&backing);
    try p.feed(&.{ 4, 7, 1, 2, 3 });
    const f = (try p.nextFrame(4)).?;
    try std.testing.expectEqual(@as(u32, 7), f.packet_id);
    try std.testing.expectEqualSlices(u8, &.{ 1, 2, 3 }, f.payload);
}

test "zero-length frame is rejected" {
    var backing: [64]u8 = undefined;
    var p = Parser.init(&backing);
    try p.feed(&.{0});
    try std.testing.expectError(error.EmptyFrame, p.nextFrame(1024));
}

test "feed beyond buffer capacity is rejected" {
    var backing: [8]u8 = undefined;
    var p = Parser.init(&backing);
    try p.feed(&.{ 1, 2, 3, 4, 5, 6, 7, 8 });
    try std.testing.expectError(error.BufferFull, p.feed(&.{9}));
}
