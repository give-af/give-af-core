const std = @import("std");

/// Source engine UDP datagram.
/// Single (unsplit) packets:  int32 0xFFFFFFFF (LE), u8 packet id, payload.
/// Split packets:             int32 0xFFFFFFFE (LE), u8 packet id,
///                            u16 split id, u16 split count, u16 fragment index, payload.
pub const Packet = struct {
    id: u32,
    payload: []const u8,
    state: []const u8,
};

pub const single_header: u32 = 0xFFFFFFFF;
pub const split_header: u32 = 0xFFFFFFFE;
pub const a2s_info: u8 = 0x54; // 'T'

pub const SplitHeader = struct {
    id: u8,
    split_id: u16,
    split_count: u16,
    frag_index: u16,
    fragment: []const u8,
};

pub const DatagramKind = union(enum) {
    single: Packet,
    split: SplitHeader,
    invalid: void,
};

pub fn parseDatagramHeader(d: []const u8) DatagramKind {
    if (d.len < 5) return .invalid;
    const header = std.mem.readInt(u32, d[0..4], .little);
    switch (header) {
        single_header => {
            const id = d[4];
            const state: []const u8 = if (id == a2s_info) "query" else "play";
            return .{ .single = .{ .id = id, .payload = d[5..], .state = state } };
        },
        split_header => {
            if (d.len < 11) return .invalid;
            return .{ .split = .{
                .id = d[4],
                .split_id = std.mem.readInt(u16, d[5..7], .little),
                .split_count = std.mem.readInt(u16, d[7..9], .little),
                .frag_index = std.mem.readInt(u16, d[9..11], .little),
                .fragment = d[11..],
            } };
        },
        else => return .invalid,
    }
}

pub fn parseDatagram(d: []const u8) !Packet {
    if (d.len < 5) return error.DatagramTooShort;
    if (std.mem.readInt(u32, d[0..4], .little) == split_header) return error.SplitPacketRejected;
    return switch (parseDatagramHeader(d)) {
        .single => |p| p,
        .split => error.SplitPacketRejected,
        .invalid => error.UnknownHeader,
    };
}

pub const max_splits_per_flow = 8;
pub const default_max_split_fragments: u16 = 64;
pub const default_max_reassembled: usize = 65536;
pub const split_timeout_secs: i64 = 10;

pub const Split = struct {
    split_id: u16,
    id: u8,
    count: u16,
    have: u64, // bitmap of received fragment indices (count <= 64)
    len: usize,
    buf: []u8, // heap-allocated, capped at max_reassembled
    last_seen: i64,
};

pub const Reassembler = struct {
    splits: [max_splits_per_flow]?*Split = @splat(null),
    max_count: u16 = default_max_split_fragments,
    max_reassembled: usize = default_max_reassembled,

    pub fn deinit(self: *Reassembler, gpa: std.mem.Allocator) void {
        for (&self.splits) |*slot| {
            if (slot.*) |sp| {
                gpa.free(sp.buf);
                gpa.destroy(sp);
                slot.* = null;
            }
        }
    }

    fn sweep(self: *Reassembler, gpa: std.mem.Allocator, now: i64) void {
        for (&self.splits) |*slot| {
            if (slot.*) |sp| {
                if (now - sp.last_seen > split_timeout_secs) {
                    gpa.free(sp.buf);
                    gpa.destroy(sp);
                    slot.* = null;
                }
            }
        }
    }

    /// Add a fragment. Returns the reassembled packet body (packet id byte +
    /// payload) when the split is complete, null otherwise.
    pub fn add(self: *Reassembler, gpa: std.mem.Allocator, h: SplitHeader, now: i64) !?[]u8 {
        if (h.split_count == 0 or h.split_count > self.max_count) return error.SplitCountInvalid;
        if (h.frag_index >= h.split_count) return error.FragmentIndexInvalid;
        self.sweep(gpa, now);

        var sp: *Split = undefined;
        var found = false;
        for (&self.splits) |*slot| {
            if (slot.*) |s2| {
                if (s2.split_id == h.split_id and s2.id == h.id and s2.count == h.split_count) {
                    sp = s2;
                    found = true;
                    break;
                }
            }
        }
        if (!found) {
            var free_idx: ?usize = null;
            for (&self.splits, 0..) |*slot, i| {
                if (slot.* == null) {
                    free_idx = i;
                    break;
                }
            }
            const i = free_idx orelse return error.TooManySplits;
            const buf = try gpa.alloc(u8, self.max_reassembled);
            sp = try gpa.create(Split);
            sp.* = .{
                .split_id = h.split_id,
                .id = h.id,
                .count = h.split_count,
                .have = 0,
                .len = 0,
                .buf = buf,
                .last_seen = now,
            };
            self.splits[i] = sp;
        }
        sp.last_seen = now;

        const bit: u6 = @intCast(h.frag_index);
        if (sp.have & (@as(u64, 1) << bit) != 0) return error.DuplicateFragment;
        if (sp.len + h.fragment.len > self.max_reassembled) return error.ReassembledTooLarge;
        @memcpy(sp.buf[sp.len..][0..h.fragment.len], h.fragment);
        sp.len += h.fragment.len;
        sp.have |= @as(u64, 1) << bit;

        if (@popCount(sp.have) == sp.count) {
            // reassembled body = packet id byte + payload; copy before freeing the slot
            var out = try gpa.alloc(u8, 1 + sp.len);
            out[0] = sp.id;
            @memcpy(out[1..], sp.buf[0..sp.len]);
            for (&self.splits) |*slot| {
                if (slot.* == sp) {
                    gpa.free(sp.buf);
                    gpa.destroy(sp);
                    slot.* = null;
                    break;
                }
            }
            return out;
        }
        return null;
    }
};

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

fn splitDatagram(buf: []u8, id: u8, split_id: u16, count: u16, frag: u16, data: []const u8) []u8 {
    std.mem.writeInt(u32, buf[0..4], split_header, .little);
    buf[4] = id;
    std.mem.writeInt(u16, buf[5..7], split_id, .little);
    std.mem.writeInt(u16, buf[7..9], count, .little);
    std.mem.writeInt(u16, buf[9..11], frag, .little);
    @memcpy(buf[11..][0..data.len], data);
    return buf[0 .. 11 + data.len];
}

test "reassembler completes out-of-order fragments" {
    var r: Reassembler = .{};
    defer r.deinit(std.testing.allocator);
    var b: [128]u8 = undefined;
    const f0 = splitDatagram(b[0..], 0x2A, 7, 2, 0, "hello ");
    const f1 = splitDatagram(b[64..], 0x2A, 7, 2, 1, "world");
    const h0 = parseDatagramHeader(f0).split;
    const h1 = parseDatagramHeader(f1).split;
    try std.testing.expectEqual(@as(?[]const u8, null), try r.add(std.testing.allocator, h0, 100));
    const done = (try r.add(std.testing.allocator, h1, 101)).?;
    defer std.testing.allocator.free(@constCast(done));
    try std.testing.expectEqual(@as(u8, 0x2A), done[0]);
    try std.testing.expectEqualStrings("hello world", done[1..]);
}

test "reassembler rejects bad count, dup, oversize" {
    var r: Reassembler = .{ .max_count = 4, .max_reassembled = 8 };
    defer r.deinit(std.testing.allocator);
    var b: [128]u8 = undefined;
    const bad_count = splitDatagram(b[0..], 1, 1, 9, 0, "xx");
    try std.testing.expectError(error.SplitCountInvalid, r.add(std.testing.allocator, parseDatagramHeader(bad_count).split, 100));
    const f = splitDatagram(b[0..], 1, 5, 2, 0, "ab");
    try std.testing.expect((try r.add(std.testing.allocator, parseDatagramHeader(f).split, 100)) == null);
    try std.testing.expectError(error.DuplicateFragment, r.add(std.testing.allocator, parseDatagramHeader(f).split, 101));
    const big = splitDatagram(b[0..], 1, 6, 1, 0, "123456789");
    try std.testing.expectError(error.ReassembledTooLarge, r.add(std.testing.allocator, parseDatagramHeader(big).split, 100));
}
