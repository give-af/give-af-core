const std = @import("std");
const minecraft = @import("minecraft.zig");

pub const max_rulesets = 64;

pub const StateLimits = struct {
    handshake: u32 = 1024,
    status: u32 = 4096,
    login: u32 = 65536,
    play: u32 = 2097152,
};

pub const AllowedIds = struct {
    handshake: []const u32 = &.{0},
    status: []const u32 = &.{0, 1},
    login: []const u32 = &.{0, 1, 2, 3},
    play: ?[]const u32 = null,
};

pub const Rules = struct {
    name: []const u8,
    protocol: []const u8 = "minecraft",
    max_frame_bytes: u32 = 2097152,
    state_limits: StateLimits = .{},
    allowed_ids: AllowedIds = .{},
    rate_limit_packets_per_sec: u32 = 200,
};

pub const RulesList = struct {
    items: [max_rulesets]Rules,
    len: usize = 0,

    pub fn slice(self: *const RulesList) []const Rules {
        return self.items[0..self.len];
    }
};

pub const Verdict = enum { pass, drop };

pub fn stateLimit(r: Rules, state: minecraft.State) u32 {
    return switch (state) {
        .handshake => r.state_limits.handshake,
        .status => r.state_limits.status,
        .login => r.state_limits.login,
        .play => r.state_limits.play,
        .unknown => r.max_frame_bytes,
    };
}

pub fn allowedId(r: Rules, state: minecraft.State, id: u32) bool {
    const list: ?[]const u32 = switch (state) {
        .handshake => r.allowed_ids.handshake,
        .status => r.allowed_ids.status,
        .login => r.allowed_ids.login,
        .play => r.allowed_ids.play,
        .unknown => null,
    };
    const l = list orelse return true;
    for (l) |a| if (a == id) return true;
    return false;
}

pub fn verdict(r: Rules, state: minecraft.State, id: u32, frame_len: u32) Verdict {
    if (frame_len > r.max_frame_bytes) return .drop;
    if (frame_len > stateLimit(r, state)) return .drop;
    if (!allowedId(r, state, id)) return .drop;
    return .pass;
}

pub fn loadDir(io: std.Io, arena: std.mem.Allocator, dir_path: []const u8, out: *RulesList) !void {
    const dir = std.Io.Dir.cwd();
    var iterable = try dir.openDir(io, dir_path, .{ .iterate = true });
    defer iterable.close(io);
    var it = iterable.iterate();
    while (try it.next(io)) |entry| {
        if (entry.kind != .file) continue;
        if (!std.mem.endsWith(u8, entry.name, ".json")) continue;
        if (out.len >= max_rulesets) return error.TooManyRulesets;
        const text = try iterable.readFileAlloc(io, entry.name, arena, .limited(1 << 20));
        const parsed = try std.json.parseFromSlice(Rules, arena, text, .{});
        out.items[out.len] = parsed.value;
        out.len += 1;
    }
}

test "verdict drops oversized frame" {
    const r = Rules{ .name = "t" };
    try std.testing.expectEqual(Verdict.drop, verdict(r, .play, 0x00, r.max_frame_bytes + 1));
    try std.testing.expectEqual(Verdict.pass, verdict(r, .play, 0x00, r.max_frame_bytes));
}

test "verdict drops disallowed packet id per state" {
    const r = Rules{ .name = "t" };
    try std.testing.expectEqual(Verdict.drop, verdict(r, .handshake, 1, 10));
    try std.testing.expectEqual(Verdict.pass, verdict(r, .handshake, 0, 10));
    try std.testing.expectEqual(Verdict.pass, verdict(r, .play, 0x40, 10));
}

test "parse rules from json with defaults" {
    const json = "{\"name\":\"mc\",\"max_frame_bytes\":1000,\"rate_limit_packets_per_sec\":50}";
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const parsed = try std.json.parseFromSlice(Rules, arena.allocator(), json, .{});
    try std.testing.expectEqualStrings("mc", parsed.value.name);
    try std.testing.expectEqual(@as(u32, 1000), parsed.value.max_frame_bytes);
    try std.testing.expectEqual(@as(u32, 50), parsed.value.rate_limit_packets_per_sec);
    try std.testing.expectEqual(@as(u32, 4096), parsed.value.state_limits.status);
}
