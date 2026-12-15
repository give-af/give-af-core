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

pub const FieldType = enum {
    varint,
    string,
    bytes,
    u8,
    u16,
    u32,
    i16,
    i32,
    i64,
    boolean,
};

pub const FieldRule = struct {
    type: FieldType,
    max_len: ?u32 = null,
    max_value: ?u64 = null,
};

pub const FieldRules = struct {
    state: []const u8 = "play",
    packet_id: u32,
    packet_name: ?[]const u8 = null,
    allow_trailing: bool = true,
    fields: []const FieldRule,
};

pub const Rules = struct {
    name: []const u8,
    protocol: []const u8 = "minecraft",
    max_frame_bytes: u32 = 2097152,
    state_limits: StateLimits = .{},
    allowed_ids: AllowedIds = .{},
    rate_limit_packets_per_sec: u32 = 200,
    field_rules: []const FieldRules = &.{},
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

pub fn fieldRulesFor(r: Rules, state: minecraft.State, id: u32) ?FieldRules {
    for (r.field_rules) |fr| {
        if (fr.packet_id != id) continue;
        const fr_state: minecraft.State = if (std.mem.eql(u8, fr.state, "handshake"))
            .handshake
        else if (std.mem.eql(u8, fr.state, "status"))
            .status
        else if (std.mem.eql(u8, fr.state, "login"))
            .login
        else
            .play;
        if (fr_state == state) return fr;
    }
    return null;
}

pub fn validateFields(fr: FieldRules, payload: []const u8) !void {
    var off: usize = 0;
    for (fr.fields) |f| {
        switch (f.type) {
            .u8, .boolean => {
                if (off + 1 > payload.len) return error.TruncatedField;
                off += 1;
            },
            .u16, .i16 => {
                if (off + 2 > payload.len) return error.TruncatedField;
                off += 2;
            },
            .u32, .i32 => {
                if (off + 4 > payload.len) return error.TruncatedField;
                off += 4;
            },
            .i64 => {
                if (off + 8 > payload.len) return error.TruncatedField;
                off += 8;
            },
            .varint => {
                const v = try minecraft.readVarInt(payload[off..]);
                if (f.max_value) |m| {
                    if (v.value > m) return error.ValueTooLarge;
                }
                off += v.len;
            },
            .string, .bytes => {
                const l = try minecraft.readVarInt(payload[off..]);
                off += l.len;
                if (l.value > std.math.maxInt(usize)) return error.LengthOverflow;
                if (off + l.value > payload.len) return error.TruncatedField;
                if (f.max_len) |m| {
                    if (l.value > m) return error.FieldTooLong;
                }
                off += l.value;
            },
        }
    }
    if (!fr.allow_trailing and off != payload.len) return error.TrailingBytes;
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

test "field validation: varint max_value" {
    const fr = FieldRules{
        .packet_id = 0x05,
        .fields = &.{.{ .type = .varint, .max_value = 10 }},
    };
    var buf: [8]u8 = undefined;
    buf[0] = 5;
    try validateFields(fr, buf[0..1]);
    buf[0] = 11;
    try std.testing.expectError(error.ValueTooLarge, validateFields(fr, buf[0..1]));
}

test "field validation: string max_len and truncation" {
    const fr = FieldRules{
        .packet_id = 0x05,
        .fields = &.{.{ .type = .string, .max_len = 4 }},
    };
    const too_long = [_]u8{ 5, 'h', 'e', 'l', 'l', 'o' };
    try std.testing.expectError(error.FieldTooLong, validateFields(fr, &too_long));
    const ok = [_]u8{ 4, 'h', 'e', 'l', 'l' };
    try validateFields(fr, &ok);
    const truncated = [_]u8{ 4, 'h', 'e' };
    try std.testing.expectError(error.TruncatedField, validateFields(fr, &truncated));
}

test "field validation: fixed ints and trailing bytes" {
    const fr = FieldRules{
        .packet_id = 0x01,
        .allow_trailing = false,
        .fields = &.{ .{ .type = .u16 }, .{ .type = .u32 } },
    };
    const ok = [_]u8{ 0, 1, 0, 0, 0, 2 };
    try validateFields(fr, &ok);
    const trailing = [_]u8{ 0, 1, 0, 0, 0, 2, 9 };
    try std.testing.expectError(error.TrailingBytes, validateFields(fr, &trailing));
    const short = [_]u8{ 0, 1, 0 };
    try std.testing.expectError(error.TruncatedField, validateFields(fr, &short));
}

test "fieldRulesFor matches state and packet id" {
    const r = Rules{ .name = "t", .field_rules = &.{
        .{ .state = "play", .packet_id = 0x05, .fields = &.{} },
    } };
    try std.testing.expect(rules_mod.fieldRulesFor(r, .play, 0x05) != null);
    try std.testing.expect(rules_mod.fieldRulesFor(r, .play, 0x06) == null);
    try std.testing.expect(rules_mod.fieldRulesFor(r, .login, 0x05) == null);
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

test "parse field_rules from json" {
    const json = "{\"name\":\"mc\",\"field_rules\":[{\"state\":\"play\",\"packet_id\":5,\"packet_name\":\"chat_message\",\"fields\":[{\"type\":\"string\",\"max_len\":256}]}]}";
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const parsed = try std.json.parseFromSlice(Rules, arena.allocator(), json, .{});
    try std.testing.expectEqual(@as(usize, 1), parsed.value.field_rules.len);
    try std.testing.expectEqual(@as(u32, 5), parsed.value.field_rules[0].packet_id);
    try std.testing.expectEqualStrings("chat_message", parsed.value.field_rules[0].packet_name.?);
    try std.testing.expectEqual(FieldType.string, parsed.value.field_rules[0].fields[0].type);
    try std.testing.expectEqual(@as(?u32, 256), parsed.value.field_rules[0].fields[0].max_len);
}
