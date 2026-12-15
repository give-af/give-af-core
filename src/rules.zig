const std = @import("std");
const minecraft = @import("minecraft.zig");

pub const max_rulesets = 64;

/// Hard caps enforced at ruleset load time. The JSON schema also carries
/// maxima, but a ruleset is untrusted input until verified/clamped here:
/// max_frame_bytes drives a per-connection buffer in proxy.zig and
/// max_reassembled_bytes drives a stack buffer in udp_proxy.zig.
pub const max_frame_bytes_cap: u32 = 16 * 1024 * 1024;
pub const max_reassembled_bytes_cap: u32 = 65536;

pub const StateRule = struct {
    name: []const u8,
    max_bytes: u32 = 2097152,
    allowed_ids: ?[]const u32 = null,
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
    rate_limit_packets_per_sec: u32 = 200,
    max_split_fragments: u16 = 64,
    max_reassembled_bytes: u32 = 65536,
    states: []const StateRule = &.{},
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

pub fn stateRule(r: Rules, state: []const u8) ?StateRule {
    for (r.states) |s| {
        if (std.mem.eql(u8, s.name, state)) return s;
    }
    return null;
}

pub fn allowedId(sr: ?StateRule, id: u32) bool {
    const s = sr orelse return true;
    const l = s.allowed_ids orelse return true;
    for (l) |a| if (a == id) return true;
    return false;
}

pub fn verdict(r: Rules, state: []const u8, id: u32, frame_len: u32) Verdict {
    if (frame_len > r.max_frame_bytes) return .drop;
    const sr = stateRule(r, state);
    if (sr) |s| {
        if (frame_len > s.max_bytes) return .drop;
    }
    if (!allowedId(sr, id)) return .drop;
    return .pass;
}

pub fn fieldRulesFor(r: Rules, state: []const u8, id: u32) ?FieldRules {
    for (r.field_rules) |fr| {
        if (fr.packet_id == id and std.mem.eql(u8, fr.state, state)) return fr;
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
        if (parsed.value.max_frame_bytes > max_frame_bytes_cap) return error.MaxFrameBytesTooLarge;
        if (parsed.value.max_reassembled_bytes > max_reassembled_bytes_cap) return error.MaxReassembledBytesTooLarge;
        out.items[out.len] = parsed.value;
        out.len += 1;
    }
}

test "verdict drops oversized frame" {
    const r = Rules{ .name = "t" };
    try std.testing.expectEqual(Verdict.drop, verdict(r, "play", 0x00, r.max_frame_bytes + 1));
    try std.testing.expectEqual(Verdict.pass, verdict(r, "play", 0x00, r.max_frame_bytes));
}

test "verdict uses per-state rules" {
    const r = Rules{ .name = "t", .states = &.{
        .{ .name = "handshake", .max_bytes = 1024, .allowed_ids = &.{0} },
        .{ .name = "play", .max_bytes = 4096 },
    } };
    try std.testing.expectEqual(Verdict.drop, verdict(r, "handshake", 1, 10));
    try std.testing.expectEqual(Verdict.pass, verdict(r, "handshake", 0, 10));
    try std.testing.expectEqual(Verdict.drop, verdict(r, "play", 0x40, 5000));
    try std.testing.expectEqual(Verdict.pass, verdict(r, "play", 0x40, 10));
    try std.testing.expectEqual(Verdict.pass, verdict(r, "unknown_state", 0x99, 10));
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
    try std.testing.expect(fieldRulesFor(r, "play", 0x05) != null);
    try std.testing.expect(fieldRulesFor(r, "play", 0x06) == null);
    try std.testing.expect(fieldRulesFor(r, "login", 0x05) == null);
}

test "parse rules from json with defaults" {
    const json = "{\"name\":\"mc\",\"max_frame_bytes\":1000,\"rate_limit_packets_per_sec\":50}";
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const parsed = try std.json.parseFromSlice(Rules, arena.allocator(), json, .{});
    try std.testing.expectEqualStrings("mc", parsed.value.name);
    try std.testing.expectEqual(@as(u32, 1000), parsed.value.max_frame_bytes);
    try std.testing.expectEqual(@as(u32, 50), parsed.value.rate_limit_packets_per_sec);
}

test "parse states and field_rules from json" {
    const json = "{\"name\":\"src\",\"protocol\":\"source\",\"states\":[{\"name\":\"play\",\"max_bytes\":1400,\"allowed_ids\":[0,1,84]}],\"field_rules\":[{\"state\":\"play\",\"packet_id\":5,\"packet_name\":\"chat\",\"fields\":[{\"type\":\"string\",\"max_len\":256}]}]}";
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const parsed = try std.json.parseFromSlice(Rules, arena.allocator(), json, .{});
    try std.testing.expectEqual(@as(usize, 1), parsed.value.states.len);
    try std.testing.expectEqualStrings("play", parsed.value.states[0].name);
    try std.testing.expectEqual(@as(u32, 1400), parsed.value.states[0].max_bytes);
    try std.testing.expectEqual(@as(usize, 3), parsed.value.states[0].allowed_ids.?.len);
    try std.testing.expectEqual(@as(usize, 1), parsed.value.field_rules.len);
    try std.testing.expectEqual(FieldType.string, parsed.value.field_rules[0].fields[0].type);
    try std.testing.expectEqual(@as(?u32, 256), parsed.value.field_rules[0].fields[0].max_len);
}

test "verdict: state rules and unknown states" {
    const r = Rules{
        .name = "t",
        .max_frame_bytes = 100,
        .states = &.{
            .{ .name = "handshake", .max_bytes = 10, .allowed_ids = &.{0} },
        },
    };
    // allowed id within state byte cap
    try std.testing.expectEqual(Verdict.pass, verdict(r, "handshake", 0, 5));
    // id not in allowed_ids
    try std.testing.expectEqual(Verdict.drop, verdict(r, "handshake", 1, 5));
    // exceeds per-state max_bytes
    try std.testing.expectEqual(Verdict.drop, verdict(r, "handshake", 0, 11));
    // exceeds global max_frame_bytes
    try std.testing.expectEqual(Verdict.drop, verdict(r, "handshake", 0, 101));
    // unknown state: no state rule -> any id allowed
    try std.testing.expectEqual(Verdict.pass, verdict(r, "play", 99, 5));
}

test "allowedId: null state rule or null list allows all" {
    try std.testing.expect(allowedId(null, 42));
    const sr = StateRule{ .name = "s", .max_bytes = 1, .allowed_ids = null };
    try std.testing.expect(allowedId(sr, 42));
}

test "loadDir rejects rulesets exceeding safety caps" {
    var threaded: std.Io.Threaded = .init_single_threaded;
    defer threaded.deinit();
    const io = threaded.io();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const dir = std.Io.Dir.cwd();
    const path = ".test-rules-cap";
    dir.deleteTree(io, path) catch {};
    defer dir.deleteTree(io, path) catch {};
    try dir.createDir(io, path, .default_dir);
    var d = try dir.openDir(io, path, .{});
    defer d.close(io);
    const big_frame = "{\"name\":\"x\",\"max_frame_bytes\":999999999}";
    const f1 = try d.createFile(io, "big.json", .{});
    defer f1.close(io);
    var w1buf: [512]u8 = undefined;
    var w1 = f1.writerStreaming(io, &w1buf);
    try w1.interface.writeAll(big_frame);
    try w1.interface.flush();
    var out: RulesList = .{ .items = undefined };
    try std.testing.expectError(error.MaxFrameBytesTooLarge, loadDir(io, a, path, &out));

    const big_reasm = "{\"name\":\"y\",\"max_reassembled_bytes\":999999999}";
    const f2 = try d.createFile(io, "big2.json", .{});
    defer f2.close(io);
    var w2buf: [512]u8 = undefined;
    var w2 = f2.writerStreaming(io, &w2buf);
    try w2.interface.writeAll(big_reasm);
    try w2.interface.flush();
    try d.deleteFile(io, "big.json") catch {};
    var out2: RulesList = .{ .items = undefined };
    try std.testing.expectError(error.MaxReassembledBytesTooLarge, loadDir(io, a, path, &out2));
}
