const std = @import("std");

pub const RulesSource = struct {
    url: []const u8,
    pubkey: []const u8,
    cache_dir: []const u8 = ".give-af-cache",
};

pub const Config = struct {
    listen: []const u8 = "127.0.0.1:25565",
    upstream: []const u8 = "127.0.0.1:25566",
    protocol: []const u8 = "minecraft",
    transport: []const u8 = "tcp",
    mode: []const u8 = "client",
    rules_dir: []const u8 = "rules",
    rules_source: ?RulesSource = null,
    metrics_addr: ?[]const u8 = null,
    family: []const u8 = "any",
    plugins: []const []const u8 = &.{},
    log_level: []const u8 = "info",
};

pub fn load(io: std.Io, arena: std.mem.Allocator, path: []const u8) !Config {
    const dir = std.Io.Dir.cwd();
    const text = try dir.readFileAlloc(io, path, arena, .limited(1 << 20));
    const parsed = try std.json.parseFromSlice(Config, arena, text, .{});
    return parsed.value;
}

test "config defaults and mode parsing" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const def = try std.json.parseFromSlice(Config, arena.allocator(), "{}", .{});
    try std.testing.expectEqualStrings("client", def.value.mode);
    try std.testing.expectEqualStrings("tcp", def.value.transport);
    const srv = try std.json.parseFromSlice(Config, arena.allocator(), "{\"mode\":\"server\",\"transport\":\"udp\"}", .{});
    try std.testing.expectEqualStrings("server", srv.value.mode);
    try std.testing.expectEqualStrings("udp", srv.value.transport);
}

test "config parses family and metrics_addr" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const c = try std.json.parseFromSlice(Config, arena.allocator(), "{\"family\":\"ipv6\",\"metrics_addr\":\"[::1]:9100\"}", .{});
    try std.testing.expectEqualStrings("ipv6", c.value.family);
    try std.testing.expectEqualStrings("[::1]:9100", c.value.metrics_addr.?);
    const def = try std.json.parseFromSlice(Config, arena.allocator(), "{}", .{});
    try std.testing.expectEqualStrings("any", def.value.family);
    try std.testing.expect(def.value.metrics_addr == null);
}
