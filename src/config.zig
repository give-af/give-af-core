const std = @import("std");

pub const Config = struct {
    listen: []const u8 = "127.0.0.1:25565",
    upstream: []const u8 = "127.0.0.1:25566",
    protocol: []const u8 = "minecraft",
    rules_dir: []const u8 = "rules",
    plugins: []const []const u8 = &.{},
    log_level: []const u8 = "info",
};

pub const Loaded = struct {
    config: Config,
    arena: std.heap.ArenaAllocator,
};

pub fn load(backing: std.mem.Allocator, path: []const u8) !Loaded {
    var arena = std.heap.ArenaAllocator.init(backing);
    errdefer arena.deinit();
    const a = arena.allocator();
    const text = try std.fs.cwd().readFileAlloc(a, path, 1 << 20);
    const parsed = try std.json.parseFromSlice(Config, a, text, .{});
    return .{ .config = parsed.value, .arena = arena };
}
