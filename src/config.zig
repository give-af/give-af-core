const std = @import("std");

pub const Config = struct {
    listen: []const u8 = "127.0.0.1:25565",
    upstream: []const u8 = "127.0.0.1:25566",
    protocol: []const u8 = "minecraft",
    transport: []const u8 = "tcp",
    rules_dir: []const u8 = "rules",
    plugins: []const []const u8 = &.{},
    log_level: []const u8 = "info",
};

pub fn load(io: std.Io, arena: std.mem.Allocator, path: []const u8) !Config {
    const dir = std.Io.Dir.cwd();
    const text = try dir.readFileAlloc(io, path, arena, .limited(1 << 20));
    const parsed = try std.json.parseFromSlice(Config, arena, text, .{});
    return parsed.value;
}
