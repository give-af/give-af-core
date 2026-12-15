const std = @import("std");

pub const Level = enum(u8) { debug = 0, info = 1, warn = 2, err = 3 };

var min_level: std.atomic.Value(u8) = std.atomic.Value(u8).init(@intFromEnum(Level.info));

pub fn setLevel(l: Level) void {
    min_level.store(@intFromEnum(l), .seq_cst);
}

fn emit(level: Level, comptime fmt: []const u8, args: anytype) void {
    if (@intFromEnum(level) < min_level.load(.seq_cst)) return;
    const tag = switch (level) {
        .debug => "DEBUG",
        .info => "INFO",
        .warn => "WARN",
        .err => "ERROR",
    };
    std.debug.print("[{s}] " ++ fmt ++ "\n", .{tag} ++ args);
}

pub fn debug(comptime fmt: []const u8, args: anytype) void {
    emit(.debug, fmt, args);
}
pub fn info(comptime fmt: []const u8, args: anytype) void {
    emit(.info, fmt, args);
}
pub fn warn(comptime fmt: []const u8, args: anytype) void {
    emit(.warn, fmt, args);
}
pub fn err(comptime fmt: []const u8, args: anytype) void {
    emit(.err, fmt, args);
}
