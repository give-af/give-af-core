const std = @import("std");

pub const CPlugin = extern struct {
    name: [*:0]const u8,
    on_flow_open: ?*const fn (self: *CPlugin) callconv(.c) ?*anyopaque,
    on_flow_close: ?*const fn (self: *CPlugin, flow_ctx: ?*anyopaque) callconv(.c) void,
    on_packet: *const fn (
        self: *CPlugin,
        flow_ctx: ?*anyopaque,
        state: u32,
        packet_id: u32,
        direction: u8,
        data: [*]const u8,
        len: usize,
    ) callconv(.c) u32,
};

pub const Plugin = struct {
    lib: std.DynLib,
    impl: *CPlugin,

    pub fn load(path: []const u8) !Plugin {
        var lib = try std.DynLib.open(path);
        errdefer lib.close();
        const init = lib.lookup(*const fn () callconv(.c) *CPlugin, "gaf_plugin_init") orelse
            return error.MissingPluginEntry;
        const impl = init();
        return .{ .lib = lib, .impl = impl };
    }

    pub fn deinit(self: *Plugin) void {
        self.lib.close();
    }

    pub fn flowOpen(self: *const Plugin) ?*anyopaque {
        const f = self.impl.on_flow_open orelse return null;
        return f(self.impl);
    }

    pub fn flowClose(self: *const Plugin, flow_ctx: ?*anyopaque) void {
        const f = self.impl.on_flow_close orelse return;
        f(self.impl, flow_ctx);
    }

    pub fn onPacket(self: *const Plugin, flow_ctx: ?*anyopaque, state: u32, packet_id: u32, direction: u8, data: []const u8) u32 {
        return self.impl.on_packet(self.impl, flow_ctx, state, packet_id, direction, data.ptr, data.len);
    }
};

/// Loads all rule libraries (*.so / *.dylib / *.dll) found in `dir`.
pub fn loadDir(io: std.Io, arena: std.mem.Allocator, dir_path: []const u8, out: *std.ArrayList(Plugin)) !void {
    const dir = std.Io.Dir.cwd();
    var libs = dir.openDir(io, dir_path, .{ .iterate = true }) catch return; // no libs dir = no libs
    defer libs.close(io);
    var it = libs.iterate();
    while (try it.next(io)) |entry| {
        if (entry.kind != .file) continue;
        const ext_ok = std.mem.endsWith(u8, entry.name, ".so") or
            std.mem.endsWith(u8, entry.name, ".dylib") or
            std.mem.endsWith(u8, entry.name, ".dll");
        if (!ext_ok) continue;
        const path = try std.fs.path.join(arena, &.{ dir_path, entry.name });
        try out.append(arena, try Plugin.load(path));
    }
}
