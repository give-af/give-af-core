const std = @import("std");

pub const CPlugin = extern struct {
    name: [*:0]const u8,
    on_packet: *const fn (
        self: *CPlugin,
        state: u32,
        packet_id: u32,
        direction: u8,
        data: [*]const u8,
        len: usize,
    ) callconv(.C) u32,
};

pub const Plugin = struct {
    lib: std.DynLib,
    impl: *CPlugin,

    pub fn load(path: []const u8) !Plugin {
        var lib = try std.DynLib.open(path);
        errdefer lib.close();
        const init = lib.lookup(*const fn () callconv(.C) *CPlugin, "gaf_plugin_init") orelse
            return error.MissingPluginEntry;
        const impl = init();
        return .{ .lib = lib, .impl = impl };
    }

    pub fn deinit(self: *Plugin) void {
        self.lib.close();
    }
};
