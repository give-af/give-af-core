const std = @import("std");
const config = @import("config.zig");
const rules_mod = @import("rules.zig");
const plugin_mod = @import("plugin.zig");
const proxy = @import("proxy.zig");
const udp_proxy = @import("udp_proxy.zig");
const log = @import("log.zig");

const max_plugins = 16;

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const arena = init.arena.allocator();

    var safe: std.heap.SafeAllocator = .init(std.heap.page_allocator, .{});
    defer _ = safe.deinit();
    const allocator = safe.allocator();

    var config_path: []const u8 = "config.json";
    const args = try init.minimal.args.toSlice(arena);
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--config")) {
            i += 1;
            if (i >= args.len) {
                std.debug.print("error: --config requires a path\n", .{});
                return error.MissingConfigPath;
            }
            config_path = args[i];
        } else if (std.mem.eql(u8, args[i], "--help")) {
            std.debug.print("usage: give-af --config <path-to-config.json>\n", .{});
            return;
        }
    }

    const cfg = try config.load(io, arena, config_path);

    if (std.mem.eql(u8, cfg.log_level, "debug")) log.setLevel(.debug);

    var rules_list: rules_mod.RulesList = .{ .items = undefined };
    try rules_mod.loadDir(io, arena, cfg.rules_dir, &rules_list);
    if (rules_list.len == 0) {
        log.err("no rulesets (*.json) found in '{s}'", .{cfg.rules_dir});
        return error.NoRules;
    }
    for (rules_list.slice()) |r| log.info("loaded ruleset '{s}' (protocol={s})", .{ r.name, r.protocol });

    var plugins: [max_plugins]plugin_mod.Plugin = undefined;
    var n_plugins: usize = 0;
    defer {
        for (plugins[0..n_plugins]) |*p| p.deinit();
    }
    for (cfg.plugins) |p| {
        if (n_plugins >= max_plugins) return error.TooManyPlugins;
        plugins[n_plugins] = try plugin_mod.Plugin.load(p);
        log.info("loaded plugin '{s}'", .{plugins[n_plugins].impl.name});
        n_plugins += 1;
    }

    if (std.mem.eql(u8, cfg.transport, "udp")) {
        try udp_proxy.run(allocator, io, cfg, rules_list.slice(), plugins[0..n_plugins]);
    } else {
        try proxy.run(allocator, io, cfg, rules_list.slice(), plugins[0..n_plugins]);
    }
}
