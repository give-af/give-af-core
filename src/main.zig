const std = @import("std");
const config = @import("config.zig");
const rules_mod = @import("rules.zig");
const plugin_mod = @import("plugin.zig");
const proxy = @import("proxy.zig");
const log = @import("log.zig");

pub fn main() !void {
    var gpa = std.heap.DebugAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    var config_path: []const u8 = "config.json";
    var args = std.process.argsAlloc(allocator);
    defer std.process.argsFree(allocator, args);
    _ = args.next();
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--config")) {
            config_path = args.next() orelse {
                std.debug.print("error: --config requires a path\n", .{});
                return error.MissingConfigPath;
            };
        } else if (std.mem.eql(u8, arg, "--help")) {
            std.debug.print("usage: give-af --config <path-to-config.json>\n", .{});
            return;
        }
    }

    const loaded = try config.load(allocator, config_path);
    defer loaded.arena.deinit();
    const cfg = loaded.config;

    if (std.mem.eql(u8, cfg.log_level, "debug")) log.setLevel(.debug);

    var rules_arena = std.heap.ArenaAllocator.init(allocator);
    defer rules_arena.deinit();
    var rules_list = std.ArrayList(rules_mod.Rules).init(rules_arena.allocator());
    try rules_mod.loadDir(rules_arena.allocator(), cfg.rules_dir, &rules_list);
    if (rules_list.items.len == 0) {
        log.err("no rulesets (*.json) found in '{s}'", .{cfg.rules_dir});
        return error.NoRules;
    }
    for (rules_list.items) |r| log.info("loaded ruleset '{s}' (protocol={s})", .{ r.name, r.protocol });

    var plugins = std.ArrayList(plugin_mod.Plugin).init(allocator);
    defer {
        for (plugins.items) |*p| p.deinit();
        plugins.deinit(allocator);
    }
    for (cfg.plugins) |p| {
        var pl = try plugin_mod.Plugin.load(p);
        log.info("loaded plugin '{s}'", .{pl.impl.name});
        try plugins.append(allocator, pl);
    }

    try proxy.run(allocator, cfg, rules_list.items, plugins.items);
}
