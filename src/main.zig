const std = @import("std");
const config = @import("config.zig");
const rules_mod = @import("rules.zig");
const plugin_mod = @import("plugin.zig");
const proxy = @import("proxy.zig");
const udp_proxy = @import("udp_proxy.zig");
const pqc = @import("pqc.zig");
const remote = @import("remote.zig");
const metrics = @import("metrics.zig");
const netutil = @import("netutil.zig");
const log = @import("log.zig");

const max_plugins = 16;

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const arena = init.arena.allocator();

    var safe: std.heap.SafeAllocator = .init(std.heap.page_allocator, .{});
    defer _ = safe.deinit();
    const allocator = safe.allocator();

    const args = try init.minimal.args.toSlice(arena);
    if (args.len >= 2 and !std.mem.startsWith(u8, args[1], "--")) {
        const cmd = args[1];
        if (std.mem.eql(u8, cmd, "keygen")) return cmdKeygen(io, arena, args[2..]);
        if (std.mem.eql(u8, cmd, "sign")) return cmdSign(io, arena, args[2..]);
        if (std.mem.eql(u8, cmd, "verify")) return cmdVerify(io, arena, args[2..]);
        std.debug.print("unknown command: {s}\n", .{cmd});
        return error.UnknownCommand;
    }

    var config_path: []const u8 = "config.json";
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--config")) {
            i += 1;
            if (i >= args.len) return error.MissingConfigPath;
            config_path = args[i];
        } else if (std.mem.eql(u8, args[i], "--help")) {
            printUsage();
            return;
        }
    }

    const cfg = try config.load(io, arena, config_path);
    if (std.mem.eql(u8, cfg.log_level, "debug")) log.setLevel(.debug);

    var rules_list: rules_mod.RulesList = .{ .items = undefined };
    var rules_base: []const u8 = cfg.rules_dir;
    if (cfg.rules_source) |src| {
        log.info("fetching signed ruleset from {s}", .{src.url});
        try remote.fetchAndVerify(io, allocator, src.url, src.pubkey, src.cache_dir);
        log.info("signature + file hashes verified (ML-DSA-65)", .{});
        try rules_mod.loadDir(io, arena, src.cache_dir, &rules_list);
        rules_base = src.cache_dir;
    } else {
        try rules_mod.loadDir(io, arena, cfg.rules_dir, &rules_list);
    }
    if (rules_list.len == 0) {
        log.err("no rulesets (*.json) found", .{});
        return error.NoRules;
    }
    for (rules_list.slice()) |r| log.info("loaded ruleset '{s}' (protocol={s})", .{ r.name, r.protocol });

    var plugins: [max_plugins]plugin_mod.Plugin = undefined;
    var n_plugins: usize = 0;
    defer {
        for (plugins[0..n_plugins]) |*p| p.deinit();
    }
    // Rule libraries shipped inside the (verified) rules bundle:
    const libs_dir = try std.fmt.allocPrint(arena, "{s}/libs", .{rules_base});
    var lib_list: std.ArrayList(plugin_mod.Plugin) = .empty;
    try plugin_mod.loadDir(io, arena, libs_dir, &lib_list);
    for (lib_list.items) |pl| {
        if (n_plugins >= max_plugins) return error.TooManyPlugins;
        plugins[n_plugins] = pl;
        log.info("loaded rule library '{s}' from bundle", .{pl.impl.name});
        n_plugins += 1;
    }
    lib_list.deinit(arena);
    // Explicitly configured local plugins:
    for (cfg.plugins) |p| {
        if (n_plugins >= max_plugins) return error.TooManyPlugins;
        plugins[n_plugins] = try plugin_mod.Plugin.load(p);
        log.info("loaded plugin '{s}'", .{plugins[n_plugins].impl.name});
        n_plugins += 1;
    }

    const family = try netutil.parseFamily(cfg.family);
    if (cfg.metrics_addr) |maddr| {
        try metrics.startServer(allocator, io, maddr, family);
    }

    if (std.mem.eql(u8, cfg.transport, "udp")) {
        try udp_proxy.run(allocator, io, cfg, rules_list.slice(), plugins[0..n_plugins], family);
    } else {
        try proxy.run(allocator, io, cfg, rules_list.slice(), plugins[0..n_plugins], family);
    }
}

fn printUsage() void {
    std.debug.print(
        \\usage: give-af [--config <config.json>]
        \\       give-af keygen --out <prefix>
        \\       give-af sign <bundle-dir> --key <prefix>.sec.hex
        \\       give-af verify <bundle-dir> --pubkey <hex>
        \\
    , .{});
}

fn optValue(args: []const []const u8, flag: []const u8) ?[]const u8 {
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], flag) and i + 1 < args.len) return args[i + 1];
    }
    return null;
}

fn writeTextFile(io: std.Io, path: []const u8, text: []const u8, mode: u32) !void {
    const dir = std.Io.Dir.cwd();
    const file = try dir.createFile(io, path, .{ .permissions = std.Io.File.Permissions.fromMode(mode) });
    defer file.close(io);
    var buf: [4096]u8 = undefined;
    var w = file.writerStreaming(io, &buf);
    try w.interface.writeAll(text);
    try w.interface.flush();
}

fn readTextFile(io: std.Io, gpa: std.mem.Allocator, path: []const u8) ![]u8 {
    const dir = std.Io.Dir.cwd();
    return dir.readFileAlloc(io, path, gpa, .limited(1 << 22));
}

fn cmdKeygen(io: std.Io, arena: std.mem.Allocator, args: []const []const u8) !void {
    const out = optValue(args, "--out") orelse return error.MissingOut;
    const kp = try pqc.generateKeyPair(io);
    const pub_hex = try pqc.hexEncode(arena, std.mem.asBytes(&kp.public_key));
    const sec_hex = try pqc.hexEncode(arena, std.mem.asBytes(&kp.secret_key));
    const pub_path = try std.fmt.allocPrint(arena, "{s}.pub.hex", .{out});
    const sec_path = try std.fmt.allocPrint(arena, "{s}.sec.hex", .{out});
    try writeTextFile(io, pub_path, pub_hex, 0o644);
    try writeTextFile(io, sec_path, sec_hex, 0o600);
    std.debug.print("ML-DSA-65 keypair generated\npublic key ({s}):\n{s}\nsecret key: {s} (keep private!)\n", .{
        pub_path, pub_hex, sec_path,
    });
}

fn cmdSign(io: std.Io, arena: std.mem.Allocator, args: []const []const u8) !void {
    const bundle = optValue(args, "") orelse blk: {
        // allow positional: sign <dir> --key <file>
        if (args.len > 0 and !std.mem.startsWith(u8, args[0], "--")) break :blk args[0];
        return error.MissingDir;
    };
    const key_path = optValue(args, "--key") orelse return error.MissingKey;
    const sec_hex = try readTextFile(io, arena, key_path);
    const sec_bytes = try pqc.hexDecode(arena, std.mem.trim(u8, sec_hex, &std.ascii.whitespace));
    defer arena.free(sec_bytes);
    const sk = try pqc.secretKeyFromBytes(sec_bytes);
    const kp = try pqc.keyPairFromSecretKey(sk);
    try remote.signBundle(io, arena, bundle, kp);
    std.debug.print("signed {s}: wrote {s} + {s}\n", .{ bundle, remote.manifest_name, remote.sig_name });
}

fn cmdVerify(io: std.Io, arena: std.mem.Allocator, args: []const []const u8) !void {
    const bundle = if (args.len > 0 and !std.mem.startsWith(u8, args[0], "--")) args[0] else return error.MissingDir;
    const pubkey = optValue(args, "--pubkey") orelse return error.MissingPubkey;
    try remote.verifyBundle(io, arena, bundle, pubkey);
    std.debug.print("OK: {s} verified against pinned ML-DSA-65 key\n", .{bundle});
}

test {
    _ = @import("integration_test.zig");
}
