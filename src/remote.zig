const std = @import("std");
const pqc = @import("pqc.zig");

pub const manifest_name = "MANIFEST";
pub const sig_name = "MANIFEST.sig";

/// Builds the manifest text: one "<sha256hex>  <relpath>" line per file
/// (excluding the manifest and its signature), sorted by path.
pub fn buildManifest(io: std.Io, arena: std.mem.Allocator, dir_path: []const u8) ![]u8 {
    var names = std.ArrayList([]const u8).init(arena);
    try collectFiles(io, arena, dir_path, dir_path, &names);
    std.mem.sort([]const u8, names.items, {}, struct {
        fn less(_: void, a: []const u8, b: []const u8) bool {
            return std.mem.lessThan(u8, a, b);
        }
    }.less);

    var out = std.ArrayList(u8).init(arena);
    const w = out.writer(arena);
    for (names.items) |rel| {
        if (std.mem.endsWith(u8, rel, manifest_name) or std.mem.endsWith(u8, rel, sig_name)) continue;
        const full = try std.fs.path.join(arena, &.{ dir_path, rel });
        const dir = std.Io.Dir.cwd();
        const data = try dir.readFileAlloc(io, full, arena, .limited(64 << 20));
        const hex = pqc.sha256Hex(data);
        try w.print("{s}  {s}\n", .{ &hex, rel });
    }
    return out.toOwnedSlice(arena);
}

fn collectFiles(io: std.Io, arena: std.mem.Allocator, root: []const u8, dir_path: []const u8, names: *std.ArrayList([]const u8)) !void {
    const dir = std.Io.Dir.cwd();
    var it_dir = try dir.openDir(io, dir_path, .{ .iterate = true });
    defer it_dir.close(io);
    var it = it_dir.iterate();
    while (try it.next(io)) |entry| {
        const full = try std.fs.path.join(arena, &.{ dir_path, entry.name });
        const rel = try std.fs.path.join(arena, &.{ root, entry.name });
        const relpath = if (std.mem.startsWith(u8, rel, root ++ "/")) rel[root.len + 1 ..] else rel;
        switch (entry.kind) {
            .file => try names.append(arena, try arena.dupe(u8, relpath)),
            .directory => try collectFiles(io, arena, root, full, names),
            else => {},
        }
    }
}

pub fn signBundle(io: std.Io, arena: std.mem.Allocator, dir_path: []const u8, kp: pqc.KeyPair) !void {
    const manifest = try buildManifest(io, arena, dir_path);
    const sig = try pqc.sign(kp, manifest);
    try writeFile(io, arena, dir_path, manifest_name, manifest);
    try writeFile(io, arena, dir_path, sig_name, &sig);
}

fn writeFile(io: std.Io, arena: std.mem.Allocator, dir_path: []const u8, name: []const u8, data: []const u8) !void {
    const dir = std.Io.Dir.cwd();
    var dir_h = try dir.openDir(io, dir_path, .{});
    defer dir_h.close(io);
    const file = try dir_h.createFile(io, name, .{});
    defer file.close(io);
    var buf: [4096]u8 = undefined;
    var w = file.writerStreaming(io, &buf);
    try w.interface.writeAll(data);
    try w.interface.flush();
    _ = arena;
}

/// Clones a git URL into cache_dir (or uses cache_dir directly if it already
/// contains a bundle), verifies MANIFEST.sig against the pinned ML-DSA-65
/// public key, then verifies every file hash in the manifest.
pub fn fetchAndVerify(io: std.Io, gpa: std.mem.Allocator, url: []const u8, pubkey_hex: []const u8, cache_dir: []const u8) !void {
    const dir = std.Io.Dir.cwd();
    var exists = true;
    dir.access(io, cache_dir, .{}) catch |e| switch (e) {
        error.FileNotFound => exists = false,
        else => return e,
    };
    if (!exists) {
        const res = try std.process.run(gpa, io, .{
            .argv = &.{ "git", "clone", "--depth", "1", url, cache_dir },
        });
        defer gpa.free(res.stdout);
        defer gpa.free(res.stderr);
        switch (res.term) {
            .Exited => |code| {
                if (code != 0) return error.FetchFailed;
            },
            else => return error.FetchFailed,
        }
    }
    try verifyBundle(io, gpa, cache_dir, pubkey_hex);
}

pub fn verifyBundle(io: std.Io, gpa: std.mem.Allocator, dir_path: []const u8, pubkey_hex: []const u8) !void {
    const pub_bytes = try pqc.hexDecode(gpa, pubkey_hex);
    defer gpa.free(pub_bytes);
    if (pub_bytes.len != 1952) return error.InvalidPublicKey;
    var pk_buf: [1952]u8 = undefined;
    @memcpy(&pk_buf, pub_bytes);
    const pk: pqc.PublicKey = &pk_buf;

    const dir = std.Io.Dir.cwd();
    const manifest = try dir.readFileAlloc(io, try std.fs.path.join(gpa, &.{ dir_path, manifest_name }), gpa, .limited(16 << 20));
    defer gpa.free(manifest);
    const sig_file = try dir.readFileAlloc(io, try std.fs.path.join(gpa, &.{ dir_path, sig_name }), gpa, .limited(16 << 20));
    defer gpa.free(sig_file);
    if (sig_file.len != @sizeOf(pqc.Signature)) return error.InvalidSignatureFile;
    const sig: pqc.Signature = @bitCast(sig_file[0..@sizeOf(pqc.Signature)].*);

    try pqc.verify(pk, manifest, sig);

    var it = std.mem.splitScalar(u8, manifest, '\n');
    while (it.next()) |line| {
        if (line.len == 0) continue;
        const sp = std.mem.indexOfScalar(u8, line, ' ') orelse return error.InvalidManifest;
        const hex = line[0..sp];
        const rel = std.mem.trim(u8, line[sp + 1 ..], " ");
        const full = try std.fs.path.join(gpa, &.{ dir_path, rel });
        const data = try dir.readFileAlloc(io, full, gpa, .limited(64 << 20));
        defer gpa.free(data);
        const want = pqc.sha256Hex(data);
        if (!std.mem.eql(u8, &want, hex)) return error.HashMismatch;
    }
}
