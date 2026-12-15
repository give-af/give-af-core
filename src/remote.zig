const std = @import("std");
const pqc = @import("pqc.zig");

pub const manifest_name = "MANIFEST";
pub const sig_name = "MANIFEST.sig";

/// Builds the manifest text: one "<sha256hex>  <relpath>" line per file
/// (excluding the manifest and its signature), sorted by path.
pub fn buildManifest(io: std.Io, arena: std.mem.Allocator, dir_path: []const u8) ![]u8 {
    var names: std.ArrayList([]const u8) = .empty;
    defer names.deinit(arena);
    try collectFiles(io, arena, dir_path, dir_path, &names);
    std.mem.sort([]const u8, names.items, {}, lessThanStr);

    var out: std.ArrayList(u8) = .empty;
    for (names.items) |rel| {
        if (std.mem.endsWith(u8, rel, manifest_name) or std.mem.endsWith(u8, rel, sig_name)) continue;
        const full = try std.fs.path.join(arena, &.{ dir_path, rel });
        const dir = std.Io.Dir.cwd();
        const data = try dir.readFileAlloc(io, full, arena, .limited(64 << 20));
        const hex = pqc.sha256Hex(data);
        const line = try std.fmt.allocPrint(arena, "{s}  {s}\n", .{ &hex, rel });
        try out.appendSlice(arena, line);
    }
    return out.toOwnedSlice(arena);
}

fn lessThanStr(_: void, a: []const u8, b: []const u8) bool {
    return std.mem.lessThan(u8, a, b);
}

fn collectFiles(io: std.Io, arena: std.mem.Allocator, root: []const u8, dir_path: []const u8, names: *std.ArrayList([]const u8)) !void {
    const dir = std.Io.Dir.cwd();
    var it_dir = try dir.openDir(io, dir_path, .{ .iterate = true });
    defer it_dir.close(io);
    var it = it_dir.iterate();
    while (try it.next(io)) |entry| {
        const full = try std.fs.path.join(arena, &.{ dir_path, entry.name });
        const rel = try std.fs.path.join(arena, &.{ root, entry.name });
        const relpath = if (rel.len > root.len + 1 and std.mem.eql(u8, rel[0..root.len], root) and rel[root.len] == '/')
            rel[root.len + 1 ..]
        else
            rel;
        switch (entry.kind) {
            .file => try names.append(arena, try arena.dupe(u8, relpath)), // ok: append takes allocator in unmanaged list
            .directory => try collectFiles(io, arena, root, full, names),
            else => {},
        }
    }
}

pub fn signBundle(io: std.Io, arena: std.mem.Allocator, dir_path: []const u8, kp: pqc.KeyPair) !void {
    const manifest = try buildManifest(io, arena, dir_path);
    const sig = try pqc.sign(kp, manifest);
    try writeFile(io, arena, dir_path, manifest_name, manifest);
    try writeFile(io, arena, dir_path, sig_name, std.mem.asBytes(&sig));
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
        if (!res.term.success()) return error.FetchFailed;
    }
    try verifyBundle(io, gpa, cache_dir, pubkey_hex);
}

pub fn verifyBundle(io: std.Io, gpa: std.mem.Allocator, dir_path: []const u8, pubkey_hex: []const u8) !void {
    const pub_bytes = try pqc.hexDecode(gpa, pubkey_hex);
    defer gpa.free(pub_bytes);
    const pk = try pqc.publicKeyFromBytes(pub_bytes);

    const dir = std.Io.Dir.cwd();
    const manifest = try dir.readFileAlloc(io, try std.fs.path.join(gpa, &.{ dir_path, manifest_name }), gpa, .limited(16 << 20));
    defer gpa.free(manifest);
    const sig_file = try dir.readFileAlloc(io, try std.fs.path.join(gpa, &.{ dir_path, sig_name }), gpa, .limited(16 << 20));
    defer gpa.free(sig_file);
    if (sig_file.len != @sizeOf(pqc.Signature)) return error.InvalidSignatureFile;
    const sig = std.mem.bytesAsValue(pqc.Signature, sig_file).*;

    try pqc.verify(pk, manifest, sig);

    // collect manifest entries first so we can also reject unlisted files
    var listed: std.ArrayList([]const u8) = .empty;
    defer listed.deinit(gpa);
    var it = std.mem.splitScalar(u8, manifest, '\n');
    while (it.next()) |line| {
        if (line.len == 0) continue;
        const sp = std.mem.indexOfScalar(u8, line, ' ') orelse return error.InvalidManifest;
        const hex = line[0..sp];
        const rel = std.mem.trim(u8, line[sp + 1 ..], " ");
        if (std.mem.indexOf(u8, rel, "..") != null) return error.InvalidManifestPath;
        try listed.append(gpa, rel);
        const full = try std.fs.path.join(gpa, &.{ dir_path, rel });
        const data = try dir.readFileAlloc(io, full, gpa, .limited(64 << 20));
        defer gpa.free(data);
        const want = pqc.sha256Hex(data);
        if (!std.mem.eql(u8, &want, hex)) return error.HashMismatch;
    }

    // every file in the bundle must be listed in the (signed) manifest,
    // otherwise an unsigned file (e.g. a plugin .so) could be injected
    var actual: std.ArrayList([]const u8) = .empty;
    defer actual.deinit(gpa);
    try collectFiles(io, gpa, dir_path, dir_path, &actual);
    for (actual.items) |rel| {
        if (std.mem.endsWith(u8, rel, manifest_name) or std.mem.endsWith(u8, rel, sig_name)) continue;
        var found = false;
        for (listed.items) |l| {
            if (std.mem.eql(u8, l, rel)) {
                found = true;
                break;
            }
        }
        if (!found) return error.UnlistedFile;
    }
}

// --- tests ---

fn testSetup() struct { threaded: std.Io.Threaded, arena: std.heap.ArenaAllocator } {
    return .{
        .threaded = .init_single_threaded,
        .arena = .init(std.testing.allocator),
    };
}

fn writeTestFile(io: std.Io, dir_path: []const u8, name: []const u8, data: []const u8) !void {
    const dir = std.Io.Dir.cwd();
    var d = try dir.openDir(io, dir_path, .{});
    defer d.close(io);
    const f = try d.createFile(io, name, .{});
    defer f.close(io);
    var buf: [4096]u8 = undefined;
    var w = f.writerStreaming(io, &buf);
    try w.interface.writeAll(data);
    try w.interface.flush();
}

test "bundle: manifest build, sign, verify roundtrip" {
    var t = testSetup();
    defer t.threaded.deinit();
    defer t.arena.deinit();
    const io = t.threaded.io();
    const a = t.arena.allocator();
    const dir = std.Io.Dir.cwd();
    const path = ".test-remote-tmp";
    dir.deleteTree(io, path) catch {};
    defer dir.deleteTree(io, path) catch {};
    try dir.createDir(io, path, .default_dir);
    try writeTestFile(io, path, "b.json", "{\"b\":1}\n");
    try writeTestFile(io, path, "a.json", "{\"a\":2}\n");

    const manifest = try buildManifest(io, a, path);
    // sorted, excludes MANIFEST files
    try std.testing.expect(std.mem.indexOf(u8, manifest, "a.json") != null);
    const ia = std.mem.indexOf(u8, manifest, "a.json").?;
    const ib = std.mem.indexOf(u8, manifest, "b.json").?;
    try std.testing.expect(ia < ib);
    try std.testing.expect(std.mem.indexOf(u8, manifest, "MANIFEST") == null);

    const kp = try pqc.generateKeyPair(io);
    try signBundle(io, a, path, kp);
    const pk_hex = try pqc.hexEncode(a, std.mem.asBytes(&kp.public_key));
    try verifyBundle(io, std.testing.allocator, path, pk_hex);
}

test "bundle: tampered file is rejected (HashMismatch)" {
    var t = testSetup();
    defer t.threaded.deinit();
    defer t.arena.deinit();
    const io = t.threaded.io();
    const a = t.arena.allocator();
    const dir = std.Io.Dir.cwd();
    const path = ".test-remote-tmp2";
    dir.deleteTree(io, path) catch {};
    defer dir.deleteTree(io, path) catch {};
    try dir.createDir(io, path, .default_dir);
    try writeTestFile(io, path, "rules.json", "original\n");
    const kp = try pqc.generateKeyPair(io);
    try signBundle(io, a, path, kp);
    const pk_hex = try pqc.hexEncode(a, std.mem.asBytes(&kp.public_key));
    // tamper after signing
    try writeTestFile(io, path, "rules.json", "tampered\n");
    try std.testing.expectError(error.HashMismatch, verifyBundle(io, std.testing.allocator, path, pk_hex));
}

test "bundle: tampered manifest fails signature check" {
    var t = testSetup();
    defer t.threaded.deinit();
    defer t.arena.deinit();
    const io = t.threaded.io();
    const a = t.arena.allocator();
    const dir = std.Io.Dir.cwd();
    const path = ".test-remote-tmp3";
    dir.deleteTree(io, path) catch {};
    defer dir.deleteTree(io, path) catch {};
    try dir.createDir(io, path, .default_dir);
    try writeTestFile(io, path, "rules.json", "original\n");
    const kp = try pqc.generateKeyPair(io);
    try signBundle(io, a, path, kp);
    const pk_hex = try pqc.hexEncode(a, std.mem.asBytes(&kp.public_key));
    try writeTestFile(io, path, manifest_name, "0000  rules.json\n");
    try std.testing.expectError(error.SignatureVerificationError, verifyBundle(io, std.testing.allocator, path, pk_hex));
}

test "bundle: wrong pinned key is rejected" {
    var t = testSetup();
    defer t.threaded.deinit();
    defer t.arena.deinit();
    const io = t.threaded.io();
    const a = t.arena.allocator();
    const dir = std.Io.Dir.cwd();
    const path = ".test-remote-tmp4";
    dir.deleteTree(io, path) catch {};
    defer dir.deleteTree(io, path) catch {};
    try dir.createDir(io, path, .default_dir);
    try writeTestFile(io, path, "rules.json", "original\n");
    const kp = try pqc.generateKeyPair(io);
    try signBundle(io, a, path, kp);
    const other = try pqc.generateKeyPair(io);
    const other_hex = try pqc.hexEncode(a, std.mem.asBytes(&other.public_key));
    try std.testing.expectError(error.SignatureVerificationError, verifyBundle(io, std.testing.allocator, path, other_hex));
}

test "bundle: unlisted extra file is rejected" {
    var t = testSetup();
    defer t.threaded.deinit();
    defer t.arena.deinit();
    const io = t.threaded.io();
    const a = t.arena.allocator();
    const dir = std.Io.Dir.cwd();
    const path = ".test-remote-tmp5";
    dir.deleteTree(io, path) catch {};
    defer dir.deleteTree(io, path) catch {};
    try dir.createDir(io, path, .default_dir);
    try writeTestFile(io, path, "rules.json", "original\n");
    const kp = try pqc.generateKeyPair(io);
    try signBundle(io, a, path, kp);
    const pk_hex = try pqc.hexEncode(a, std.mem.asBytes(&kp.public_key));
    // inject an unsigned file after signing
    try writeTestFile(io, path, "evil.so", "MZ...");
    try std.testing.expectError(error.UnlistedFile, verifyBundle(io, std.testing.allocator, path, pk_hex));
}
