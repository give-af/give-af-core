const std = @import("std");

/// Post-quantum signature scheme: ML-DSA-65 (FIPS 204, CRYSTALS-Dilithium),
/// NIST's primary post-quantum digital signature standard.
pub const Sig = std.crypto.sign.mldsa.MLDSA65;

pub const PublicKey = Sig.PublicKey;
pub const SecretKey = Sig.SecretKey;
pub const Signature = Sig.Signature;
pub const KeyPair = Sig.KeyPair;

pub fn generateKeyPair(io: std.Io) !KeyPair {
    return Sig.KeyPair.generate(io);
}

pub fn keyPairFromSecretKey(sk: SecretKey) !KeyPair {
    return Sig.KeyPair.fromSecretKey(sk);
}

pub fn sign(kp: KeyPair, msg: []const u8) !Signature {
    var sig: Signature = undefined;
    try kp.sign(msg, &sig, .{});
    return sig;
}

pub fn verify(pk: PublicKey, msg: []const u8, sig: Signature) !void {
    try sig.verify(msg, pk);
}

pub fn publicKeyFromBytes(bytes: []const u8) !PublicKey {
    if (bytes.len != 1952) return error.InvalidPublicKey;
    return std.mem.bytesAsValue(PublicKey, bytes).*;
}

pub fn secretKeyFromBytes(bytes: []const u8) !SecretKey {
    if (bytes.len != 4032) return error.InvalidSecretKey;
    return std.mem.bytesAsValue(SecretKey, bytes).*;
}

pub fn sha256Hex(msg: []const u8) [64]u8 {
    var out: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(msg, &out, .{});
    return hexEncodeFixed(32, &out);
}

pub fn hexEncodeFixed(comptime n: usize, bytes: *const [n]u8) [n * 2]u8 {
    const table = "0123456789abcdef";
    var out: [n * 2]u8 = undefined;
    for (bytes, 0..) |b, i| {
        out[i * 2] = table[b >> 4];
        out[i * 2 + 1] = table[b & 0xF];
    }
    return out;
}

pub fn hexEncode(gpa: std.mem.Allocator, bytes: []const u8) ![]u8 {
    const out = try gpa.alloc(u8, bytes.len * 2);
    errdefer gpa.free(out);
    const table = "0123456789abcdef";
    for (bytes, 0..) |b, i| {
        out[i * 2] = table[b >> 4];
        out[i * 2 + 1] = table[b & 0xF];
    }
    return out;
}

pub fn hexDecode(gpa: std.mem.Allocator, hex: []const u8) ![]u8 {
    if (hex.len % 2 != 0) return error.InvalidHex;
    const out = try gpa.alloc(u8, hex.len / 2);
    errdefer gpa.free(out);
    for (0..hex.len / 2) |i| {
        const hi = try hexNibble(hex[i * 2]);
        const lo = try hexNibble(hex[i * 2 + 1]);
        out[i] = (hi << 4) | lo;
    }
    return out;
}

fn hexNibble(c: u8) !u8 {
    return switch (c) {
        '0'...'9' => c - '0',
        'a'...'f' => c - 'a' + 10,
        'A'...'F' => c - 'A' + 10,
        else => error.InvalidHex,
    };
}

test "ml-dsa-65 sign/verify roundtrip" {
    var threaded: std.Io.Threaded = .init_single_threaded;
    defer threaded.deinit();
    const io = threaded.io();
    const kp = try generateKeyPair(io);
    const msg = "give-af ruleset manifest";
    const sig = try sign(kp, msg);
    try verify(kp.public_key, msg, sig);
}

test "ml-dsa-65 rejects tampered message" {
    var threaded: std.Io.Threaded = .init_single_threaded;
    defer threaded.deinit();
    const io = threaded.io();
    const kp = try generateKeyPair(io);
    const sig = try sign(kp, "original");
    try std.testing.expectError(error.SignatureVerificationError, verify(kp.public_key, "tampered", sig));
}

test "hex roundtrip" {
    const bytes = [_]u8{ 0x00, 0xAB, 0xFF, 0x10 };
    const hex = hexEncodeFixed(4, &bytes);
    try std.testing.expectEqualStrings("00abff10", &hex);
    const back = try hexDecode(std.testing.allocator, &hex);
    defer std.testing.allocator.free(back);
    try std.testing.expectEqualSlices(u8, &bytes, back);
    try std.testing.expectError(error.InvalidHex, hexDecode(std.testing.allocator, "abc"));
}
