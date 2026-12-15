const std = @import("std");
const net = std.Io.net;

pub const Family = enum { any, ipv4, ipv6 };

pub fn parseFamily(s: []const u8) !Family {
    if (std.mem.eql(u8, s, "any")) return .any;
    if (std.mem.eql(u8, s, "ipv4")) return .ipv4;
    if (std.mem.eql(u8, s, "ipv6")) return .ipv6;
    return error.InvalidFamily;
}

pub fn checkFamily(addr: net.IpAddress, family: Family) !void {
    switch (family) {
        .any => {},
        .ipv4 => if (addr != .ip4) return error.FamilyMismatch,
        .ipv6 => if (addr != .ip6) return error.FamilyMismatch,
    }
}

pub fn parseAddrChecked(s: []const u8, family: Family) !net.IpAddress {
    const addr = try parseAddr(s);
    try checkFamily(addr, family);
    return addr;
}

/// Parses "1.2.3.4:80", "[::1]:80", "[::1]" (port 0), or "::1"-style bracketed
/// forms into a net.IpAddress. Bare IPv6 without brackets is ambiguous with
/// the port separator and therefore rejected.
pub fn parseAddr(s: []const u8) !net.IpAddress {
    if (s.len > 0 and s[0] == '[') {
        const close = std.mem.indexOfScalar(u8, s, ']') orelse return error.InvalidAddress;
        const host = s[1..close];
        const rest = s[close + 1 ..];
        const port: u16 = if (rest.len == 0)
            0
        else blk: {
            if (rest[0] != ':') return error.InvalidAddress;
            break :blk try std.fmt.parseInt(u16, rest[1..], 10);
        };
        if (net.IpAddress.parseIp6(host, port)) |a| return a else |_| {}
        return net.IpAddress.parseIp4(host, port) catch return error.InvalidAddress;
    }
    const idx = std.mem.lastIndexOfScalar(u8, s, ':') orelse return error.InvalidAddress;
    const port = try std.fmt.parseInt(u16, s[idx + 1 ..], 10);
    return net.IpAddress.parseIp4(s[0..idx], port) catch return error.InvalidAddress;
}

test "parseAddr ipv4" {
    const a = try parseAddr("127.0.0.1:25565");
    try std.testing.expectEqual(@as(u16, 25565), a.getPort());
    try std.testing.expect(a == .ip4);
}

test "parseAddr ipv6 bracketed with port" {
    const a = try parseAddr("[::1]:9100");
    try std.testing.expectEqual(@as(u16, 9100), a.getPort());
    try std.testing.expect(a == .ip6);
}

test "parseAddr ipv6 bracketed without port" {
    const a = try parseAddr("[2001:db8::1]");
    try std.testing.expectEqual(@as(u16, 0), a.getPort());
    try std.testing.expect(a == .ip6);
}

test "parseAddr rejects bare ipv6" {
    try std.testing.expectError(error.InvalidAddress, parseAddr("::1"));
}

test "parseAddr rejects garbage" {
    try std.testing.expectError(error.InvalidAddress, parseAddr("no-port-here"));
    try std.testing.expectError(error.InvalidAddress, parseAddr("999.1.1.1:80"));
}

test "parseAddrChecked enforces family" {
    try std.testing.expectError(error.FamilyMismatch, parseAddrChecked("127.0.0.1:80", .ipv6));
    try std.testing.expectError(error.FamilyMismatch, parseAddrChecked("[::1]:80", .ipv4));
    _ = try parseAddrChecked("127.0.0.1:80", .ipv4);
    _ = try parseAddrChecked("[::1]:80", .ipv6);
    _ = try parseAddrChecked("[::1]:80", .any);
    try std.testing.expectError(error.InvalidFamily, parseFamily("ipx"));
}
