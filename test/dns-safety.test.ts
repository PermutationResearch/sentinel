import assert from "node:assert/strict";
import test from "node:test";
import { isPrivateOrLocalIp } from "../src/helpers/dns-safety.js";

// ─── IPv4 private ranges ─────────────────────────────────────────────────────

test("isPrivateOrLocalIp: 10.x.x.x is private", () => {
	assert.equal(isPrivateOrLocalIp("10.0.0.1"), true);
	assert.equal(isPrivateOrLocalIp("10.255.255.255"), true);
});

test("isPrivateOrLocalIp: 127.x.x.x is private (loopback)", () => {
	assert.equal(isPrivateOrLocalIp("127.0.0.1"), true);
	assert.equal(isPrivateOrLocalIp("127.255.255.255"), true);
});

test("isPrivateOrLocalIp: 192.168.x.x is private", () => {
	assert.equal(isPrivateOrLocalIp("192.168.0.1"), true);
	assert.equal(isPrivateOrLocalIp("192.168.255.255"), true);
});

test("isPrivateOrLocalIp: 172.16-31.x.x is private", () => {
	assert.equal(isPrivateOrLocalIp("172.16.0.1"), true);
	assert.equal(isPrivateOrLocalIp("172.31.255.255"), true);
	assert.equal(isPrivateOrLocalIp("172.15.0.1"), false);
	assert.equal(isPrivateOrLocalIp("172.32.0.1"), false);
});

test("isPrivateOrLocalIp: 169.254.x.x is private (link-local)", () => {
	assert.equal(isPrivateOrLocalIp("169.254.1.1"), true);
});

test("isPrivateOrLocalIp: 100.64-127.x.x is private (carrier-grade NAT)", () => {
	assert.equal(isPrivateOrLocalIp("100.64.0.1"), true);
	assert.equal(isPrivateOrLocalIp("100.127.255.255"), true);
	assert.equal(isPrivateOrLocalIp("100.63.0.1"), false);
	assert.equal(isPrivateOrLocalIp("100.128.0.1"), false);
});

test("isPrivateOrLocalIp: 198.18-19.x.x is private (benchmark)", () => {
	assert.equal(isPrivateOrLocalIp("198.18.0.1"), true);
	assert.equal(isPrivateOrLocalIp("198.19.255.255"), true);
	assert.equal(isPrivateOrLocalIp("198.20.0.1"), false);
});

test("isPrivateOrLocalIp: 0.x.x.x is private", () => {
	assert.equal(isPrivateOrLocalIp("0.0.0.0"), true);
});

// ─── IPv4 public addresses ───────────────────────────────────────────────────

test("isPrivateOrLocalIp: public IPv4 addresses are not private", () => {
	assert.equal(isPrivateOrLocalIp("8.8.8.8"), false);
	assert.equal(isPrivateOrLocalIp("1.1.1.1"), false);
	assert.equal(isPrivateOrLocalIp("203.0.113.1"), false);
	assert.equal(isPrivateOrLocalIp("104.16.0.1"), false);
});

// ─── IPv6 ────────────────────────────────────────────────────────────────────

test("isPrivateOrLocalIp: IPv6 loopback", () => {
	assert.equal(isPrivateOrLocalIp("::1"), true);
	assert.equal(isPrivateOrLocalIp("::"), true);
});

test("isPrivateOrLocalIp: IPv6 ULA (fc00::/7)", () => {
	assert.equal(isPrivateOrLocalIp("fc00::1"), true);
	assert.equal(isPrivateOrLocalIp("fd12:3456::1"), true);
});

test("isPrivateOrLocalIp: IPv6 link-local (fe80::/10)", () => {
	assert.equal(isPrivateOrLocalIp("fe80::1"), true);
});

test("isPrivateOrLocalIp: IPv4-mapped IPv6", () => {
	assert.equal(isPrivateOrLocalIp("::ffff:192.168.1.1"), true);
	assert.equal(isPrivateOrLocalIp("::ffff:8.8.8.8"), false);
	assert.equal(isPrivateOrLocalIp("::ffff:10.0.0.1"), true);
	assert.equal(isPrivateOrLocalIp("::ffff:127.0.0.1"), true);
});
