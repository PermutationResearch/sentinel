/**
 * Admin surface hardening: optional IP/CIDR allowlist for ADMIN_API_KEY usage.
 *
 * ADMIN_IP_ALLOWLIST — comma-separated IPv4/IPv6 addresses or CIDR ranges.
 *   IPv4 examples: 203.0.113.10, 203.0.113.0/24
 *   IPv6 examples: 2001:db8::1, 2001:db8::/32
 * When empty, all source IPs may present the admin key (still need the secret).
 * When non-empty, the resolved client IP must match at least one entry.
 *
 * ADMIN_HTTP_DISABLED — when "true", all /admin/* routes return 404 (hide HTTP admin
 * API on public listeners; use a private deployment or separate ingress without this flag).
 *
 * REQUIRE_ADMIN_IP_ALLOWLIST — production boot check: fail if allowlist unset (see config).
 */

import { isIP } from "node:net";

function ipv4ToInt(ip: string): number {
	const parts = ip.split(".");
	if (parts.length !== 4) return -1;
	let n = 0;
	for (const p of parts) {
		const o = Number(p);
		if (!Number.isInteger(o) || o < 0 || o > 255) return -1;
		n = (n << 8) | o;
	}
	return n >>> 0;
}

function ipv4InCidr(ip: string, cidr: string): boolean {
	const [net, bitsRaw] = cidr.split("/");
	const bits = Number(bitsRaw);
	if (!Number.isInteger(bits) || bits < 0 || bits > 32) return false;
	const ipN = ipv4ToInt(ip);
	const netN = ipv4ToInt(net.trim());
	if (ipN < 0 || netN < 0) return false;
	const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
	return (ipN & mask) === (netN & mask);
}

function expandIPv6(ip: string): bigint | null {
	if (isIP(ip) !== 6) return null;
	// Handle ::ffff:a.b.c.d IPv4-mapped addresses
	const mapped = ip.match(/^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i);
	if (mapped) {
		const v4 = ipv4ToInt(mapped[1]);
		if (v4 < 0) return null;
		return (BigInt(0xffff) << 32n) | BigInt(v4);
	}
	// Expand :: shorthand to full 8-group form
	let full = ip;
	if (ip.includes("::")) {
		const [left, right] = ip.split("::");
		const leftGroups = left ? left.split(":") : [];
		const rightGroups = right ? right.split(":") : [];
		const fill = 8 - leftGroups.length - rightGroups.length;
		full = [
			...leftGroups,
			...Array<string>(fill).fill("0"),
			...rightGroups,
		].join(":");
	}
	const groups = full.split(":");
	if (groups.length !== 8) return null;
	let result = 0n;
	for (const g of groups) {
		const v = parseInt(g, 16);
		if (!Number.isFinite(v) || v < 0 || v > 0xffff) return null;
		result = (result << 16n) | BigInt(v);
	}
	return result;
}

function ipv6InCidr(ip: string, cidr: string): boolean {
	const [net, bitsRaw] = cidr.split("/");
	const bits = Number(bitsRaw);
	if (!Number.isInteger(bits) || bits < 0 || bits > 128) return false;
	const ipInt = expandIPv6(ip);
	const netInt = expandIPv6(net.trim());
	if (ipInt === null || netInt === null) return false;
	if (bits === 0) return true;
	const shift = BigInt(128 - bits);
	return ipInt >> shift === netInt >> shift;
}

function parseEntries(raw: string): string[] {
	return raw
		.split(",")
		.map((s) => s.trim())
		.filter(Boolean);
}

export function adminIpAllowlistEntries(): string[] {
	return parseEntries(process.env.ADMIN_IP_ALLOWLIST ?? "");
}

export function adminIpAllowlistConfigured(): boolean {
	return adminIpAllowlistEntries().length > 0;
}

export function adminHttpRoutesDisabled(): boolean {
	return process.env.ADMIN_HTTP_DISABLED === "true";
}

/** True if this client IP may use ADMIN_API_KEY. When allowlist is empty, always true. */
export function adminClientIpAllowed(clientIp: string): boolean {
	const entries = adminIpAllowlistEntries();
	if (entries.length === 0) return true;
	if (clientIp === "unknown") return false;
	if (isIP(clientIp) !== 4 && isIP(clientIp) !== 6) return false;

	for (const entry of entries) {
		if (entry.includes("/")) {
			if (isIP(clientIp) === 4 && ipv4InCidr(clientIp, entry)) return true;
			if (isIP(clientIp) === 6 && ipv6InCidr(clientIp, entry)) return true;
			continue;
		}
		if (entry === clientIp) return true;
	}
	return false;
}
