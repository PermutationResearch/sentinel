import assert from "node:assert/strict";
import test from "node:test";
import { adminClientIpAllowed } from "../src/admin-access.js";

test("admin IP allowlist: empty allowlist allows any known IP", () => {
	const prev = process.env.ADMIN_IP_ALLOWLIST;
	delete process.env.ADMIN_IP_ALLOWLIST;
	try {
		assert.equal(adminClientIpAllowed("203.0.113.7"), true);
		assert.equal(adminClientIpAllowed("unknown"), true);
	} finally {
		if (prev === undefined) delete process.env.ADMIN_IP_ALLOWLIST;
		else process.env.ADMIN_IP_ALLOWLIST = prev;
	}
});

test("admin IP allowlist: entries restrict access", () => {
	const prev = process.env.ADMIN_IP_ALLOWLIST;
	process.env.ADMIN_IP_ALLOWLIST = "203.0.113.7,10.0.0.0/8";
	try {
		assert.equal(adminClientIpAllowed("203.0.113.7"), true);
		assert.equal(adminClientIpAllowed("10.5.2.1"), true);
		assert.equal(adminClientIpAllowed("198.51.100.2"), false);
		assert.equal(adminClientIpAllowed("unknown"), false);
	} finally {
		if (prev === undefined) delete process.env.ADMIN_IP_ALLOWLIST;
		else process.env.ADMIN_IP_ALLOWLIST = prev;
	}
});
