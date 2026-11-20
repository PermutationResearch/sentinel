import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import test from "node:test";

const base: NodeJS.ProcessEnv = {
	PATH: process.env.PATH,
	HOME: process.env.HOME,
	DEV_MODE: "false",
	SENTINEL_PRIVATE_MODE: "true",
	SENTINEL_LISTEN_HOST: "127.0.0.1",
	DATABASE_URL: "postgresql://test@127.0.0.1:5432/test",
	REDIS_URL: "redis://127.0.0.1:6379",
	INSPECTOR_URL: "http://127.0.0.1:8001",
	ADMIN_API_KEY: "admin-test-only-012345678901234567890",
	USER_AUTHORITY_ENCRYPTION_KEY: "user-test-only-0123456789012345678901",
	SECURITY_OUTBOX_WEBHOOK_SECRET: "security-test-only-012345678901234567",
	MFA_ENCRYPTION_KEY: "mfa-test-only-01234567890123456789012",
	AGENT_IDENTITY_HASH_KEY: "identity-test-only-012345678901234567",
	DASHBOARD_SESSION_SECRET: "dashboard-test-only-01234567890123456",
	PROXY_ENCRYPTION_KEY: "proxy-test-only-012345678901234567890",
	TRUST_RECEIPT_PRIVATE_KEY_PEM: "test-only-placeholder",
	PROBE_VERIFICATION_SECRET: "probe-test-only-012345678901234567890",
	VEILSTREAM_SESSION_SECRET: "veil-test-only-0123456789012345678901",
	PAIRWISE_SUBJECT_SECRET: "pairwise-test-only-012345678901234567",
};

function check(changes: NodeJS.ProcessEnv = {}) {
	return spawnSync(
		process.execPath,
		[
			"--import",
			"tsx",
			"--input-type=module",
			"-e",
			'import { assertProductionEnv } from "./src/config.ts"; assertProductionEnv();',
		],
		{
			cwd: process.cwd(),
			env: { ...base, ...changes },
			encoding: "utf8",
		},
	);
}

test("private mode permits production without billing, email or external webhooks", () => {
	const result = check();
	assert.equal(result.status, 0, result.stderr);
});

test("private mode rejects mock, exposed or externally connected configurations", () => {
	for (const change of [
		{ DEV_MODE: "true" },
		{ SENTINEL_LISTEN_HOST: "0.0.0.0" },
		{ DATABASE_URL: "postgresql://test@example.com/test" },
		{ REDIS_URL: "redis://example.com" },
		{ INSPECTOR_URL: "http://example.com" },
		{ DATABASE_URL: "http://127.0.0.1/test" },
		{ USER_OUTBOX_WEBHOOK_URL: "https://example.com" },
		{ SECURITY_OUTBOX_WEBHOOK_URL: "https://example.com" },
	])
		assert.notEqual(check(change).status, 0, JSON.stringify(change));
});

test("ordinary production still requires billing, email and webhooks", () => {
	const result = check({ SENTINEL_PRIVATE_MODE: "false" });
	assert.notEqual(result.status, 0);
	assert.match(result.stderr, /STRIPE_SECRET_KEY/);
	assert.match(result.stderr, /RESEND_API_KEY/);
	assert.match(result.stderr, /USER_OUTBOX_WEBHOOK_URL/);
});

test("a single server can keep outbox events in its database instead of webhooks", () => {
	const ordinary = {
		SENTINEL_PRIVATE_MODE: "false",
		SENTINEL_LISTEN_HOST: "",
		STRIPE_SECRET_KEY: "sk_test_placeholder",
		STRIPE_WEBHOOK_SECRET: "whsec_placeholder",
		RESEND_API_KEY: "re_placeholder",
	};
	const withoutArchive = check(ordinary);
	assert.notEqual(withoutArchive.status, 0);
	assert.match(withoutArchive.stderr, /USER_OUTBOX_WEBHOOK_URL/);

	const archived = check({
		...ordinary,
		SENTINEL_OUTBOX_LOCAL_ARCHIVE: "true",
	});
	assert.equal(archived.status, 0, archived.stderr);

	for (const name of [
		"USER_OUTBOX_WEBHOOK_URL",
		"SECURITY_OUTBOX_WEBHOOK_URL",
	]) {
		const both = check({
			...ordinary,
			SENTINEL_OUTBOX_LOCAL_ARCHIVE: "true",
			[name]: "https://example.com/hook",
		});
		assert.notEqual(both.status, 0, `${name} with the local archive`);
		assert.match(both.stderr, /does not accept webhook URLs/);
	}

	const billing = check({
		...ordinary,
		SENTINEL_OUTBOX_LOCAL_ARCHIVE: "true",
		STRIPE_SECRET_KEY: "",
	});
	assert.notEqual(billing.status, 0, "billing and email are still required");
	assert.match(billing.stderr, /STRIPE_SECRET_KEY/);
});
