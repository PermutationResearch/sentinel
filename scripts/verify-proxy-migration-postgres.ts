import "dotenv/config";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { existsSync, unlinkSync, writeFileSync } from "node:fs";
import { grantCustodyMembership } from "../src/custody-authority.js";
import { assertPostgresRuntimeRoleSafe, getPgPool } from "../src/pg-storage.js";
import type { ProxyClient } from "../src/proxy-store.js";
import { createEmailUserAuthoritative } from "../src/user-authority.js";

if (!process.env.DATABASE_URL?.trim())
	throw new Error("DATABASE_URL is required for proxy-migration verification");
const verificationDatabase = decodeURIComponent(
	new URL(process.env.DATABASE_URL).pathname.replace(/^\//, ""),
);
if (!/(?:test|verify|verification|isolated)/i.test(verificationDatabase))
	throw new Error(
		"Proxy-migration verification refuses databases whose name does not contain test, verify, verification, or isolated",
	);
if ((process.env.PROXY_ENCRYPTION_KEY ?? "").length < 32)
	throw new Error("Verifier requires a 32+ character PROXY_ENCRYPTION_KEY");

const suffix = randomUUID().slice(0, 8);
const sourceFile = `${process.cwd()}/data/proxy-migration-verifier-${suffix}.json`;
const organizationId = `proxy-migration-org-${suffix}`;
const clientId = `migrated-${suffix}`;
const upstreamSecret = `legacy-upstream-secret-${suffix}`;
const pool = await getPgPool();
assert.ok(pool, "PostgreSQL pool must be available");

try {
	const runtimeRole = await assertPostgresRuntimeRoleSafe(pool);
	const user = await createEmailUserAuthoritative(
		`proxy-migration-${suffix}@example.test`,
	);
	const principalRef = `user:${user.id}`;
	await grantCustodyMembership({
		organizationId,
		principalId: principalRef,
		roles: ["organization_admin", "security_officer"],
		grantedByPrincipalId: principalRef,
		bootstrap: true,
	});
	const legacy: ProxyClient[] = [
		{
			clientId,
			name: "Legacy migration verifier",
			adapter: "anthropic",
			targetBaseUrl: "https://api.anthropic.com",
			authHeader: "x-api-key",
			authValue: upstreamSecret,
			promptFields: ["messages", "system"],
			blockOnFlag: true,
			policy: { mode: "observe", observeOnly: true },
			routePolicies: [],
			contacts: [],
			registeredAt: 1_750_000_000_000,
			registeredBy: user.apiKey,
		},
	];
	writeFileSync(sourceFile, JSON.stringify(legacy), {
		encoding: "utf8",
		mode: 0o600,
	});
	const childEnv = {
		...process.env,
		DEV_MODE: "true",
		PROXY_DB_FILE: sourceFile,
		LOG_LEVEL: "silent",
	};
	const applyOutput = execFileSync(
		process.execPath,
		[
			"--import",
			"tsx",
			"scripts/migrate-proxy-clients-to-postgres.ts",
			"--apply",
		],
		{ cwd: process.cwd(), env: childEnv, encoding: "utf8" },
	);
	assert.match(applyOutput, /"imported": 1/);
	const stored = await pool.query<{
		organization_id: string;
		registered_by: string;
		auth_value: string;
		registered_at: string;
		adapter: string;
	}>(
		`SELECT organization_id,registered_by,auth_value,registered_at::text,adapter
		 FROM rep_proxy_clients WHERE client_id=$1`,
		[clientId],
	);
	assert.equal(stored.rows[0]?.organization_id, organizationId);
	assert.equal(stored.rows[0]?.registered_by, principalRef);
	assert.notEqual(stored.rows[0]?.auth_value, upstreamSecret);
	assert.match(stored.rows[0]?.auth_value ?? "", /^enc:/);
	assert.equal(Number(stored.rows[0]?.registered_at), legacy[0].registeredAt);
	assert.equal(stored.rows[0]?.adapter, "anthropic");
	const reconciliation = await pool.query<{
		audit: string;
		outbox: string;
	}>(
		`SELECT
		 (SELECT count(*)::text FROM rep_proxy_audit
		   WHERE client_id=$1 AND action='migrated') AS audit,
		 (SELECT count(*)::text FROM rep_security_outbox
		   WHERE aggregate_type='proxy_client' AND aggregate_id=$1) AS outbox`,
		[clientId],
	);
	assert.deepEqual(reconciliation.rows[0], { audit: "1", outbox: "1" });
	const rerunOutput = execFileSync(
		process.execPath,
		["--import", "tsx", "scripts/migrate-proxy-clients-to-postgres.ts"],
		{ cwd: process.cwd(), env: childEnv, encoding: "utf8" },
	);
	assert.match(rerunOutput, /"already-present": 1/);

	console.log(
		JSON.stringify({
			status: "passed",
			postgresRuntimeRole: runtimeRole.roleName,
			legacyClients: 1,
			stablePrincipalResolved: true,
			uniqueOrganizationResolved: true,
			credentialEncrypted: true,
			registeredAtPreserved: true,
			migrationAuditEvents: 1,
			migrationOutboxEvents: 1,
			idempotentRerun: true,
		}),
	);
} finally {
	await pool.end();
	if (existsSync(sourceFile)) unlinkSync(sourceFile);
}
