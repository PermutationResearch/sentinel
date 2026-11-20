import "dotenv/config";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { existsSync, unlinkSync, writeFileSync } from "node:fs";
import {
	type LegacyAgentSecurityEvent,
	listAgentSecurityEvents,
	verifyAgentSecurityHistory,
} from "../src/agent-security-history.js";
import { assertPostgresRuntimeRoleSafe, getPgPool } from "../src/pg-storage.js";
import { registerProxyClientAuthoritative } from "../src/proxy-store.js";
import {
	type LegacyProxyToken,
	verifyProxyToken,
} from "../src/proxy-token-store.js";
import { createEmailUserAuthoritative } from "../src/user-authority.js";

if (!process.env.DATABASE_URL?.trim())
	throw new Error(
		"DATABASE_URL is required for authority-migration verification",
	);
const database = decodeURIComponent(
	new URL(process.env.DATABASE_URL).pathname.replace(/^\//, ""),
);
if (!/(?:test|verify|verification|isolated)/i.test(database))
	throw new Error("Authority-migration verifier requires an isolated database");
if ((process.env.PROXY_ENCRYPTION_KEY ?? "").length < 32)
	throw new Error("Verifier requires a 32+ character PROXY_ENCRYPTION_KEY");

const suffix = randomUUID().slice(0, 8);
const dataDir = `${process.cwd()}/data`;
const proxyTokenFile = `${dataDir}/proxy-token-migration-verifier-${suffix}.json`;
const securityFile = `${dataDir}/agent-security-migration-verifier-${suffix}.json`;
const securityMapFile = `${dataDir}/agent-security-migration-map-${suffix}.json`;
const organizationId = `authority-migration-org-${suffix}`;
const clientId = `authority-migration-client-${suffix}`;
const rawLegacyToken = `ptk_legacy_migration_${suffix}_${randomUUID()}`;
const requestId = `legacy-security-request-${suffix}`;
const pool = await getPgPool();
assert.ok(pool, "PostgreSQL pool must be available");

function runMigration(script: string, env: NodeJS.ProcessEnv): string {
	return execFileSync(
		process.execPath,
		["--import", "tsx", script, "--apply"],
		{ cwd: process.cwd(), env, encoding: "utf8" },
	);
}

function runDryMigration(script: string, env: NodeJS.ProcessEnv): string {
	return execFileSync(process.execPath, ["--import", "tsx", script], {
		cwd: process.cwd(),
		env,
		encoding: "utf8",
	});
}

try {
	const runtimeRole = await assertPostgresRuntimeRoleSafe(pool);
	const owner = await createEmailUserAuthoritative(
		`authority-migration-${suffix}@example.test`,
	);
	await registerProxyClientAuthoritative(
		{
			clientId,
			organizationId,
			name: "Authority migration verifier",
			targetBaseUrl: "https://api.example.test",
			authHeader: "authorization",
			authValue: `upstream-${suffix}`,
			blockOnFlag: true,
			contacts: [],
			registeredBy: `user:${owner.id}`,
		},
		{ principalRef: `user:${owner.id}`, organizationId },
	);

	const legacyToken: LegacyProxyToken = {
		tokenId: `ptid_legacy_migration_${suffix}`,
		tokenHash: createHash("sha256").update(rawLegacyToken).digest("hex"),
		clientId,
		ownerApiKey: owner.apiKey,
		environment: "prod",
		scopes: ["proxy:forward", "no-full-dump"],
		label: "Migrated verifier token",
		createdAt: Date.now() - 60_000,
		expiresAt: Date.now() + 3_600_000,
	};
	const legacySecurity: LegacyAgentSecurityEvent = {
		eventId: `ase_legacy_${suffix}`,
		requestId,
		agentId: 4242,
		clientId,
		decision: "blocked-injection",
		at: new Date().toISOString(),
		previousHash: null,
		eventHash: "legacy-hash-recomputed-during-import",
	};
	writeFileSync(proxyTokenFile, JSON.stringify([legacyToken]), {
		encoding: "utf8",
		mode: 0o600,
	});
	writeFileSync(
		securityFile,
		JSON.stringify({ events: [legacySecurity], chainAnchorHash: null }),
		{ encoding: "utf8", mode: 0o600 },
	);
	writeFileSync(
		securityMapFile,
		JSON.stringify({ clients: { [clientId]: organizationId } }),
		{ encoding: "utf8", mode: 0o600 },
	);

	const childEnv = {
		...process.env,
		DEV_MODE: "true",
		DATA_DIR: dataDir,
		PROXY_TOKEN_DB_FILE: proxyTokenFile,
		AGENT_SECURITY_HISTORY_FILE: securityFile,
		AGENT_SECURITY_MIGRATION_MAP_FILE: securityMapFile,
		LOG_LEVEL: "silent",
	};
	const proxyDry = runDryMigration(
		"scripts/migrate-proxy-tokens-to-postgres.ts",
		childEnv,
	);
	const securityDry = runDryMigration(
		"scripts/migrate-agent-security-history-to-postgres.ts",
		childEnv,
	);
	assert.match(proxyDry, /"would-import": 1/);
	assert.match(securityDry, /"would-import": 1/);
	const beforeApply = await pool.query<{ tokens: string; history: string }>(
		`SELECT
		 (SELECT count(*)::text FROM rep_proxy_tokens WHERE token_id=$1) AS tokens,
		 (SELECT count(*)::text FROM rep_agent_security_history
		   WHERE tenant_id=$2 AND request_id=$3) AS history`,
		[legacyToken.tokenId, organizationId, requestId],
	);
	assert.deepEqual(beforeApply.rows[0], { tokens: "0", history: "0" });

	const proxyApply = runMigration(
		"scripts/migrate-proxy-tokens-to-postgres.ts",
		childEnv,
	);
	const securityApply = runMigration(
		"scripts/migrate-agent-security-history-to-postgres.ts",
		childEnv,
	);
	assert.match(proxyApply, /"imported": 1/);
	assert.match(securityApply, /"imported": 1/);
	assert.equal(
		(await verifyProxyToken(rawLegacyToken, clientId))?.ownerUserId,
		owner.id,
	);
	assert.equal(
		(await listAgentSecurityEvents(4242, 0, organizationId))[0]?.requestId,
		requestId,
	);
	assert.equal(await verifyAgentSecurityHistory(organizationId), true);

	const proxyRerun = runMigration(
		"scripts/migrate-proxy-tokens-to-postgres.ts",
		childEnv,
	);
	const securityRerun = runMigration(
		"scripts/migrate-agent-security-history-to-postgres.ts",
		childEnv,
	);
	assert.match(proxyRerun, /"already-present": 1/);
	assert.match(securityRerun, /"already-present": 1/);
	const reconciliation = await pool.query<{
		proxy_audit: string;
		proxy_outbox: string;
		history: string;
		history_outbox: string;
	}>(
		`SELECT
		 (SELECT count(*)::text FROM rep_proxy_token_audit
		   WHERE token_id=$1 AND action='migrated') AS proxy_audit,
		 (SELECT count(*)::text FROM rep_security_outbox
		   WHERE aggregate_type='proxy_token' AND aggregate_id=$1) AS proxy_outbox,
		 (SELECT count(*)::text FROM rep_agent_security_history
		   WHERE tenant_id=$2 AND request_id=$3) AS history,
		 (SELECT count(*)::text FROM rep_security_outbox
		   WHERE aggregate_type='agent_security_history' AND tenant_id=$2
		     AND payload->>'requestId'=$3) AS history_outbox`,
		[legacyToken.tokenId, organizationId, requestId],
	);
	assert.deepEqual(reconciliation.rows[0], {
		proxy_audit: "1",
		proxy_outbox: "1",
		history: "1",
		history_outbox: "1",
	});
	const constraints = await pool.query<{ count: string }>(
		`SELECT count(*)::text AS count FROM pg_constraint
		 WHERE conname=ANY($1::text[])`,
		[
			[
				"rep_auth_sessions_user_fk",
				"rep_mfa_factors_user_fk",
				"rep_proxy_tokens_owner_user_fk",
			],
		],
	);
	assert.equal(constraints.rows[0]?.count, "3");

	console.log(
		JSON.stringify({
			status: "passed",
			postgresRuntimeRole: runtimeRole.roleName,
			dryRunsWereReadOnly: true,
			proxyTokenImported: true,
			agentSecurityImported: true,
			idempotentReruns: true,
			hashChainVerified: true,
			auditAndOutboxReconciled: true,
			stableUserForeignKeys: 3,
		}),
	);
} finally {
	await pool.end();
	for (const path of [proxyTokenFile, securityFile, securityMapFile]) {
		if (existsSync(path)) unlinkSync(path);
	}
}
