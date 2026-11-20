import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import { assertPostgresRuntimeRoleSafe, getPgPool } from "../src/pg-storage.js";
import { registerProxyClientAuthoritative } from "../src/proxy-store.js";
import {
	importLegacyProxyToken,
	issueProxyToken,
	listProxyTokens,
	revokeProxyToken,
	verifyProxyToken,
} from "../src/proxy-token-store.js";
import { createEmailUserAuthoritative } from "../src/user-authority.js";

if (!process.env.DATABASE_URL?.trim())
	throw new Error("DATABASE_URL is required for proxy-token verification");
const database = decodeURIComponent(
	new URL(process.env.DATABASE_URL).pathname.replace(/^\//, ""),
);
if (!/(?:test|verify|verification|isolated)/i.test(database))
	throw new Error("Proxy-token verifier requires an isolated verification DB");

const suffix = randomUUID().slice(0, 8);
const pool = await getPgPool();
assert.ok(pool);
try {
	const runtimeRole = await assertPostgresRuntimeRoleSafe(pool);
	const [ownerA, ownerB] = await Promise.all([
		createEmailUserAuthoritative(`proxy-token-a-${suffix}@example.test`),
		createEmailUserAuthoritative(`proxy-token-b-${suffix}@example.test`),
	]);
	const orgA = `token-org-a-${suffix}`;
	const orgB = `token-org-b-${suffix}`;
	const clientA = `token-client-a-${suffix}`;
	const clientB = `token-client-b-${suffix}`;
	for (const [clientId, organizationId, userId] of [
		[clientA, orgA, ownerA.id],
		[clientB, orgB, ownerB.id],
	] as const) {
		await registerProxyClientAuthoritative(
			{
				clientId,
				organizationId,
				name: clientId,
				targetBaseUrl: "https://api.example.test",
				authHeader: "authorization",
				authValue: `upstream-${suffix}`,
				blockOnFlag: true,
				contacts: [],
				registeredBy: `user:${userId}`,
			},
			{ principalRef: `user:${userId}`, organizationId },
		);
	}

	const issuedA = await issueProxyToken({
		clientId: clientA,
		organizationId: orgA,
		ownerUserId: ownerA.id,
		ownerPrincipalRef: `user:${ownerA.id}`,
		scopes: ["proxy:forward", "no-full-dump"],
		label: "Verifier token",
	});
	assert.match(issuedA.token, /^ptk_[A-Za-z0-9_-]{40,}$/);
	assert.equal("tokenHash" in issuedA.record, false);
	assert.equal("ownerApiKey" in issuedA.record, false);
	assert.equal(
		(await verifyProxyToken(issuedA.token, clientA))?.ownerUserId,
		ownerA.id,
	);
	assert.equal(await verifyProxyToken(issuedA.token, clientB), null);
	assert.equal(
		(
			await listProxyTokens({
				clientId: clientA,
				organizationId: orgA,
				ownerUserId: ownerA.id,
			})
		).length,
		1,
	);
	assert.equal(
		(
			await listProxyTokens({
				clientId: clientA,
				organizationId: orgB,
				ownerUserId: ownerA.id,
			})
		).length,
		0,
	);
	const stored = await pool.query<{ token_hash: string; body: string }>(
		`SELECT token_hash,row_to_json(rep_proxy_tokens)::text AS body
		 FROM rep_proxy_tokens WHERE token_id=$1`,
		[issuedA.record.tokenId],
	);
	assert.notEqual(stored.rows[0]?.token_hash, issuedA.token);
	assert.equal(stored.rows[0]?.body.includes(issuedA.token), false);
	assert.equal(stored.rows[0]?.body.includes(ownerA.apiKey), false);

	const legacyRaw = `ptk_legacy_${suffix}`;
	const legacy = {
		tokenId: `ptid_legacy_${suffix}`,
		tokenHash: createHash("sha256").update(legacyRaw).digest("hex"),
		clientId: clientA,
		ownerApiKey: ownerA.apiKey,
		environment: "prod",
		scopes: ["proxy:forward"],
		createdAt: Date.now() - 1_000,
		expiresAt: Date.now() + 60_000,
	};
	assert.equal(
		await importLegacyProxyToken({
			legacy,
			organizationId: orgA,
			ownerUserId: ownerA.id,
			ownerPrincipalRef: `user:${ownerA.id}`,
			actorRef: "system:verifier",
		}),
		"imported",
	);
	assert.ok(await verifyProxyToken(legacyRaw, clientA));
	assert.equal(
		await importLegacyProxyToken({
			legacy,
			organizationId: orgA,
			ownerUserId: ownerA.id,
			ownerPrincipalRef: `user:${ownerA.id}`,
			actorRef: "system:verifier",
		}),
		"already-present",
	);

	assert.equal(
		await revokeProxyToken({
			tokenId: issuedA.record.tokenId,
			clientId: clientA,
			organizationId: orgA,
			ownerUserId: ownerA.id,
			actorRef: `user:${ownerA.id}`,
		}),
		true,
	);
	assert.equal(await verifyProxyToken(issuedA.token, clientA), null);
	await pool.query(
		"UPDATE rep_proxy_tokens SET expires_at=now()-interval '1 second' WHERE token_id=$1",
		[legacy.tokenId],
	);
	assert.equal(await verifyProxyToken(legacyRaw, clientA), null);

	const reconciliation = await pool.query<{ audit: string; outbox: string }>(
		`SELECT
		 (SELECT count(*)::text FROM rep_proxy_token_audit WHERE client_id=$1) AS audit,
		 (SELECT count(*)::text FROM rep_security_outbox
		   WHERE aggregate_type='proxy_token' AND tenant_id=$2) AS outbox`,
		[clientA, orgA],
	);
	assert.deepEqual(reconciliation.rows[0], { audit: "3", outbox: "3" });
	const firstAudit = await pool.query<{ event_id: string }>(
		"SELECT event_id FROM rep_proxy_token_audit WHERE client_id=$1 ORDER BY sequence LIMIT 1",
		[clientA],
	);
	await assert.rejects(
		pool.query(
			"UPDATE rep_proxy_token_audit SET payload='{}'::jsonb WHERE event_id=$1",
			[firstAudit.rows[0]?.event_id],
		),
		/append-only/,
	);
	console.log(
		JSON.stringify({
			status: "passed",
			postgresRuntimeRole: runtimeRole.roleName,
			rawSecretsAbsent: true,
			organizationIsolation: true,
			revocationAndExpiry: true,
			legacyMigrationIdempotent: true,
			auditEvents: 3,
			outboxEvents: 3,
			appendOnlyAudit: true,
		}),
	);
} finally {
	await pool.end();
}
