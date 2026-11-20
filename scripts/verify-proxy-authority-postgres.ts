import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { existsSync } from "node:fs";
import { assertPostgresRuntimeRoleSafe, getPgPool } from "../src/pg-storage.js";
import {
	getProxyClientAuthoritative,
	listProxyClientsAuthoritative,
	registerProxyClientAuthoritative,
	updateProxyClientPolicyAuthoritative,
	updateProxyClientRoutePoliciesAuthoritative,
} from "../src/proxy-store.js";

if (!process.env.DATABASE_URL?.trim())
	throw new Error("DATABASE_URL is required for proxy-authority verification");
const verificationDatabase = decodeURIComponent(
	new URL(process.env.DATABASE_URL).pathname.replace(/^\//, ""),
);
if (!/(?:test|verify|verification|isolated)/i.test(verificationDatabase))
	throw new Error(
		"Proxy-authority verification refuses databases whose name does not contain test, verify, verification, or isolated",
	);
if ((process.env.PROXY_ENCRYPTION_KEY ?? "").length < 32)
	throw new Error("Verifier requires a 32+ character PROXY_ENCRYPTION_KEY");
const legacyFile = process.env.PROXY_DB_FILE?.trim();
if (legacyFile)
	assert.equal(
		existsSync(legacyFile),
		false,
		"verification requires a fresh PROXY_DB_FILE path",
	);

const suffix = randomUUID().slice(0, 8);
const organizationA = `proxy-org-a-${suffix}`;
const organizationB = `proxy-org-b-${suffix}`;
const actorA = {
	principalRef: `user:proxy-a-${suffix}`,
	organizationId: organizationA,
};
const actorB = {
	principalRef: `user:proxy-b-${suffix}`,
	organizationId: organizationB,
};
const clientAId = `proxy-a-${suffix}`;
const clientBId = `proxy-b-${suffix}`;
const secretA = `upstream-secret-a-${suffix}`;
const secureModeSecret = `secure-mode-secret-${suffix}-long`;
const pool = await getPgPool();
assert.ok(pool, "PostgreSQL pool must be available");

try {
	const runtimeRole = await assertPostgresRuntimeRoleSafe(pool);
	await registerProxyClientAuthoritative(
		{
			clientId: clientAId,
			organizationId: organizationA,
			name: "Verifier API A",
			adapter: "openai",
			targetBaseUrl: "https://api.openai.com/v1",
			authHeader: "authorization",
			authValue: secretA,
			promptFields: ["messages.*.content"],
			blockOnFlag: true,
			contacts: [{ type: "email", target: "security-a@example.test" }],
			policy: { mode: "observe", observeOnly: true },
			routePolicies: [],
			contentPolicy: {
				rules: [],
				enabledCategories: [],
				defaultAction: "allow",
			},
			siemExport: {
				enabled: true,
				destinations: [
					{
						type: "datadog",
						apiKey: `dd-secret-${suffix}`,
					},
				],
			},
			escalateWebhook: "https://security.example.test/escalate",
			secureMode: {
				enabled: true,
				secret: secureModeSecret,
				requiredForClient: true,
			},
			registeredBy: actorA.principalRef,
		},
		actorA,
	);
	await registerProxyClientAuthoritative(
		{
			clientId: clientBId,
			organizationId: organizationB,
			name: "Verifier API B",
			adapter: "generic-json",
			targetBaseUrl: "https://api.example.test",
			authHeader: "x-api-key",
			authValue: `upstream-secret-b-${suffix}`,
			blockOnFlag: true,
			contacts: [],
			registeredBy: actorB.principalRef,
		},
		actorB,
	);

	const storedA = await pool.query<{
		auth_value: string;
		secure_mode: { secret?: string; secretEnc?: string } | null;
		siem_export: {
			destinations?: Array<{ type: string; apiKey?: string }>;
		} | null;
		registered_by: string;
		organization_id: string;
	}>(
		`SELECT auth_value,secure_mode,siem_export,registered_by,organization_id
		 FROM rep_proxy_clients WHERE client_id=$1`,
		[clientAId],
	);
	assert.notEqual(storedA.rows[0]?.auth_value, secretA);
	assert.match(storedA.rows[0]?.auth_value ?? "", /^enc:/);
	assert.equal(storedA.rows[0]?.secure_mode?.secret, undefined);
	assert.match(storedA.rows[0]?.secure_mode?.secretEnc ?? "", /^enc:/);
	assert.match(
		storedA.rows[0]?.siem_export?.destinations?.[0]?.apiKey ?? "",
		/^enc:/,
	);
	assert.equal(storedA.rows[0]?.registered_by, actorA.principalRef);
	assert.equal(storedA.rows[0]?.organization_id, organizationA);

	const runtimeA = await getProxyClientAuthoritative(clientAId);
	assert.equal(runtimeA?.authValue, secretA);
	assert.equal(runtimeA?.secureMode?.secret, secureModeSecret);
	assert.equal(runtimeA?.adapter, "openai");
	assert.equal(runtimeA?.siemExport?.enabled, true);
	const listA = await listProxyClientsAuthoritative(actorA);
	const listB = await listProxyClientsAuthoritative(actorB);
	assert.deepEqual(
		listA.map((client) => client.clientId),
		[clientAId],
	);
	assert.deepEqual(
		listB.map((client) => client.clientId),
		[clientBId],
	);
	assert.equal("authValue" in listA[0], false);
	assert.equal(listA[0].secureMode?.secret, undefined);
	assert.equal(
		listA[0].siemExport?.destinations[0]?.type === "datadog"
			? listA[0].siemExport.destinations[0].apiKey
			: undefined,
		"[redacted]",
	);

	await assert.rejects(
		updateProxyClientPolicyAuthoritative(
			clientAId,
			{ mode: "block" },
			actorB,
			"cross-organization verifier attempt",
		),
		/not found/,
	);
	await updateProxyClientPolicyAuthoritative(
		clientAId,
		{ mode: "block", blockThreshold: -35 },
		actorA,
		"approved verifier policy promotion",
	);
	await updateProxyClientRoutePoliciesAuthoritative(
		clientAId,
		[
			{
				id: "payments-strict",
				path: "/payments/*",
				policy: { mode: "block" },
				requireSecureMode: true,
				outputScan: "strict",
			},
		],
		actorA,
		"approved privileged-route policy",
	);
	const updatedA = await getProxyClientAuthoritative(clientAId);
	assert.equal(updatedA?.policy?.mode, "block");
	assert.equal(updatedA?.routePolicies?.[0]?.id, "payments-strict");

	const reconciliation = await pool.query<{
		audit: string;
		outbox: string;
	}>(
		`SELECT
		 (SELECT count(*)::text FROM rep_proxy_audit WHERE client_id=ANY($1::text[])) AS audit,
		 (SELECT count(*)::text FROM rep_security_outbox
		   WHERE aggregate_type='proxy_client' AND aggregate_id=ANY($1::text[])) AS outbox`,
		[[clientAId, clientBId]],
	);
	assert.deepEqual(reconciliation.rows[0], { audit: "4", outbox: "4" });
	const auditRows = await pool.query<{
		event_id: string;
		previous_event_hash: string | null;
		event_hash: string;
	}>(
		`SELECT event_id,previous_event_hash,event_hash FROM rep_proxy_audit
		 WHERE client_id=ANY($1::text[]) ORDER BY sequence`,
		[[clientAId, clientBId]],
	);
	for (let index = 1; index < auditRows.rows.length; index += 1)
		assert.equal(
			auditRows.rows[index].previous_event_hash,
			auditRows.rows[index - 1].event_hash,
		);
	await assert.rejects(
		pool.query(
			"UPDATE rep_proxy_audit SET reason='tampered' WHERE event_id=$1",
			[auditRows.rows[0].event_id],
		),
		/append-only/,
	);
	const beforeDuplicate = await pool.query<{ count: string }>(
		"SELECT count(*)::text AS count FROM rep_proxy_audit WHERE client_id=$1",
		[clientAId],
	);
	await assert.rejects(
		registerProxyClientAuthoritative(
			{
				clientId: clientAId,
				organizationId: organizationA,
				name: "Duplicate",
				targetBaseUrl: "https://duplicate.example.test",
				authHeader: "authorization",
				authValue: "must-not-persist",
				blockOnFlag: true,
				contacts: [],
				registeredBy: actorA.principalRef,
			},
			actorA,
		),
		/duplicate key|unique constraint/i,
	);
	const afterDuplicate = await pool.query<{ count: string }>(
		"SELECT count(*)::text AS count FROM rep_proxy_audit WHERE client_id=$1",
		[clientAId],
	);
	assert.equal(afterDuplicate.rows[0]?.count, beforeDuplicate.rows[0]?.count);
	if (legacyFile) assert.equal(existsSync(legacyFile), false);

	console.log(
		JSON.stringify({
			status: "passed",
			postgresRuntimeRole: runtimeRole.roleName,
			clients: 2,
			organizationsIsolated: 2,
			credentialsEncrypted: true,
			stablePrincipalOwnership: true,
			fullPolicyShapeRoundTripped: true,
			auditEvents: Number(reconciliation.rows[0].audit),
			outboxEvents: Number(reconciliation.rows[0].outbox),
			appendOnlyAudit: true,
			duplicateRollback: true,
			fileFallbackUsed: legacyFile ? existsSync(legacyFile) : false,
		}),
	);
} finally {
	await pool.end();
}
