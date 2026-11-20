import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { existsSync } from "node:fs";
import {
	appendComplianceAuditEvent,
	listComplianceAuditEvents,
	verifyComplianceAuditLog,
} from "../src/compliance.js";
import { assertPostgresRuntimeRoleSafe, getPgPool } from "../src/pg-storage.js";

if (!process.env.DATABASE_URL?.trim())
	throw new Error("DATABASE_URL is required for compliance-audit verification");
const verificationDatabase = decodeURIComponent(
	new URL(process.env.DATABASE_URL).pathname.replace(/^\//, ""),
);
if (!/(?:test|verify|verification|isolated)/i.test(verificationDatabase))
	throw new Error(
		"Compliance-audit verification refuses databases whose name does not contain test, verify, verification, or isolated",
	);
const legacyFile = process.env.COMPLIANCE_AUDIT_FILE?.trim();
if (legacyFile)
	assert.equal(
		existsSync(legacyFile),
		false,
		"verification requires a fresh COMPLIANCE_AUDIT_FILE path",
	);

const suffix = randomUUID().slice(0, 8);
const tenantA = `audit-a-${suffix}`;
const tenantB = `audit-b-${suffix}`;
const pool = await getPgPool();
assert.ok(pool, "PostgreSQL pool must be available");

try {
	const runtimeRole = await assertPostgresRuntimeRoleSafe(pool);
	const appended = await Promise.all(
		Array.from({ length: 20 }, (_, index) =>
			appendComplianceAuditEvent({
				type: index % 2 === 0 ? "policy-update" : "ai-incident",
				actor: `user:verifier-${index % 3}`,
				clientId: index % 4 === 0 ? tenantB : tenantA,
				severity: index % 2 === 0 ? undefined : "medium",
				summary: `Concurrent compliance verifier event ${index}`,
				details: { index, verifier: true },
			}),
		),
	);
	assert.equal(new Set(appended.map((event) => event.id)).size, 20);
	const verification = await verifyComplianceAuditLog();
	assert.deepEqual(verification, {
		ok: true,
		entries: 20,
		legacyUnchained: 0,
	});
	const incidents = await listComplianceAuditEvents(100, "ai-incident");
	assert.equal(incidents.length, 10);
	assert.equal(
		incidents.every((event) => event.type === "ai-incident"),
		true,
	);

	const reconciliation = await pool.query<{
		audit: string;
		outbox: string;
	}>(
		`SELECT
		 (SELECT count(*)::text FROM rep_compliance_audit) AS audit,
		 (SELECT count(*)::text FROM rep_security_outbox
		   WHERE aggregate_type='compliance_audit') AS outbox`,
	);
	assert.deepEqual(reconciliation.rows[0], { audit: "20", outbox: "20" });
	const ordered = await pool.query<{
		previous_event_hash: string;
		event_hash: string;
	}>(
		"SELECT previous_event_hash,event_hash FROM rep_compliance_audit ORDER BY sequence",
	);
	for (let index = 1; index < ordered.rows.length; index += 1)
		assert.equal(
			ordered.rows[index].previous_event_hash,
			ordered.rows[index - 1].event_hash,
			`audit chain break at index ${index}`,
		);

	await assert.rejects(
		pool.query(
			"UPDATE rep_compliance_audit SET summary='tampered' WHERE event_id=$1",
			[appended[0].id],
		),
		/append-only/,
	);
	await assert.rejects(
		pool.query("DELETE FROM rep_compliance_audit WHERE event_id=$1", [
			appended[0].id,
		]),
		/append-only/,
	);
	if (legacyFile) assert.equal(existsSync(legacyFile), false);

	console.log(
		JSON.stringify({
			status: "passed",
			postgresRuntimeRole: runtimeRole.roleName,
			auditEvents: Number(reconciliation.rows[0].audit),
			outboxEvents: Number(reconciliation.rows[0].outbox),
			concurrentAppends: appended.length,
			hashChainIntact: verification.ok,
			appendOnlyMutationDenied: true,
			fileFallbackUsed: legacyFile ? existsSync(legacyFile) : false,
		}),
	);
} finally {
	await pool.end();
}
