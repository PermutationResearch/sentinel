import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import {
	enqueueAgentSecurityEvent,
	listAgentSecurityEvents,
	verifyAgentSecurityHistory,
} from "../src/agent-security-history.js";
import { assertPostgresRuntimeRoleSafe, getPgPool } from "../src/pg-storage.js";

if (!process.env.DATABASE_URL?.trim())
	throw new Error("DATABASE_URL is required for agent-security verification");
const database = decodeURIComponent(
	new URL(process.env.DATABASE_URL).pathname.replace(/^\//, ""),
);
if (!/(?:test|verify|verification|isolated)/i.test(database))
	throw new Error(
		"Agent-security verifier requires an isolated verification DB",
	);

const suffix = randomUUID().slice(0, 8);
const tenantA = `security-tenant-a-${suffix}`;
const tenantB = `security-tenant-b-${suffix}`;
const pool = await getPgPool();
assert.ok(pool);
try {
	const runtimeRole = await assertPostgresRuntimeRoleSafe(pool);
	const duplicateInput = {
		requestId: `request-duplicate-${suffix}`,
		tenantId: tenantA,
		agentId: 42,
		clientId: `client-a-${suffix}`,
		decision: "blocked-injection" as const,
		at: new Date().toISOString(),
	};
	const concurrent = await Promise.all([
		enqueueAgentSecurityEvent(duplicateInput),
		enqueueAgentSecurityEvent(duplicateInput),
	]);
	assert.equal(concurrent[0].eventId, concurrent[1].eventId);
	await enqueueAgentSecurityEvent({
		...duplicateInput,
		requestId: `request-a2-${suffix}`,
		decision: "blocked-reputation",
	});
	await enqueueAgentSecurityEvent({
		...duplicateInput,
		requestId: `request-b-${suffix}`,
		tenantId: tenantB,
		clientId: `client-b-${suffix}`,
		decision: "escalated",
	});
	assert.equal((await listAgentSecurityEvents(42, 0, tenantA)).length, 2);
	assert.equal((await listAgentSecurityEvents(42, 0, tenantB)).length, 1);
	assert.equal(await verifyAgentSecurityHistory(tenantA), true);
	assert.equal(await verifyAgentSecurityHistory(tenantB), true);
	assert.equal(await verifyAgentSecurityHistory(), true);

	const reconciliation = await pool.query<{ history: string; outbox: string }>(
		`SELECT
		 (SELECT count(*)::text FROM rep_agent_security_history
		   WHERE tenant_id=ANY($1::text[])) AS history,
		 (SELECT count(*)::text FROM rep_security_outbox
		   WHERE aggregate_type='agent_security_history'
		     AND tenant_id=ANY($1::text[])) AS outbox`,
		[[tenantA, tenantB]],
	);
	assert.deepEqual(reconciliation.rows[0], { history: "3", outbox: "3" });
	const chain = await pool.query<{
		tenant_id: string;
		previous_hash: string | null;
		event_hash: string;
	}>(
		`SELECT tenant_id,previous_hash,event_hash
		 FROM rep_agent_security_history
		 WHERE tenant_id=ANY($1::text[]) ORDER BY tenant_id,sequence`,
		[[tenantA, tenantB]],
	);
	const previousByTenant = new Map<string, string>();
	for (const row of chain.rows) {
		assert.equal(
			row.previous_hash,
			previousByTenant.get(row.tenant_id) ?? null,
		);
		previousByTenant.set(row.tenant_id, row.event_hash);
	}
	const immutableTarget = await pool.query<{ event_id: string }>(
		"SELECT event_id FROM rep_agent_security_history WHERE tenant_id=$1 ORDER BY sequence LIMIT 1",
		[tenantA],
	);
	await assert.rejects(
		pool.query(
			"UPDATE rep_agent_security_history SET decision='escalated' WHERE event_id=$1",
			[immutableTarget.rows[0]?.event_id],
		),
		/append-only/,
	);
	console.log(
		JSON.stringify({
			status: "passed",
			postgresRuntimeRole: runtimeRole.roleName,
			tenantIsolation: true,
			requestIdIdempotency: true,
			hashChainsValid: true,
			historyEvents: 3,
			outboxEvents: 3,
			appendOnlyHistory: true,
		}),
	);
} finally {
	await pool.end();
}
