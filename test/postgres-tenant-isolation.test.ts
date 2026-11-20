import assert from "node:assert/strict";
import test from "node:test";
import { CUSTODY_POSTGRES_DDL } from "../src/custody-pg.js";
import {
	assertPostgresRuntimeRoleSafe,
	type Pool,
	withCustodyOutboxWorkerPgTransaction,
	withOrganizationPgTransaction,
	withPrincipalPgTransaction,
	withPrivatePaymentOutboxWorkerPgTransaction,
	withSubjectPgTransaction,
} from "../src/pg-storage.js";

type QueryCall = { text: string; values?: unknown[] };

function recordingPool(options?: { failOn?: string }) {
	const calls: QueryCall[] = [];
	let released = false;
	const query = async (text: string, values?: unknown[]) => {
		calls.push({ text, values });
		if (options?.failOn && text.includes(options.failOn))
			throw new Error("simulated query failure");
		return { rows: [] };
	};
	const pool = {
		query,
		async connect() {
			return {
				query,
				release() {
					released = true;
				},
			};
		},
		async end() {},
	} as unknown as Pool;
	return { pool, calls, released: () => released };
}

test("organization transaction binds tenant and principal before domain SQL", async () => {
	const recording = recordingPool();
	await withOrganizationPgTransaction(
		recording.pool,
		{ organizationId: "org_alpha", principalId: "user:operator" },
		async (client) => {
			await client.query("SELECT organization_id FROM custody_assets");
		},
	);

	assert.deepEqual(
		recording.calls.map((call) => call.text.trim().split("\n")[0]),
		[
			"BEGIN",
			"SET LOCAL row_security = on",
			"SELECT",
			"SELECT organization_id FROM custody_assets",
			"COMMIT",
		],
	);
	assert.deepEqual(recording.calls[2].values, ["org_alpha", "user:operator"]);
	assert.match(recording.calls[2].text, /app\.organization_id/);
	assert.match(recording.calls[2].text, /app\.principal_id/);
	assert.match(recording.calls[2].text, /set_config\('app\.system_worker',''/);
	assert.equal(recording.released(), true);
});

test("principal discovery transaction binds only the authenticated principal", async () => {
	const recording = recordingPool();
	await withPrincipalPgTransaction(
		recording.pool,
		{ principalId: "user:operator" },
		async (client) => {
			await client.query("SELECT * FROM custody_authority_memberships");
		},
	);
	assert.deepEqual(recording.calls[2].values, ["user:operator"]);
	assert.match(recording.calls[2].text, /app\.session_mode','principal'/);
	assert.match(recording.calls[2].text, /app\.organization_id',''/);
});

test("production PostgreSQL role gate rejects superuser and BYPASSRLS roles", async () => {
	const rolePool = (role: {
		rolname: string;
		rolsuper: boolean;
		rolbypassrls: boolean;
	}) =>
		({
			async query() {
				return { rows: [role] };
			},
		}) as unknown as Pool;

	await assert.rejects(
		assertPostgresRuntimeRoleSafe(
			rolePool({
				rolname: "postgres",
				rolsuper: true,
				rolbypassrls: true,
			}),
		),
		/NOSUPERUSER and NOBYPASSRLS/,
	);
	await assert.rejects(
		assertPostgresRuntimeRoleSafe(
			rolePool({
				rolname: "application",
				rolsuper: false,
				rolbypassrls: true,
			}),
		),
		/NOSUPERUSER and NOBYPASSRLS/,
	);
	assert.deepEqual(
		await assertPostgresRuntimeRoleSafe(
			rolePool({
				rolname: "application",
				rolsuper: false,
				rolbypassrls: false,
			}),
		),
		{ roleName: "application", superuser: false, bypassRls: false },
	);
});

test("organization transaction rolls back and releases on domain failure", async () => {
	const recording = recordingPool({ failOn: "domain_failure" });
	await assert.rejects(
		withOrganizationPgTransaction(
			recording.pool,
			{ organizationId: "org_alpha", principalId: "user:operator" },
			async (client) => client.query("SELECT domain_failure"),
		),
		/simulated query failure/,
	);
	assert.equal(recording.calls.at(-1)?.text, "ROLLBACK");
	assert.equal(recording.released(), true);
});

test("tenant transactions reject missing identity instead of running unscoped", async () => {
	const recording = recordingPool();
	await assert.rejects(
		withOrganizationPgTransaction(
			recording.pool,
			{ organizationId: " ", principalId: "user:operator" },
			async () => undefined,
		),
		/organizationId must be a non-empty/,
	);
	assert.equal(recording.calls.length, 0);
});

test("subject transaction binds a matching subject principal below organization scope", async () => {
	const recording = recordingPool();
	await withSubjectPgTransaction(
		recording.pool,
		{
			organizationId: "org_alpha",
			principalId: "user:subject-one",
			subjectPrincipalId: "user:subject-one",
		},
		async (client) => client.query("SELECT * FROM privacy_subject_requests"),
	);
	assert.deepEqual(recording.calls[2].values, [
		"org_alpha",
		"user:subject-one",
	]);
	assert.match(recording.calls[2].text, /app\.subject_principal_id/);
	assert.match(recording.calls[2].text, /'subject'/);

	const rejected = recordingPool();
	await assert.rejects(
		withSubjectPgTransaction(
			rejected.pool,
			{
				organizationId: "org_alpha",
				principalId: "user:attacker",
				subjectPrincipalId: "user:subject-one",
			},
			async () => undefined,
		),
		/must match the verified subject/,
	);
	assert.equal(rejected.calls.length, 0);
});

test("outbox worker receives only the named outbox capability with a reason", async () => {
	const recording = recordingPool();
	await withCustodyOutboxWorkerPgTransaction(
		recording.pool,
		{ workerId: "worker:publisher-1", reason: "claim ready messages" },
		async (client) => client.query("SELECT outbox_id FROM custody_outbox"),
	);
	assert.deepEqual(recording.calls[2].values, [
		"worker:publisher-1",
		"claim ready messages",
	]);
	assert.match(
		recording.calls[2].text,
		/set_config\('app\.organization_id',''/,
	);
	assert.match(
		recording.calls[2].text,
		/set_config\('app\.system_worker','custody_outbox'/,
	);
});

test("private-payment outbox worker receives a distinct narrow capability", async () => {
	const recording = recordingPool();
	await withPrivatePaymentOutboxWorkerPgTransaction(
		recording.pool,
		{ workerId: "worker:private-payments", reason: "claim payment messages" },
		async (client) =>
			client.query("SELECT outbox_id FROM private_payment_outbox"),
	);
	assert.deepEqual(recording.calls[2].values, [
		"worker:private-payments",
		"claim payment messages",
	]);
	assert.match(
		recording.calls[2].text,
		/set_config\('app\.system_worker','private_payment_outbox'/,
	);
});

test("every custody table is organization-scoped and forced through RLS", () => {
	const custodyTables = [
		"custody_aggregates",
		"custody_events",
		"custody_outbox",
		"custody_audit_actions",
		"custody_providers",
		"custody_compliance_cases",
		"custody_loans",
		"custody_journals",
		"custody_journal_lines",
		"custody_launch_evidence",
		"custody_authority_memberships",
		"custody_assets",
		"custody_attestations",
		"custody_entitlements",
		"custody_policies",
		"custody_credit_proposals",
		"custody_committee_approvals",
		"custody_payment_schedule",
		"custody_terminal_outcomes",
	];
	for (const table of custodyTables) {
		const definition = CUSTODY_POSTGRES_DDL.match(
			new RegExp(`CREATE TABLE IF NOT EXISTS ${table} \\(([\\s\\S]*?)\\n\\);`),
		)?.[1];
		assert.ok(definition, `${table} must have a schema definition`);
		assert.match(definition, /organization_id TEXT NOT NULL/);
		assert.ok(CUSTODY_POSTGRES_DDL.includes(`'${table}'`));
	}
	assert.match(CUSTODY_POSTGRES_DDL, /ENABLE ROW LEVEL SECURITY/);
	assert.match(CUSTODY_POSTGRES_DDL, /FORCE ROW LEVEL SECURITY/);
	assert.match(
		CUSTODY_POSTGRES_DDL,
		/current_setting\(''app\.organization_id''/,
	);
	assert.match(CUSTODY_POSTGRES_DDL, /current_setting\('app\.system_worker'/);
	assert.match(CUSTODY_POSTGRES_DDL, /RLS migration refused/);
});
