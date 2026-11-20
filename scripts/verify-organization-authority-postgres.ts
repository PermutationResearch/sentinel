import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import {
	activeCustodyMembership,
	grantCustodyMembership,
	listCustodyMemberships,
	requireCustodyAuthority,
	updateCustodyMembership,
	validateCustodyRoleSet,
} from "../src/custody-authority.js";
import {
	assertPostgresRuntimeRoleSafe,
	getPgPool,
	withOrganizationPgTransaction,
} from "../src/pg-storage.js";

if (!process.env.DATABASE_URL?.trim())
	throw new Error(
		"DATABASE_URL is required for organization authority verification",
	);
const verificationDatabase = decodeURIComponent(
	new URL(process.env.DATABASE_URL).pathname.replace(/^\//, ""),
);
if (!/(?:test|verify|verification|isolated)/i.test(verificationDatabase))
	throw new Error(
		"Organization authority verification refuses databases whose name does not contain test, verify, verification, or isolated",
	);

const suffix = randomUUID().slice(0, 8);
const organizationA = `authority-a-${suffix}`;
const organizationB = `authority-b-${suffix}`;
const adminOne = `user:admin-one-${suffix}`;
const adminTwo = `user:admin-two-${suffix}`;
const adminB = `user:admin-b-${suffix}`;
const operator = `user:operator-${suffix}`;

const pool = await getPgPool();
assert.ok(pool, "PostgreSQL pool must be available");

try {
	const runtimeRole = await assertPostgresRuntimeRoleSafe(pool);
	assert.equal(runtimeRole.superuser, false);
	assert.equal(runtimeRole.bypassRls, false);
	assert.throws(
		() => validateCustodyRoleSet(["auditor", "asset_operator"]),
		/read-only/,
	);
	assert.throws(
		() => validateCustodyRoleSet(["model_creator", "model_approver"]),
		/Model creators/,
	);
	assert.throws(
		() => validateCustodyRoleSet(["credit_originator", "funding_officer"]),
		/Credit origination/,
	);

	const bootstrapA = await grantCustodyMembership({
		organizationId: organizationA,
		principalId: adminOne,
		roles: ["organization_admin"],
		grantedByPrincipalId: adminOne,
		bootstrap: true,
	});
	assert.equal(bootstrapA.status, "active");
	await assert.rejects(
		grantCustodyMembership({
			organizationId: organizationA,
			principalId: `user:collision-${suffix}`,
			roles: ["organization_admin"],
			grantedByPrincipalId: `user:collision-${suffix}`,
			bootstrap: true,
		}),
		/Organization already exists/,
	);

	const operatorMembership = await grantCustodyMembership({
		organizationId: organizationA,
		principalId: operator,
		roles: ["asset_operator"],
		grantedByPrincipalId: adminOne,
	});
	assert.equal(
		(await requireCustodyAuthority(operator, organizationA, "asset_operator"))
			.membershipId,
		operatorMembership.membershipId,
	);
	await assert.rejects(
		updateCustodyMembership({
			organizationId: organizationA,
			membershipId: bootstrapA.membershipId,
			status: "suspended",
			changedByPrincipalId: adminOne,
		}),
		/final active organization administrator/,
	);

	const secondAdminMembership = await grantCustodyMembership({
		organizationId: organizationA,
		principalId: adminTwo,
		roles: ["organization_admin", "policy_approver"],
		grantedByPrincipalId: adminOne,
	});
	const suspendedAdmin = await updateCustodyMembership({
		organizationId: organizationA,
		membershipId: bootstrapA.membershipId,
		status: "suspended",
		changedByPrincipalId: adminTwo,
	});
	assert.equal(suspendedAdmin.status, "suspended");
	assert.equal(await activeCustodyMembership(adminOne, organizationA), null);
	assert.equal(
		(
			await requireCustodyAuthority(
				adminTwo,
				organizationA,
				"organization_admin",
			)
		).membershipId,
		secondAdminMembership.membershipId,
	);

	const auditorMembership = await updateCustodyMembership({
		organizationId: organizationA,
		membershipId: operatorMembership.membershipId,
		roles: ["auditor"],
		changedByPrincipalId: adminTwo,
	});
	assert.deepEqual(auditorMembership.roles, ["auditor"]);
	const revoked = await updateCustodyMembership({
		organizationId: organizationA,
		membershipId: operatorMembership.membershipId,
		status: "revoked",
		changedByPrincipalId: adminTwo,
	});
	assert.equal(revoked.status, "revoked");

	await grantCustodyMembership({
		organizationId: organizationB,
		principalId: adminB,
		roles: ["organization_admin"],
		grantedByPrincipalId: adminB,
		bootstrap: true,
	});
	assert.equal(await activeCustodyMembership(adminTwo, organizationB), null);
	await assert.rejects(
		listCustodyMemberships(organizationB, adminTwo),
		/Organization membership access denied/,
	);
	const discovered = await listCustodyMemberships(undefined, adminTwo);
	assert.deepEqual(
		discovered.map((membership) => membership.organizationId),
		[organizationA],
	);
	const organizationMembers = await listCustodyMemberships(
		organizationA,
		adminTwo,
	);
	assert.equal(organizationMembers.length, 3);

	const unscoped = await pool.query<{ count: string }>(
		"SELECT count(*)::text AS count FROM custody_authority_memberships",
	);
	assert.equal(
		Number(unscoped.rows[0]?.count),
		0,
		"FORCE RLS must hide organization memberships from unbound pool queries",
	);
	const reconciliation = await withOrganizationPgTransaction(
		pool,
		{ organizationId: organizationA, principalId: adminTwo },
		async (client) => {
			const audit = await client.query<{ count: string }>(
				"SELECT count(*)::text AS count FROM custody_audit_actions WHERE organization_id=$1",
				[organizationA],
			);
			const outbox = await client.query<{ count: string }>(
				"SELECT count(*)::text AS count FROM custody_outbox WHERE organization_id=$1",
				[organizationA],
			);
			return {
				audit: Number(audit.rows[0]?.count),
				outbox: Number(outbox.rows[0]?.count),
			};
		},
	);
	assert.deepEqual(reconciliation, { audit: 6, outbox: 6 });

	console.log(
		JSON.stringify({
			status: "passed",
			organizationAuthority: "postgresql",
			postgresRuntimeRole: runtimeRole.roleName,
			organizations: 2,
			organizationAMemberships: organizationMembers.length,
			principalDiscoveryOrganizations: discovered.length,
			auditEvents: reconciliation.audit,
			outboxEvents: reconciliation.outbox,
			unscopedRowsVisible: Number(unscoped.rows[0]?.count),
			lastAdminProtection: true,
			segregationOfDuties: true,
		}),
	);
} finally {
	await pool.end();
}
