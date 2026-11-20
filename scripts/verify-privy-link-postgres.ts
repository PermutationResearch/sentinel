import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import {
	issueAuthSession,
	readAuthSession,
} from "../src/auth-session-authority.js";
import { assertPostgresRuntimeRoleSafe, getPgPool } from "../src/pg-storage.js";
import {
	createEmailUserAuthoritative,
	getOrCreatePrivyUserAuthoritative,
	linkPrivyIdentityAuthoritative,
} from "../src/user-authority.js";

if (!process.env.DATABASE_URL?.trim())
	throw new Error("DATABASE_URL is required for Privy-link verification");
const verificationDatabase = decodeURIComponent(
	new URL(process.env.DATABASE_URL).pathname.replace(/^\//, ""),
);
if (!/(?:test|verify|verification|isolated)/i.test(verificationDatabase))
	throw new Error(
		"Privy-link verification refuses databases whose name does not contain test, verify, verification, or isolated",
	);

const suffix = randomUUID().slice(0, 8);
const pool = await getPgPool();
assert.ok(pool, "PostgreSQL pool must be available");

try {
	const runtimeRole = await assertPostgresRuntimeRoleSafe(pool);
	const email = `privy-link-${suffix}@example.test`;
	const owner = await createEmailUserAuthoritative(email);
	const other = await createEmailUserAuthoritative(
		`privy-other-${suffix}@example.test`,
	);
	const privyUserId = `did:privy:${suffix}`;
	const linked = await linkPrivyIdentityAuthoritative({
		userId: owner.id,
		privyUserId,
		walletAddress: "0x00000000000000000000000000000000000000a1",
		email,
	});
	assert.equal(linked.id, owner.id);
	assert.equal(linked.privyUserId, privyUserId);
	assert.equal(linked.authMethod, "privy");
	assert.equal(linked.emailVerified, true);
	await assert.rejects(
		linkPrivyIdentityAuthoritative({
			userId: other.id,
			privyUserId,
			email: other.email,
		}),
		/already linked to another account/,
	);
	await assert.rejects(
		linkPrivyIdentityAuthoritative({
			userId: owner.id,
			privyUserId,
			email: `mismatch-${suffix}@example.test`,
		}),
		/email does not match/,
	);
	await assert.rejects(
		getOrCreatePrivyUserAuthoritative({
			privyUserId: `did:privy:new-${suffix}`,
			email: other.email,
		}),
		/explicit authenticated Privy linking/,
	);

	const session = await issueAuthSession({
		userId: owner.id,
		authMethod: "privy",
	});
	assert.equal((await readAuthSession(session.token))?.authMethod, "privy");
	const audit = await pool.query<{ count: string }>(
		`SELECT count(*)::text AS count FROM rep_user_audit
		 WHERE user_id=$1 AND event_type='privy_linked'`,
		[owner.id],
	);
	assert.equal(audit.rows[0]?.count, "1");
	const stored = await pool.query<{
		privy_user_id: string;
		wallet_address: string;
	}>("SELECT privy_user_id,wallet_address FROM rep_users WHERE id=$1", [
		owner.id,
	]);
	assert.equal(stored.rows[0]?.privy_user_id, privyUserId);
	assert.equal(
		stored.rows[0]?.wallet_address,
		"0x00000000000000000000000000000000000000a1",
	);

	console.log(
		JSON.stringify({
			status: "passed",
			postgresRuntimeRole: runtimeRole.roleName,
			explicitLinking: true,
			crossAccountBindingDenied: true,
			emailCollisionRequiresProof: true,
			emailMismatchDenied: true,
			privySessionIssued: true,
			userAuditEvent: true,
		}),
	);
} finally {
	await pool.end();
}
