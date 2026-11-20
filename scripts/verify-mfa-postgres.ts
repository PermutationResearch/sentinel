import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import {
	issueAuthSession,
	markAuthSessionMfaVerified,
	readAuthSession,
} from "../src/auth-session-authority.js";
import {
	beginTotpEnrollment,
	hasActiveMfaFactor,
	listMfaFactors,
	revokeMfaFactor,
	totpCodeAt,
	verifyMfaChallenge,
	verifyTotpEnrollment,
} from "../src/mfa-authority.js";
import { assertPostgresRuntimeRoleSafe, getPgPool } from "../src/pg-storage.js";
import { createEmailUserAuthoritative } from "../src/user-authority.js";

if (!process.env.DATABASE_URL?.trim())
	throw new Error("DATABASE_URL is required for MFA verification");
const verificationDatabase = decodeURIComponent(
	new URL(process.env.DATABASE_URL).pathname.replace(/^\//, ""),
);
if (!/(?:test|verify|verification|isolated)/i.test(verificationDatabase))
	throw new Error(
		"MFA verification refuses databases whose name does not contain test, verify, verification, or isolated",
	);

const suffix = randomUUID().slice(0, 8);
const pool = await getPgPool();
assert.ok(pool, "PostgreSQL pool must be available");

try {
	const runtimeRole = await assertPostgresRuntimeRoleSafe(pool);
	const user = await createEmailUserAuthoritative(`mfa-${suffix}@example.test`);
	const enrollment = await beginTotpEnrollment({
		userId: user.id,
		actorRef: `user:${user.id}`,
		issuer: "Reputation API Verifier",
		accountName: user.email ?? user.id,
		label: "Verifier authenticator",
	});
	assert.match(enrollment.secret, /^[A-Z2-7]{32}$/);
	assert.match(enrollment.otpauthUri, /^otpauth:\/\/totp\//);
	const storedFactor = await pool.query<{
		secret_ciphertext: string;
	}>("SELECT secret_ciphertext FROM rep_mfa_factors WHERE factor_id=$1", [
		enrollment.factor.factorId,
	]);
	assert.notEqual(storedFactor.rows[0]?.secret_ciphertext, enrollment.secret);
	assert.match(storedFactor.rows[0]?.secret_ciphertext ?? "", /^mfa1:/);

	const enrollmentCode = totpCodeAt(enrollment.secret);
	const activated = await verifyTotpEnrollment({
		userId: user.id,
		factorId: enrollment.factor.factorId,
		code: enrollmentCode,
		actorRef: `user:${user.id}`,
	});
	assert.ok(activated);
	assert.equal(activated.factor.status, "active");
	assert.equal(activated.recoveryCodes.length, 10);
	assert.equal(await hasActiveMfaFactor(user.id), true);
	assert.equal((await listMfaFactors(user.id))[0]?.status, "active");
	const rawRecoveryLookup = await pool.query<{ count: string }>(
		"SELECT count(*)::text AS count FROM rep_mfa_recovery_codes WHERE code_hash=$1",
		[activated.recoveryCodes[0]],
	);
	assert.equal(rawRecoveryLookup.rows[0]?.count, "0");

	const recoveryProof = await verifyMfaChallenge({
		userId: user.id,
		code: activated.recoveryCodes[0],
		actorRef: `user:${user.id}`,
	});
	assert.equal(recoveryProof?.method, "recovery");
	assert.equal(
		await verifyMfaChallenge({
			userId: user.id,
			code: activated.recoveryCodes[0],
			actorRef: `user:${user.id}`,
		}),
		null,
	);

	await pool.query(
		"UPDATE rep_mfa_factors SET last_used_step=NULL WHERE factor_id=$1",
		[enrollment.factor.factorId],
	);
	const challengeCode = totpCodeAt(enrollment.secret);
	assert.equal(
		(
			await verifyMfaChallenge({
				userId: user.id,
				code: challengeCode,
				actorRef: `user:${user.id}`,
			})
		)?.method,
		"totp",
	);
	assert.equal(
		await verifyMfaChallenge({
			userId: user.id,
			code: challengeCode,
			actorRef: `user:${user.id}`,
		}),
		null,
	);

	const session = await issueAuthSession({
		userId: user.id,
		authMethod: "api_key",
	});
	assert.equal(session.session.assuranceLevel, "aal1");
	const elevated = await markAuthSessionMfaVerified(session.token, user.id);
	assert.equal(elevated?.assuranceLevel, "aal2");
	assert.ok(elevated?.mfaVerifiedAt);
	assert.equal((await readAuthSession(session.token))?.assuranceLevel, "aal2");

	assert.equal(
		await revokeMfaFactor({
			userId: user.id,
			factorId: enrollment.factor.factorId,
			actorRef: `user:${user.id}`,
			proofCode: activated.recoveryCodes[1],
		}),
		true,
	);
	assert.equal(await hasActiveMfaFactor(user.id), false);

	const recoveryStats = await pool.query<{
		total: string;
		used: string;
	}>(
		`SELECT count(*)::text AS total,
		 count(*) FILTER (WHERE used_at IS NOT NULL)::text AS used
		 FROM rep_mfa_recovery_codes WHERE factor_id=$1`,
		[enrollment.factor.factorId],
	);
	assert.deepEqual(recoveryStats.rows[0], { total: "10", used: "2" });
	const reconciliation = await pool.query<{
		audit: string;
		outbox: string;
	}>(
		`SELECT
		 (SELECT count(*)::text FROM rep_auth_audit WHERE user_id=$1) AS audit,
		 (SELECT count(*)::text FROM rep_security_outbox
		   WHERE tenant_id=$1 AND aggregate_type IN ('auth_session')) AS outbox`,
		[user.id],
	);
	assert.deepEqual(reconciliation.rows[0], { audit: "7", outbox: "7" });

	console.log(
		JSON.stringify({
			status: "passed",
			postgresRuntimeRole: runtimeRole.roleName,
			secretEncrypted: true,
			totpEnrollment: true,
			totpReplayDenied: true,
			recoveryCodesHashed: true,
			recoveryReplayDenied: true,
			sessionElevatedToAal2: true,
			factorRevokedWithProof: true,
			auditEvents: Number(reconciliation.rows[0].audit),
			outboxEvents: Number(reconciliation.rows[0].outbox),
		}),
	);
} finally {
	await pool.end();
}
