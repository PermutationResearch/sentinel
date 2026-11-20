import assert from "node:assert/strict";
import { generateKeyPairSync, randomUUID } from "node:crypto";
import pg from "pg";
import {
	withOrganizationPgTransaction,
	withSubjectPgTransaction,
} from "../src/pg-storage.js";
import {
	MinimalClaimIssuer,
	PostgresMinimalClaimRegistry,
} from "../src/privacy/minimal-claims.js";
import { derivePairwiseSubjectReference } from "../src/privacy/subject-reference.js";
import { PostgresSubjectRightsRepository } from "../src/privacy/subject-rights.js";

function requiredEnvironment(name: string): string {
	const value = process.env[name]?.trim();
	if (!value) throw new Error(`${name} is required`);
	return value;
}

async function main(): Promise<void> {
	const applicationUrl = requiredEnvironment("PRIVACY_TEST_DATABASE_URL");
	const migrationUrl =
		process.env.PRIVACY_MIGRATION_DATABASE_URL?.trim() || applicationUrl;
	if (applicationUrl === migrationUrl)
		throw new Error(
			"Use separate migration and non-bypass application roles for privacy verification",
		);

	const migrationPool = new pg.Pool({ connectionString: migrationUrl });
	const applicationPool = new pg.Pool({ connectionString: applicationUrl });
	const migrationRepository = new PostgresSubjectRightsRepository(
		migrationPool,
	);
	const repository = new PostgresSubjectRightsRepository(applicationPool);
	const claims = new PostgresMinimalClaimRegistry(applicationPool);
	const runId = randomUUID().replaceAll("-", "");
	const organizationId = `privacy_verify_${runId}`;
	const subjectOne = `user:subject-one:${runId}`;
	const subjectTwo = `user:subject-two:${runId}`;
	const issuerOne = `user:compliance-one:${runId}`;
	const issuerTwo = `user:compliance-two:${runId}`;
	const subjectRef = derivePairwiseSubjectReference({
		organizationId,
		context: "privacy-rights-binding",
		subjectId: subjectOne,
		secret: `privacy-verifier-secret-${runId}`,
	});

	try {
		await migrationRepository.initialize();
		await migrationRepository.initialize();

		const unbound = await applicationPool.query<{ count: string }>(
			"SELECT count(*)::text AS count FROM privacy_subject_bindings",
		);
		assert.equal(unbound.rows[0]?.count, "0", "unbound reads must fail closed");

		const { privateKey } = generateKeyPairSync("ed25519");
		const issuer = new MinimalClaimIssuer({
			issuerId: `privacy-verifier:${runId}`,
			keyId: `privacy-verifier-key:${runId}`,
			privateKeyPem: privateKey
				.export({ type: "pkcs8", format: "pem" })
				.toString(),
		});
		const now = new Date();
		const claim = issuer.issue({
			claimType: "identity.kyc.satisfied.v1",
			audienceOrganizationId: organizationId,
			purpose: "regulatory_compliance",
			subjectRef,
			jurisdiction: "DE",
			value: { result: "satisfied" },
			verificationPolicy: "privacy-subject-binding-v1",
			sourceRecordHash: `sha256:${"a".repeat(64)}`,
			evidenceDigest: `sha256:${"b".repeat(64)}`,
			issuedAt: now.toISOString(),
			expiresAt: new Date(now.getTime() + 86_400_000).toISOString(),
		});
		await claims.register({ claim, principalId: issuerOne });
		const pending = await repository.createBinding({
			organizationId,
			subjectRef,
			subjectPrincipalId: subjectOne,
			verificationClaimId: claim.payload.claimId,
			authorizationRefHash: `sha256:${"c".repeat(64)}`,
			issuedBy: issuerOne,
		});
		await assert.rejects(
			repository.approveBinding({
				organizationId,
				bindingId: pending.bindingId,
				approvedBy: issuerOne,
			}),
			/requires an independent approver/,
		);
		await repository.approveBinding({
			organizationId,
			bindingId: pending.bindingId,
			approvedBy: issuerTwo,
		});

		const request = await repository.submitRequest({
			organizationId,
			subjectRef,
			subjectPrincipalId: subjectOne,
			requestType: "credit_decision_dispute",
			targetType: "decision",
			targetRefHash: `sha256:${"d".repeat(64)}`,
		});
		const subjectOneSnapshot = await repository.snapshot(
			organizationId,
			subjectOne,
		);
		assert.equal(subjectOneSnapshot.bindings.length, 1);
		assert.equal(subjectOneSnapshot.requests.length, 1);
		assert.equal(subjectOneSnapshot.events.length, 1);

		const subjectTwoSnapshot = await repository.snapshot(
			organizationId,
			subjectTwo,
		);
		assert.deepEqual(
			{
				bindings: subjectTwoSnapshot.bindings.length,
				requests: subjectTwoSnapshot.requests.length,
				events: subjectTwoSnapshot.events.length,
			},
			{ bindings: 0, requests: 0, events: 0 },
		);

		await withSubjectPgTransaction(
			applicationPool,
			{
				organizationId,
				principalId: subjectTwo,
				subjectPrincipalId: subjectTwo,
			},
			async (client) => {
				const visible = await client.query<{ count: string }>(
					"SELECT count(*)::text AS count FROM privacy_subject_request_events",
				);
				assert.equal(visible.rows[0]?.count, "0");
				await assert.rejects(
					client.query(
						`INSERT INTO privacy_subject_requests
						 (request_id,organization_id,subject_ref,subject_principal_id,request_type,target_type,
						  target_ref_hash,status,due_at,submitted_at,submitted_by,updated_at)
						 VALUES ($1,$2,$3,$4,'access_export','all_records',$5,'submitted',now()+interval '30 days',now(),$4,now())`,
						[
							randomUUID(),
							organizationId,
							subjectRef,
							subjectOne,
							`sha256:${"e".repeat(64)}`,
						],
					),
					/row-level security|violates foreign key/i,
				);
			},
		);

		await repository.transitionRequest({
			organizationId,
			requestId: request.requestId,
			toStatus: "in_review",
			operatorPrincipalId: issuerTwo,
			reasonCode: "HUMAN_REVIEW_STARTED",
		});
		const reviewed = await repository.snapshot(organizationId, subjectOne);
		assert.equal(reviewed.requests[0]?.status, "in_review");
		assert.equal(reviewed.events.length, 2);

		// A populated, append-only event table must remain migration-safe.
		await migrationRepository.initialize();
		await migrationRepository.initialize();
		await assert.rejects(
			withOrganizationPgTransaction(
				applicationPool,
				{ organizationId, principalId: issuerTwo },
				async (client) =>
					client.query(
						"UPDATE privacy_subject_request_events SET reason_code='MUTATED' WHERE request_id=$1",
						[request.requestId],
					),
			),
			/append-only/,
		);

		console.log(
			JSON.stringify(
				{
					status: "ok",
					checks: [
						"migration rerun",
						"unbound fail-closed read",
						"independent binding approval",
						"subject-scoped read",
						"cross-subject insert rejection",
						"operator transition",
						"append-only event protection",
					],
				},
				null,
				2,
			),
		);
	} finally {
		await applicationPool.end();
		await migrationPool.end();
	}
}

void main().catch((error) => {
	console.error(error);
	process.exitCode = 1;
});
