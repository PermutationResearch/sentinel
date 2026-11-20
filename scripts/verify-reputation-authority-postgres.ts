import assert from "node:assert/strict";
import { generateKeyPairSync, randomUUID, sign } from "node:crypto";
import { grantCustodyMembership } from "../src/custody-authority.js";
import { assertPostgresRuntimeRoleSafe, getPgPool } from "../src/pg-storage.js";
import {
	approvePortableIdentityBinding,
	approveReputationProvider,
	canonicalIdentityBindingPayload,
	canonicalPortableIdentityRequestPayload,
	canonicalProviderEvidencePayload,
	recordSignedProviderEvidence,
	resolvePortableIdentity,
	revokeReputationProvider,
	submitPortableIdentityBinding,
	submitReputationProvider,
	verifyPortableIdentityRequest,
} from "../src/reputation-authority.js";
import { getSummaryOffchain } from "../src/reputation-store.js";
import { createEmailUserAuthoritative } from "../src/user-authority.js";

if (!process.env.DATABASE_URL?.trim())
	throw new Error(
		"DATABASE_URL is required for reputation-authority verification",
	);
const database = decodeURIComponent(
	new URL(process.env.DATABASE_URL).pathname.replace(/^\//, ""),
);
if (!/(?:test|verify|verification|isolated)/i.test(database))
	throw new Error(
		"Reputation-authority verifier requires an isolated database",
	);
if ((process.env.AGENT_IDENTITY_HASH_KEY ?? "").length < 32)
	throw new Error("Verifier requires a 32+ character identity hash key");

const suffix = randomUUID().slice(0, 8);
const organizationId = `rep-authority-org-${suffix}`;
const canonicalAgentId = 8_000_000 + Number.parseInt(suffix.slice(0, 5), 16);
const wallet = `0x${suffix.padEnd(40, "a")}`;
const pool = await getPgPool();
assert.ok(pool);

try {
	const runtimeRole = await assertPostgresRuntimeRoleSafe(pool);
	const [submitter, approver] = await Promise.all([
		createEmailUserAuthoritative(`rep-provider-${suffix}@example.test`),
		createEmailUserAuthoritative(`rep-security-${suffix}@example.test`),
	]);
	await grantCustodyMembership({
		organizationId,
		principalId: `user:${submitter.id}`,
		roles: ["organization_admin", "provider_admin"],
		grantedByPrincipalId: `user:${submitter.id}`,
		bootstrap: true,
	});
	await grantCustodyMembership({
		organizationId,
		principalId: `user:${approver.id}`,
		roles: ["security_officer"],
		grantedByPrincipalId: `user:${submitter.id}`,
	});
	const keyPair = generateKeyPairSync("ed25519");
	const publicKeyPem = keyPair.publicKey
		.export({
			type: "spki",
			format: "pem",
		})
		.toString();
	const provider = await submitReputationProvider({
		organizationId,
		name: `Verifier Identity and Behavior Provider ${suffix}`,
		roles: ["identity_verifier", "behavior_attestor"],
		trustTier: "accredited",
		publicKeyPem,
		legalEntityRefHash: `sha256:${"a".repeat(64)}`,
		actorRef: `user:${submitter.id}`,
	});
	assert.equal(provider.status, "pending");
	const activeProvider = await approveReputationProvider({
		organizationId,
		providerId: provider.providerId,
		actorRef: `user:${approver.id}`,
	});
	assert.equal(activeProvider.status, "active");

	const bindingInput = {
		organizationId,
		canonicalAgentId,
		namespace: "wallet" as const,
		identifier: wallet,
		providerId: provider.providerId,
		proofType: "signed_challenge" as const,
		proofHash: `sha256:${"b".repeat(64)}`,
		validFrom: new Date().toISOString(),
		expiresAt: new Date(Date.now() + 365 * 24 * 60 * 60_000).toISOString(),
	};
	const bindingPayload = canonicalIdentityBindingPayload(bindingInput);
	const binding = await submitPortableIdentityBinding({
		...bindingInput,
		providerSignature: sign(
			null,
			Buffer.from(bindingPayload),
			keyPair.privateKey,
		).toString("base64url"),
		actorRef: `user:${submitter.id}`,
	});
	assert.equal(binding.status, "pending");
	assert.equal(
		await resolvePortableIdentity({ namespace: "wallet", identifier: wallet }),
		null,
	);
	const verifiedBinding = await approvePortableIdentityBinding({
		organizationId,
		bindingId: binding.bindingId,
		actorRef: `user:${approver.id}`,
	});
	assert.equal(verifiedBinding.status, "verified");
	const resolved = await resolvePortableIdentity({
		namespace: "wallet",
		identifier: wallet.toUpperCase().replace(/^0X/, "0x"),
	});
	assert.equal(resolved?.canonicalAgentId, canonicalAgentId);
	assert.equal(resolved?.providerTrustTier, "accredited");

	const erc8004AgentId = String(9_000_000 + canonicalAgentId);
	const ercBindingInput = {
		organizationId,
		canonicalAgentId,
		namespace: "erc8004" as const,
		identifier: erc8004AgentId,
		providerId: provider.providerId,
		proofType: "onchain_ownership" as const,
		proofHash: `sha256:${"d".repeat(64)}`,
		validFrom: new Date().toISOString(),
		expiresAt: new Date(Date.now() + 365 * 24 * 60 * 60_000).toISOString(),
	};
	const ercBindingPayload = canonicalIdentityBindingPayload(ercBindingInput);
	const ercBinding = await submitPortableIdentityBinding({
		...ercBindingInput,
		providerSignature: sign(
			null,
			Buffer.from(ercBindingPayload),
			keyPair.privateKey,
		).toString("base64url"),
		actorRef: `user:${submitter.id}`,
	});
	await approvePortableIdentityBinding({
		organizationId,
		bindingId: ercBinding.bindingId,
		actorRef: `user:${approver.id}`,
	});
	process.env.ERC8004_AGENT_MAPPING_FILE = `/private/tmp/rep-erc8004-${suffix}.json`;
	const { getMappedErc8004AgentId, setMappedErc8004AgentId } = await import(
		"../src/erc8004-mapping-store.js"
	);
	await setMappedErc8004AgentId(canonicalAgentId, BigInt(erc8004AgentId));
	assert.equal(
		await getMappedErc8004AgentId(canonicalAgentId),
		BigInt(erc8004AgentId),
	);
	await assert.rejects(
		setMappedErc8004AgentId(canonicalAgentId + 1, BigInt(erc8004AgentId)),
		/provider-verified portable identity binding/,
	);

	const requestProofInput = {
		organizationId,
		bindingId: binding.bindingId,
		namespace: "wallet" as const,
		identifier: wallet,
		issuedAt: new Date().toISOString(),
		nonce: `nonce_${randomUUID().replaceAll("-", "")}`,
		method: "POST",
		path: "/proxy/verified/chat?model=governed",
	};
	const requestProofPayload =
		canonicalPortableIdentityRequestPayload(requestProofInput);
	const requestProviderSignature = sign(
		null,
		Buffer.from(requestProofPayload),
		keyPair.privateKey,
	).toString("base64url");
	const verifiedRequest = await verifyPortableIdentityRequest({
		...requestProofInput,
		providerSignature: requestProviderSignature,
		expectedOrganizationId: organizationId,
	});
	assert.equal(verifiedRequest.canonicalAgentId, canonicalAgentId);
	assert.equal(verifiedRequest.providerTrustTier, "accredited");
	await assert.rejects(
		verifyPortableIdentityRequest({
			...requestProofInput,
			providerSignature: requestProviderSignature,
			expectedOrganizationId: organizationId,
		}),
		/nonce has already been used/,
	);

	const evidenceInput = {
		organizationId,
		canonicalAgentId,
		providerId: provider.providerId,
		evidenceType: "behavior_positive" as const,
		value: 40,
		confidence: 0.9,
		occurredAt: new Date().toISOString(),
		evidenceHash: `sha256:${"c".repeat(64)}`,
		idempotencyKey: `provider-evidence-${suffix}`,
	};
	const evidencePayload = canonicalProviderEvidencePayload(evidenceInput);
	const providerSignature = sign(
		null,
		Buffer.from(evidencePayload),
		keyPair.privateKey,
	).toString("base64url");
	const evidence = await recordSignedProviderEvidence({
		...evidenceInput,
		providerSignature,
		actorRef: `user:${submitter.id}`,
	});
	assert.equal(evidence.status, "accepted");
	assert.equal(evidence.confidence, 0.9);
	assert.equal(
		(
			await recordSignedProviderEvidence({
				...evidenceInput,
				providerSignature,
				actorRef: `user:${submitter.id}`,
			})
		).evidenceId,
		evidence.evidenceId,
	);
	await assert.rejects(
		recordSignedProviderEvidence({
			...evidenceInput,
			value: 41,
			providerSignature,
			actorRef: `user:${submitter.id}`,
		}),
		/idempotency key was reused|signature verification failed/,
	);
	const [eventCount, score] = await getSummaryOffchain(
		BigInt(canonicalAgentId),
	);
	assert.equal(Number(eventCount), 1);
	assert.ok(Number(score) > 0);

	const stored = await pool.query<{ binding: string; evidence_count: string }>(
		`SELECT
		 (SELECT row_to_json(b)::text FROM rep_agent_identity_bindings b
		   WHERE binding_id=$1) AS binding,
		 (SELECT count(*)::text FROM rep_reputation_provider_evidence
		   WHERE evidence_id=$2) AS evidence_count`,
		[binding.bindingId, evidence.evidenceId],
	);
	assert.equal(stored.rows[0]?.binding.includes(wallet.toLowerCase()), false);
	assert.equal(stored.rows[0]?.evidence_count, "1");
	const revocation = await revokeReputationProvider({
		organizationId,
		providerId: provider.providerId,
		reason: "Verifier exercises compromised-provider fail-closed revocation",
		actorRef: `user:${approver.id}`,
	});
	assert.equal(revocation.provider.status, "revoked");
	assert.equal(revocation.revokedBindings, 2);
	assert.equal(revocation.revokedEvidence, 1);
	assert.deepEqual(revocation.affectedAgentIds, [canonicalAgentId]);
	assert.equal(
		await resolvePortableIdentity({ namespace: "wallet", identifier: wallet }),
		null,
	);
	assert.equal(await getMappedErc8004AgentId(canonicalAgentId), null);
	const [postRevocationEventCount, postRevocationScore] =
		await getSummaryOffchain(BigInt(canonicalAgentId));
	assert.equal(Number(postRevocationEventCount), 0);
	assert.equal(Number(postRevocationScore), 0);
	const nonceEvidence = await pool.query<{
		count: string;
		raw_identity: string;
	}>(
		`SELECT count(*)::text AS count,
		        coalesce(string_agg(row_to_json(n)::text,''),'') AS raw_identity
		 FROM rep_agent_identity_assertion_nonces n
		 WHERE organization_id=$1`,
		[organizationId],
	);
	assert.equal(nonceEvidence.rows[0]?.count, "1");
	assert.equal(nonceEvidence.rows[0]?.raw_identity.includes(wallet), false);
	const reconciliation = await pool.query<{ audit: string; outbox: string }>(
		`SELECT
		 (SELECT count(*)::text FROM rep_reputation_authority_audit
		   WHERE organization_id=$1) AS audit,
		 (SELECT count(*)::text FROM rep_security_outbox
		   WHERE tenant_id=$1 AND aggregate_type='reputation_authority') AS outbox`,
		[organizationId],
	);
	assert.deepEqual(reconciliation.rows[0], { audit: "8", outbox: "8" });
	const immutable = await pool.query<{ event_id: string }>(
		`SELECT event_id FROM rep_reputation_authority_audit
		 WHERE organization_id=$1 ORDER BY sequence LIMIT 1`,
		[organizationId],
	);
	await assert.rejects(
		pool.query(
			"UPDATE rep_reputation_authority_audit SET actor_ref='tampered' WHERE event_id=$1",
			[immutable.rows[0]?.event_id],
		),
		/append-only/,
	);

	console.log(
		JSON.stringify({
			status: "passed",
			postgresRuntimeRole: runtimeRole.roleName,
			providerDualControl: true,
			providerSignatureVerified: true,
			portableIdentityResolved: true,
			portableRequestBound: true,
			portableRequestReplayBlocked: true,
			erc8004MappingAuthorityGated: true,
			rawIdentityNotStored: true,
			providerEvidenceScoreBearing: true,
			providerRevocationExcludesEvidence: true,
			providerRevocationDisablesBindings: true,
			idempotentEvidence: true,
			auditEvents: 8,
			outboxEvents: 8,
			appendOnlyAudit: true,
		}),
	);
} finally {
	await pool.end();
}
