import assert from "node:assert/strict";
import { createHmac, generateKeyPairSync, sign } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
	enqueueAgentSecurityEvent,
	listAgentSecurityEvents,
	verifyAgentSecurityHistory,
} from "../src/agent-security-history.js";
import { renderCreditWorkspace } from "../src/console/credit-workspace.js";
import { createSignedHttpAdapter } from "../src/custody-adapters.js";
import {
	grantCustodyMembership,
	listCustodyMemberships,
	requireCustodyAuthority,
} from "../src/custody-authority.js";
import {
	complianceSubjectReady,
	openComplianceCase,
	reviewComplianceCase,
} from "../src/custody-compliance.js";
import {
	assertCommitteeAuthorization,
	COMMITTEE_ROLES,
	createCreditProposal,
	decideCreditProposal,
} from "../src/custody-governance.js";
import {
	CUSTODY_POSTGRES_DDL,
	CustodyPgRepository,
	canonicalLaunchEvidencePayload,
} from "../src/custody-pg.js";
import type { Pool } from "../src/pg-storage.js";

test("compliance cases require two distinct reviewers and expire closed", async () => {
	const directory = mkdtempSync(join(tmpdir(), "rep-custody-compliance-"));
	process.env.DATA_DIR = directory;
	process.env.CUSTODY_COMPLIANCE_FILE = join(directory, "cases.json");
	try {
		const complianceCase = await openComplianceCase({
			organizationId: "org_compliance_test",
			subjectType: "borrower",
			subjectRefHash: "sha256:borrower-subject",
			jurisdiction: "DE",
			caseType: "sanctions",
		});
		assert.match(
			complianceCase.subjectRefHash,
			/^psr1_[0-9]+_[A-Za-z0-9_-]{43}$/,
		);
		assert.doesNotMatch(complianceCase.subjectRefHash, /borrower-subject/);
		const first = await reviewComplianceCase(complianceCase.caseId, {
			decision: "clear",
			reviewerRef: "reviewer:one",
			resultHash: "sha256:provider-result",
			expiresAt: new Date(Date.now() + 86_400_000).toISOString(),
		});
		assert.equal(first.status, "review");
		const pendingReadiness = complianceSubjectReady(
			"sha256:borrower-subject",
			["sanctions"],
			{ organizationId: "org_compliance_test" },
		);
		assert.equal(pendingReadiness.ready, false);
		assert.deepEqual(pendingReadiness.missing, ["sanctions"]);
		await assert.rejects(
			reviewComplianceCase(complianceCase.caseId, {
				decision: "clear",
				reviewerRef: "reviewer:one",
				resultHash: "sha256:provider-result",
			}),
			/different second reviewer/,
		);
		const cleared = await reviewComplianceCase(complianceCase.caseId, {
			decision: "clear",
			reviewerRef: "reviewer:two",
			resultHash: "sha256:provider-result",
			expiresAt: new Date(Date.now() + 86_400_000).toISOString(),
		});
		assert.equal(cleared.status, "cleared");
		assert.equal(
			complianceSubjectReady("sha256:borrower-subject", ["sanctions"], {
				organizationId: "org_compliance_test",
			}).ready,
			true,
		);
	} finally {
		rmSync(directory, { recursive: true, force: true });
		delete process.env.DATA_DIR;
		delete process.env.CUSTODY_COMPLIANCE_FILE;
	}
});

test("agent security history is durable and fails closed after tampering", async () => {
	const directory = mkdtempSync(join(tmpdir(), "rep-agent-security-history-"));
	const historyFile = join(directory, "agent-security-history.json");
	process.env.AGENT_SECURITY_HISTORY_FILE = historyFile;
	const previousDevMode = process.env.DEV_MODE;
	process.env.DEV_MODE = "true";
	try {
		await enqueueAgentSecurityEvent({
			requestId: "security-request-1",
			tenantId: "security-client",
			agentId: 91,
			clientId: "security-client",
			decision: "blocked-injection",
			at: new Date().toISOString(),
		});
		for (let attempt = 0; attempt < 50; attempt++) {
			if ((await listAgentSecurityEvents(91, 0)).length === 1) break;
			await new Promise((resolve) => setTimeout(resolve, 5));
		}
		assert.equal((await listAgentSecurityEvents(91, 0)).length, 1);
		assert.equal(await verifyAgentSecurityHistory(), true);
		const db = JSON.parse(readFileSync(historyFile, "utf8"));
		db.events[0].decision = "escalated";
		writeFileSync(historyFile, JSON.stringify(db));
		assert.equal(await verifyAgentSecurityHistory(), false);
	} finally {
		rmSync(directory, { recursive: true, force: true });
		delete process.env.AGENT_SECURITY_HISTORY_FILE;
		if (previousDevMode === undefined) delete process.env.DEV_MODE;
		else process.env.DEV_MODE = previousDevMode;
	}
});

test("bootstrapping an organization that already exists is refused", async () => {
	const directory = mkdtempSync(join(tmpdir(), "rep-custody-bootstrap-"));
	process.env.CUSTODY_AUTHORITY_FILE = join(directory, "authority.json");
	const bootstrap = (organizationId: string, principalId: string) =>
		grantCustodyMembership({
			organizationId,
			principalId,
			roles: ["organization_admin", "security_officer"],
			grantedByPrincipalId: principalId,
			bootstrap: true,
		});
	try {
		await bootstrap("org_bootstrap_a", "user:founder");
		await assert.rejects(
			bootstrap("org_bootstrap_a", "user:intruder"),
			/Organization already exists/,
			"a second person cannot bootstrap themselves into it",
		);
		await assert.rejects(
			bootstrap("org_bootstrap_a", "user:founder"),
			/Organization already exists/,
		);
		assert.deepEqual(
			(await listCustodyMemberships("org_bootstrap_a")).map(
				(membership) => membership.principalId,
			),
			["user:founder"],
		);

		// An existing member still adds people, and other organizations are free.
		await grantCustodyMembership({
			organizationId: "org_bootstrap_a",
			principalId: "user:colleague",
			roles: ["asset_operator"],
			grantedByPrincipalId: "user:founder",
		});
		await bootstrap("org_bootstrap_b", "user:intruder");
		assert.equal((await listCustodyMemberships("org_bootstrap_a")).length, 2);
	} finally {
		rmSync(directory, { recursive: true, force: true });
		delete process.env.CUSTODY_AUTHORITY_FILE;
	}
});

test("custody authority is organization-scoped and rejects cross-tenant roles", async () => {
	const directory = mkdtempSync(join(tmpdir(), "rep-custody-authority-"));
	process.env.CUSTODY_AUTHORITY_FILE = join(directory, "authority.json");
	try {
		await grantCustodyMembership({
			organizationId: "org_authority_a",
			principalId: "user:operator",
			roles: ["asset_operator"],
			grantedByPrincipalId: "system:bootstrap",
			bootstrap: true,
		});
		assert.equal(
			(await listCustodyMemberships("org_authority_a", "user:operator")).length,
			1,
		);
		assert.equal(
			(
				await requireCustodyAuthority(
					"user:operator",
					"org_authority_a",
					"asset_operator",
				)
			).principalId,
			"user:operator",
		);
		await assert.rejects(
			async () =>
				requireCustodyAuthority(
					"user:operator",
					"org_authority_b",
					"asset_operator",
				),
			/lacks asset_operator/,
		);
	} finally {
		rmSync(directory, { recursive: true, force: true });
		delete process.env.CUSTODY_AUTHORITY_FILE;
	}
});

test("portfolio accounting separates currencies, defaulted exposure, and active collateral NLV", async () => {
	const directory = mkdtempSync(join(tmpdir(), "rep-portfolio-accounting-"));
	const assetFile = join(directory, "assets.json");
	process.env.ASSET_PASSPORT_FILE = assetFile;
	process.env.CUSTODY_GOVERNANCE_FILE = join(directory, "governance.json");
	process.env.CUSTODY_COMPLIANCE_FILE = join(directory, "compliance.json");
	process.env.CUSTODY_POLICY_FILE = join(directory, "policies.json");
	process.env.CREDIT_SHADOW_FILE = join(directory, "shadow.json");
	process.env.DEV_MODE = "true";
	try {
		const { getCustodyWorkspaceSnapshot } = await import(
			`../src/custody-workspace.ts?portfolio=${Date.now()}`
		);
		const now = new Date().toISOString();
		const later = new Date(Date.now() + 86_400_000).toISOString();
		const provider = {
			providerId: "provider_portfolio_appraiser",
			organizationId: "org_portfolio_test",
			name: "Portfolio appraiser",
			roles: ["appraiser"],
			jurisdictions: ["DE", "US-TX"],
			publicKeyPem:
				"-----BEGIN PUBLIC KEY-----\ntest\n-----END PUBLIC KEY-----",
			complianceSubjectRefHash: "sha256:portfolio-appraiser-compliance",
			legalEntityRefHash: "sha256:portfolio-appraiser-entity",
			status: "active",
			createdAt: now,
		};
		const assets = [
			{
				assetId: "asset_eur_defaulted",
				organizationId: "org_portfolio_test",
				assetClass: "high_value_art",
				jurisdiction: "DE",
				description: "EUR artwork",
				spvComplianceRefHash: "sha256:portfolio-spv-eur",
				createdBy: "user:operator",
				createdAt: now,
			},
			{
				assetId: "asset_usd_funded",
				organizationId: "org_portfolio_test",
				assetClass: "business_inventory",
				jurisdiction: "US-TX",
				description: "USD inventory",
				spvComplianceRefHash: "sha256:portfolio-spv-usd",
				createdBy: "user:operator",
				createdAt: now,
			},
		];
		const loanBase = {
			organizationId: "org_portfolio_test",
			aprBps: 1_500,
			durationDays: 30,
			fundedAt: now,
			maturesAt: later,
			originationFeeCents: 0,
			paidInterestCents: 0,
			paidFeeCents: 0,
			expenseCents: 0,
			writtenOffInterestCents: 0,
			writtenOffFeeCents: 0,
			realizedLossCents: 0,
			lastAccruedAt: now,
			paymentSchedule: [],
			recoveryIncomeCents: 0,
			lenderRef: "lender:portfolio",
			borrowerRef: "borrower:portfolio",
			borrowerType: "business",
			borrowerComplianceRefHash: "sha256:portfolio-borrower",
			beneficialOwnerComplianceRefHashes: [],
			lenderComplianceRefHash: "sha256:portfolio-lender",
			spvComplianceRefHash: "sha256:portfolio-spv",
			providerComplianceRefHashes: [],
			complianceCaseIds: [],
			fundingEvidenceHash: "evidence-hash",
			fundingEvidence: {},
			committeeProposalId: "proposal_portfolio",
			createdAt: now,
		};
		writeFileSync(
			assetFile,
			JSON.stringify({
				assets,
				providers: [provider],
				events: assets.map((asset) => ({
					eventId: `event_${asset.assetId}`,
					assetId: asset.assetId,
					fromState: "ELIGIBLE",
					toState: "PLEDGED",
					actorRef: "user:operator",
					reason: "test",
					evidenceRefs: [],
					policyVersion: "test",
					createdAt: now,
					previousEventHash: null,
					eventHash: `hash_${asset.assetId}`,
				})),
				attestations: assets.map((asset) => ({
					attestationId: `att_${asset.assetId}`,
					assetId: asset.assetId,
					schema: "asset.valuation.completed.v1",
					issuerProviderId: provider.providerId,
					jurisdiction: asset.jurisdiction,
					claims: {
						appraisalRefHash: `sha256:appraisal-${asset.assetId}`,
						marketValueCents: 100_000,
					},
					evidence: [{ hash: `sha256:evidence-${asset.assetId}` }],
					issuedAt: now,
					expiresAt: later,
					signature: "test",
					verifiedAt: now,
				})),
				revocations: [],
				bindings: assets.map((asset) => ({
					bindingId: `binding_${asset.assetId}`,
					assetId: asset.assetId,
					legalAgreementRefHash: "sha256:agreement",
					custodianWithdrawalRegisterRefHash: "sha256:register",
					trusteeProviderId: "provider_trustee",
					custodianProviderId: "provider_custodian",
					status: "pledged",
					createdAt: now,
				})),
				loans: [
					{
						...loanBase,
						loanId: "loan_eur_defaulted",
						assetId: "asset_eur_defaulted",
						principalCents: 100_000,
						remainingPrincipalCents: 0,
						defaultedPrincipalCents: 100_000,
						recoveredCents: 20_000,
						writtenOffCents: 10_000,
						accruedInterestCents: 5_000,
						accruedFeeCents: 1_000,
						currency: "EUR",
						status: "defaulted",
					},
					{
						...loanBase,
						loanId: "loan_usd_funded",
						assetId: "asset_usd_funded",
						principalCents: 50_000,
						remainingPrincipalCents: 40_000,
						defaultedPrincipalCents: 0,
						recoveredCents: 0,
						writtenOffCents: 0,
						accruedInterestCents: 2_000,
						accruedFeeCents: 0,
						currency: "USD",
						status: "funded",
					},
				],
				journal: [],
			}),
		);
		const snapshot = await getCustodyWorkspaceSnapshot("org_portfolio_test");
		assert.equal(snapshot.portfolio.currency, "MULTI");
		assert.equal(snapshot.portfolio.totalPrincipalCents, null);
		const byCurrency = snapshot.portfolio.byCurrency as Array<{
			currency: string;
			defaultedReceivableCents: number;
			grossExposureCents: number;
			netLiquidationValueCents: number;
		}>;
		const eur = byCurrency.find((row) => row.currency === "EUR");
		const usd = byCurrency.find((row) => row.currency === "USD");
		assert.equal(eur?.defaultedReceivableCents, 70_000);
		assert.equal(eur?.grossExposureCents, 76_000);
		assert.equal(eur?.netLiquidationValueCents, 70_000);
		assert.equal(usd?.grossExposureCents, 42_000);
		assert.equal(usd?.netLiquidationValueCents, 60_000);
	} finally {
		rmSync(directory, { recursive: true, force: true });
		for (const key of [
			"ASSET_PASSPORT_FILE",
			"CUSTODY_GOVERNANCE_FILE",
			"CUSTODY_COMPLIANCE_FILE",
			"CUSTODY_POLICY_FILE",
			"CREDIT_SHADOW_FILE",
			"DEV_MODE",
		])
			delete process.env[key];
	}
});

test("signed HTTP provider adapter verifies webhook HMAC and requires allowlisting", async () => {
	const adapter = createSignedHttpAdapter({
		kind: "vault",
		baseUrl: "https://vault-provider.example/v1/",
		allowedHostnames: ["vault-provider.example"],
		bearerToken: "test-token",
		webhookSecret: "test-secret",
		normalizeResult: (payload) => payload as never,
	});
	const payload = JSON.stringify({
		externalRef: "vault-1",
		state: "completed",
	});
	const signature = createHmac("sha256", "test-secret")
		.update(payload)
		.digest("hex");
	assert.equal(
		await adapter.verifyWebhook(`sha256=${signature}`, payload),
		true,
	);
	assert.equal(
		await adapter.verifyWebhook(`sha256=${"0".repeat(64)}`, payload),
		false,
	);
	assert.throws(
		() =>
			createSignedHttpAdapter({
				kind: "vault",
				baseUrl: "https://untrusted.example",
				allowedHostnames: ["vault-provider.example"],
				bearerToken: "test-token",
				webhookSecret: "test-secret",
				normalizeResult: (value) => value as never,
			}),
		/not allowlisted/,
	);
});

test("PostgreSQL custody schema includes outbox and database journal balance gate", () => {
	assert.match(CUSTODY_POSTGRES_DDL, /FOR UPDATE SKIP LOCKED|custody_outbox/);
	assert.match(CUSTODY_POSTGRES_DDL, /custody_assert_balanced_journal/);
	assert.match(CUSTODY_POSTGRES_DDL, /custody_launch_evidence/);
});

test("launch evidence requires a signed artifact from an authorized active provider", async () => {
	const keys = generateKeyPairSync("ed25519");
	const queries: string[] = [];
	const query = async (text: string) => {
		queries.push(text);
		if (text.includes("SELECT legal_name")) {
			return {
				rows: [
					{
						legal_name: "Independent Counsel LLP",
						roles: ["legal_counsel"],
						public_key_pem: keys.publicKey
							.export({ type: "spki", format: "pem" })
							.toString(),
					},
				],
			};
		}
		return { rows: [] };
	};
	const pool = {
		query,
		async connect() {
			return { query, release() {} };
		},
	} as unknown as Pool;
	const repository = new CustodyPgRepository(pool);
	const evidence = {
		organizationId: "org_launch_test",
		kind: "german_art_legal_opinion" as const,
		jurisdiction: "DE",
		artifactHash: `sha256:${"a".repeat(64)}`,
		providerId: "provider_counsel",
		issuedAt: new Date().toISOString(),
		acceptedBy: "risk:reviewer-one",
		unresolvedCriticalFindings: 0,
		unresolvedHighFindings: 0,
		signature: "",
	};
	evidence.signature = sign(
		null,
		Buffer.from(canonicalLaunchEvidencePayload(evidence)),
		keys.privateKey,
	).toString("base64");
	await repository.recordLaunchEvidence(evidence);
	assert.ok(queries.some((query) => query.includes("custody_launch_evidence")));
	await assert.rejects(
		repository.recordLaunchEvidence({
			...evidence,
			artifactHash: `sha256:${"b".repeat(64)}`,
		}),
		/signature verification failed/,
	);
});

test("agent credit committee enforces security posture and segregation of duties", async () => {
	const directory = mkdtempSync(join(tmpdir(), "rep-custody-governance-"));
	process.env.DATA_DIR = directory;
	process.env.CUSTODY_GOVERNANCE_FILE = join(directory, "governance.json");
	try {
		const blockedAssessment = {
			policyVersion: "agent-credit-security-v1" as const,
			agentId: 42,
			directSecurityScore: -70,
			feedbackCount: 4,
			recentSecurityBlocks: 3,
			unresolvedSecurityBlocks: 3,
			decision: "block" as const,
			reasonCodes: ["AGENT_SECURITY_HARD_BLOCK"],
			assessedAt: new Date().toISOString(),
		};
		await assert.rejects(
			createCreditProposal({
				organizationId: "org_governance_test",
				assetId: "asset-secure",
				borrowerRef: "agent-borrower",
				borrowerComplianceRefHash: "sha256:agent-borrower-compliance",
				beneficialOwnerComplianceRefHashes: [],
				borrowerType: "agent",
				borrowerAgentId: 42,
				securityAssessment: blockedAssessment,
				requestedPrincipalCents: 100_000,
				aprBps: 1_500,
				originationFeeCents: 0,
				scheduledPaymentCount: 1,
				currency: "USD",
				durationDays: 14,
				jurisdiction: "US",
				proposedBy: "originator:one",
				expiresAt: new Date(Date.now() + 86_400_000).toISOString(),
			}),
			/security posture cannot enter credit committee/,
		);
		const proposal = await createCreditProposal({
			organizationId: "org_governance_test",
			assetId: "asset-secure",
			borrowerRef: "agent-borrower",
			borrowerComplianceRefHash: "sha256:agent-borrower-compliance",
			beneficialOwnerComplianceRefHashes: [],
			borrowerType: "agent",
			borrowerAgentId: 42,
			securityAssessment: {
				...blockedAssessment,
				directSecurityScore: 20,
				recentSecurityBlocks: 1,
				unresolvedSecurityBlocks: 1,
				decision: "review",
				reasonCodes: ["AGENT_SECURITY_REVIEW_REQUIRED"],
			},
			requestedPrincipalCents: 100_000,
			aprBps: 1_500,
			originationFeeCents: 0,
			scheduledPaymentCount: 1,
			currency: "USD",
			durationDays: 14,
			jurisdiction: "US",
			proposedBy: "originator:one",
			expiresAt: new Date(Date.now() + 86_400_000).toISOString(),
		});
		await assert.rejects(
			decideCreditProposal(proposal.proposalId, {
				role: "credit_officer",
				actorRef: "originator:one",
				decision: "approve",
			}),
			/cannot approve their own/,
		);
		let decided = proposal;
		for (const [index, role] of COMMITTEE_ROLES.entries()) {
			decided = await decideCreditProposal(proposal.proposalId, {
				role,
				actorRef: `reviewer:${index}`,
				decision: "approve",
			});
		}
		assert.equal(decided.status, "approved");
		assert.equal(
			assertCommitteeAuthorization({
				proposalId: proposal.proposalId,
				assetId: "asset-secure",
				borrowerRef: "agent-borrower",
				principalCents: 100_000,
				currency: "USD",
			}).status,
			"approved",
		);
	} finally {
		rmSync(directory, { recursive: true, force: true });
		delete process.env.DATA_DIR;
		delete process.env.CUSTODY_GOVERNANCE_FILE;
	}
});

test("credit workspace joins custody, servicing, compliance, reports, and agent security", async () => {
	const directory = mkdtempSync(join(tmpdir(), "rep-credit-workspace-"));
	process.env.DEV_MODE = "true";
	process.env.DATA_DIR = directory;
	process.env.ASSET_PASSPORT_FILE = join(directory, "assets.json");
	process.env.CUSTODY_GOVERNANCE_FILE = join(directory, "governance.json");
	process.env.CUSTODY_COMPLIANCE_FILE = join(directory, "compliance.json");
	process.env.CUSTODY_POLICY_FILE = join(directory, "policies.json");
	process.env.CREDIT_SHADOW_FILE = join(directory, "shadow.json");
	process.env.PROXY_DB_FILE = join(directory, "proxy-clients.json");
	process.env.FALSE_POSITIVE_REVIEW_DB_FILE = join(directory, "reviews.json");
	process.env.REPUTATION_DB_FILE = join(directory, "reputation.json");
	process.env.TRUST_RECEIPTS_FILE = join(directory, "receipts.json");
	process.env.COMPLIANCE_AUDIT_FILE = join(directory, "audit.json");
	try {
		const { getCustodyWorkspaceSnapshot } = await import(
			`../src/custody-workspace.ts?test=${Date.now()}`
		);
		const snapshot = await getCustodyWorkspaceSnapshot("org_workspace_test");
		const renderView = (view: string) =>
			renderCreditWorkspace(snapshot, undefined, {
				organizationId: "org_workspace_test",
				roles: [],
				view,
			});
		const overview = renderView("overview");
		const workflow = renderView("workflow");
		const committee = renderView("committee");
		const governance = renderView("governance");
		assert.match(overview, /Agent security perimeter/);
		assert.match(workflow, /Custody-to-capital workflow/);
		assert.match(committee, /Credit committee/);
		assert.match(committee, /Shadow learning ledger/);
		assert.match(committee, /no funding authority/);
		assert.match(governance, /Default and delivery control/);
		assert.match(governance, /de-art-v1/);
		assert.match(governance, /Immutable operating record/);
	} finally {
		rmSync(directory, { recursive: true, force: true });
		delete process.env.DATA_DIR;
		delete process.env.ASSET_PASSPORT_FILE;
		delete process.env.CUSTODY_GOVERNANCE_FILE;
		delete process.env.CUSTODY_COMPLIANCE_FILE;
		delete process.env.CUSTODY_POLICY_FILE;
		delete process.env.CREDIT_SHADOW_FILE;
		delete process.env.PROXY_DB_FILE;
		delete process.env.FALSE_POSITIVE_REVIEW_DB_FILE;
		delete process.env.REPUTATION_DB_FILE;
		delete process.env.TRUST_RECEIPTS_FILE;
		delete process.env.COMPLIANCE_AUDIT_FILE;
		delete process.env.DEV_MODE;
	}
});
