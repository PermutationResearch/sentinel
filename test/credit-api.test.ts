import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

type AppModule = typeof import("../src/index.js");

function freshImport(path: string) {
	return import(`${path}?t=${Date.now()}_${Math.random()}`);
}

async function createAppHarness() {
	const dir = mkdtempSync(join(tmpdir(), "rep-credit-"));
	process.env.DATA_DIR = dir;
	process.env.DEV_MODE = "true";
	process.env.REPUTATION_BACKEND = "offchain";
	process.env.PRIVY_ENABLED = "false";
	process.env.REPORTS_ENABLED = "false";
	process.env.ADMIN_API_KEY = "test-admin";
	process.env.PORT = "8000";
	process.env.BASE_URL = "http://localhost:8000";
	process.env.USER_DB_FILE = join(dir, "users.json");
	process.env.PROXY_DB_FILE = join(dir, "proxy-clients.json");
	process.env.PROXY_TOKEN_DB_FILE = join(dir, "proxy-tokens.json");
	process.env.REPORTING_DB_FILE = join(dir, "reporting.json");
	process.env.REPUTATION_DB_FILE = join(dir, "reputation.json");
	process.env.IDENTITY_RECORDS_FILE = join(dir, "identity-records.json");
	process.env.FEEDBACK_RECORDS_FILE = join(dir, "feedback-records.json");
	process.env.VALIDATION_RECORDS_FILE = join(dir, "validation-records.json");
	process.env.TRUST_RECEIPTS_FILE = join(dir, "trust-receipts.json");
	process.env.CREDIT_EVENTS_FILE = join(dir, "credit-events.json");
	process.env.COMPLIANCE_AUDIT_FILE = join(dir, "compliance-audit.json");
	process.env.ASSET_PASSPORT_FILE = join(dir, "asset-passports.json");
	process.env.CUSTODY_GOVERNANCE_FILE = join(dir, "custody-governance.json");
	process.env.CUSTODY_COMPLIANCE_FILE = join(dir, "custody-compliance.json");
	process.env.CUSTODY_POLICY_FILE = join(dir, "custody-policies.json");
	process.env.CREDIT_SHADOW_FILE = join(dir, "credit-shadow.json");
	process.env.CUSTODY_ALLOW_ADMIN_OPERATIONS = "true";

	const mod = (await freshImport("../src/index.ts")) as AppModule;
	return {
		app: mod.app,
		cleanup() {
			rmSync(dir, { recursive: true, force: true });
			for (const name of [
				"DATA_DIR",
				"USER_DB_FILE",
				"PROXY_TOKEN_DB_FILE",
				"PROXY_DB_FILE",
				"REPORTING_DB_FILE",
				"REPUTATION_DB_FILE",
				"IDENTITY_RECORDS_FILE",
				"FEEDBACK_RECORDS_FILE",
				"VALIDATION_RECORDS_FILE",
				"TRUST_RECEIPTS_FILE",
				"CREDIT_EVENTS_FILE",
				"COMPLIANCE_AUDIT_FILE",
				"ASSET_PASSPORT_FILE",
				"CUSTODY_GOVERNANCE_FILE",
				"CUSTODY_COMPLIANCE_FILE",
				"CUSTODY_POLICY_FILE",
				"CREDIT_SHADOW_FILE",
				"CUSTODY_ALLOW_ADMIN_OPERATIONS",
				"REPUTATION_BACKEND",
				"PRIVY_ENABLED",
				"REPORTS_ENABLED",
				"ADMIN_API_KEY",
				"PORT",
				"BASE_URL",
				"DEV_MODE",
			]) {
				delete process.env[name];
			}
		},
	};
}

async function registerUser(
	app: AppModule["app"],
	email: string,
): Promise<{ apiKey: string; agentId: number }> {
	const registerRes = await app.request("http://localhost:8000/auth/register", {
		method: "POST",
		headers: { "Content-Type": "application/json" },
		body: JSON.stringify({ email }),
	});
	assert.equal(registerRes.status, 201);
	const user = await registerRes.json();
	const identityRes = await app.request("http://localhost:8000/identity", {
		headers: { "x-api-key": user.apiKey },
	});
	assert.equal(identityRes.status, 200);
	const identity = await identityRes.json();
	return { apiKey: user.apiKey as string, agentId: identity.agentId as number };
}

test("credit API separates pending claims from verified financial reputation", async () => {
	const harness = await createAppHarness();
	try {
		const subject = await registerUser(
			harness.app,
			"credit-subject@test.local",
		);
		const other = await registerUser(harness.app, "credit-other@test.local");
		const auth = {
			"x-api-key": subject.apiKey,
			"Content-Type": "application/json",
		};

		const securityBeforeRes = await harness.app.request(
			`http://localhost:8000/agents/${subject.agentId}/reputation`,
			{ headers: { "x-api-key": subject.apiKey } },
		);
		const securityBefore = await securityBeforeRes.json();

		const pendingRes = await harness.app.request(
			"http://localhost:8000/credit/events",
			{
				method: "POST",
				headers: auth,
				body: JSON.stringify({
					idempotencyKey: "self-report-1",
					type: "repayment-on-time",
					facilityId: "facility-a",
					amountCents: 100_000,
					verificationSource: "lender",
				}),
			},
		);
		assert.equal(pendingRes.status, 201);
		const pending = await pendingRes.json();
		assert.equal(pending.event.verification.status, "pending");
		assert.equal(pending.scoreImpact, "pending-verification");

		const forgedVerifiedRes = await harness.app.request(
			"http://localhost:8000/credit/events",
			{
				method: "POST",
				headers: auth,
				body: JSON.stringify({
					idempotencyKey: "self-report-verified",
					type: "payment-settled",
					amountCents: 100_000,
					verified: true,
					evidenceHash: "sha256:self-asserted",
				}),
			},
		);
		assert.equal(forgedVerifiedRes.status, 403);

		const initialProfileRes = await harness.app.request(
			`http://localhost:8000/agents/${subject.agentId}/credit/profile`,
			{ headers: { "x-api-key": subject.apiKey } },
		);
		const initialProfile = await initialProfileRes.json();
		assert.equal(initialProfile.financialScore, null);
		assert.equal(initialProfile.metrics.pendingEvents, 1);
		assert.ok(
			initialProfile.reasonCodes.includes("CREDIT_PENDING_EVENTS_EXCLUDED"),
		);

		const privateProfileRes = await harness.app.request(
			`http://localhost:8000/agents/${subject.agentId}/credit/profile`,
			{ headers: { "x-api-key": other.apiKey } },
		);
		assert.equal(privateProfileRes.status, 403);

		const unauthorizedVerificationRes = await harness.app.request(
			`http://localhost:8000/credit/events/${pending.event.eventId}/verification`,
			{
				method: "POST",
				headers: auth,
				body: JSON.stringify({
					status: "verified",
					verificationSource: "servicer",
					evidenceHash: "sha256:pending-repayment-verified",
				}),
			},
		);
		assert.equal(unauthorizedVerificationRes.status, 403);

		const verificationRes = await harness.app.request(
			`http://localhost:8000/credit/events/${pending.event.eventId}/verification`,
			{
				method: "POST",
				headers: {
					"x-api-key": "test-admin",
					"Content-Type": "application/json",
				},
				body: JSON.stringify({
					status: "verified",
					verificationSource: "servicer",
					evidenceHash: "sha256:pending-repayment-verified",
				}),
			},
		);
		assert.equal(verificationRes.status, 200);
		const verification = await verificationRes.json();
		assert.equal(verification.status, "updated");
		assert.equal(verification.event.verification.status, "verified");

		for (let i = 0; i < 3; i++) {
			const verifiedRes = await harness.app.request(
				"http://localhost:8000/credit/events",
				{
					method: "POST",
					headers: {
						"x-api-key": "test-admin",
						"Content-Type": "application/json",
					},
					body: JSON.stringify({
						agentId: subject.agentId,
						idempotencyKey: `verified-repayment-${i}`,
						type: "repayment-on-time",
						facilityId: `facility-${i}`,
						amountCents: 100_000,
						verified: true,
						verificationSource: "servicer",
						evidenceHash: `sha256:repayment-${i}`,
					}),
				},
			);
			assert.equal(verifiedRes.status, 201);
		}

		const collateralBody = {
			agentId: subject.agentId,
			idempotencyKey: "verified-collateral-1",
			type: "collateral-verified",
			amountCents: 100_000,
			verified: true,
			verificationSource: "onchain",
			evidenceHash: "sha256:collateral-1",
		};
		const collateralRes = await harness.app.request(
			"http://localhost:8000/credit/events",
			{
				method: "POST",
				headers: {
					"x-api-key": "test-admin",
					"Content-Type": "application/json",
				},
				body: JSON.stringify(collateralBody),
			},
		);
		assert.equal(collateralRes.status, 201);

		const duplicateRes = await harness.app.request(
			"http://localhost:8000/credit/events",
			{
				method: "POST",
				headers: {
					"x-api-key": "test-admin",
					"Content-Type": "application/json",
				},
				body: JSON.stringify(collateralBody),
			},
		);
		assert.equal(duplicateRes.status, 200);
		assert.equal((await duplicateRes.json()).status, "duplicate");

		const conflictRes = await harness.app.request(
			"http://localhost:8000/credit/events",
			{
				method: "POST",
				headers: {
					"x-api-key": "test-admin",
					"Content-Type": "application/json",
				},
				body: JSON.stringify({ ...collateralBody, amountCents: 200_000 }),
			},
		);
		assert.equal(conflictRes.status, 409);

		const profileRes = await harness.app.request(
			`http://localhost:8000/agents/${subject.agentId}/credit/profile`,
			{ headers: { "x-api-key": subject.apiKey } },
		);
		const profile = await profileRes.json();
		assert.equal(profile.financialScore, 78);
		assert.equal(profile.riskTier, "moderate");
		assert.equal(profile.metrics.verifiedCollateralCents, 100_000);
		assert.ok(profile.confidence >= 0.5);

		const decisionRes = await harness.app.request(
			"http://localhost:8000/credit/decisions",
			{
				method: "POST",
				headers: auth,
				body: JSON.stringify({
					requestedPrincipalCents: 100_000,
					durationDays: 30,
					collateralValueCents: 100_000,
				}),
			},
		);
		assert.equal(decisionRes.status, 200);
		const decision = await decisionRes.json();
		assert.equal(decision.decision, "approve");
		assert.equal(decision.advisoryOnly, true);
		assert.ok(decision.reasonCodes.includes("CREDIT_WITHIN_POLICY"));

		const securityAfterRes = await harness.app.request(
			`http://localhost:8000/agents/${subject.agentId}/reputation`,
			{ headers: { "x-api-key": subject.apiKey } },
		);
		const securityAfter = await securityAfterRes.json();
		assert.equal(securityAfter.combinedScore, securityBefore.combinedScore);
	} finally {
		harness.cleanup();
	}
});

test("a verified recent default forces an advisory decline", async () => {
	const harness = await createAppHarness();
	try {
		const subject = await registerUser(harness.app, "defaulted@test.local");
		const defaultRes = await harness.app.request(
			"http://localhost:8000/credit/events",
			{
				method: "POST",
				headers: {
					"x-api-key": "test-admin",
					"Content-Type": "application/json",
				},
				body: JSON.stringify({
					agentId: subject.agentId,
					idempotencyKey: "verified-default-1",
					type: "default",
					facilityId: "facility-defaulted",
					amountCents: 50_000,
					verified: true,
					verificationSource: "lender",
					evidenceHash: "sha256:default-1",
				}),
			},
		);
		assert.equal(defaultRes.status, 201);

		const decisionRes = await harness.app.request(
			"http://localhost:8000/credit/decisions",
			{
				method: "POST",
				headers: {
					"x-api-key": subject.apiKey,
					"Content-Type": "application/json",
				},
				body: JSON.stringify({
					requestedPrincipalCents: 10_000,
					durationDays: 7,
				}),
			},
		);
		const decision = await decisionRes.json();
		assert.equal(decision.decision, "decline");
		assert.ok(decision.reasonCodes.includes("CREDIT_RECENT_DEFAULT"));
	} finally {
		harness.cleanup();
	}
});

test("custody policy API rejects proposals outside active principal and duration limits", async () => {
	const harness = await createAppHarness();
	const headers = {
		"x-api-key": "test-admin",
		"Content-Type": "application/json",
	};
	try {
		const assetRes = await harness.app.request(
			"http://localhost:8000/custody/assets",
			{
				method: "POST",
				headers,
				body: JSON.stringify({
					organizationId: "org_credit_api_test",
					assetClass: "business_inventory",
					jurisdiction: "US-TX",
					description: "Secured inventory pool",
					spvComplianceRefHash: "sha256:inventory-spv-compliance",
				}),
			},
		);
		assert.equal(assetRes.status, 201);
		const { asset } = await assetRes.json();
		const proposal = {
			organizationId: "org_credit_api_test",
			borrowerRef: "borrower:inventory-one",
			borrowerComplianceRefHash: "sha256:inventory-borrower-compliance",
			beneficialOwnerComplianceRefHashes: [],
			borrowerType: "business",
			requestedPrincipalCents: 4_900_000,
			aprBps: 1_500,
			originationFeeCents: 0,
			scheduledPaymentCount: 1,
			currency: "USD",
			durationDays: 29,
			jurisdiction: "US-TX",
			proposedBy: "originator:one",
			expiresAt: new Date(Date.now() + 86_400_000).toISOString(),
		};
		const durationRes = await harness.app.request(
			`http://localhost:8000/custody/assets/${asset.assetId}/proposals`,
			{
				method: "POST",
				headers,
				body: JSON.stringify({ ...proposal, durationDays: 31 }),
			},
		);
		assert.equal(durationRes.status, 422);
		assert.match(JSON.stringify(await durationRes.json()), /duration exceeds/);

		const principalRes = await harness.app.request(
			`http://localhost:8000/custody/assets/${asset.assetId}/proposals`,
			{
				method: "POST",
				headers,
				body: JSON.stringify({
					...proposal,
					requestedPrincipalCents: 5_000_001,
				}),
			},
		);
		assert.equal(principalRes.status, 422);
		assert.match(
			JSON.stringify(await principalRes.json()),
			/principal exceeds/,
		);

		const acceptedRes = await harness.app.request(
			`http://localhost:8000/custody/assets/${asset.assetId}/proposals`,
			{
				method: "POST",
				headers,
				body: JSON.stringify(proposal),
			},
		);
		assert.equal(acceptedRes.status, 201);
	} finally {
		harness.cleanup();
	}
});

test("funding endpoint rejects shadow recommendation authority explicitly", async () => {
	const harness = await createAppHarness();
	process.env.CUSTODY_PILOT_FUNDING_ENABLED = "true";
	process.env.CUSTODY_SIMULATION_MODE = "true";
	try {
		const response = await harness.app.request(
			"http://localhost:8000/custody/assets/asset_not_authorized/fund",
			{
				method: "POST",
				headers: {
					"x-api-key": "test-admin",
					"Content-Type": "application/json",
				},
				body: JSON.stringify({
					principalCents: 100_000,
					currency: "USD",
					lenderRef: "lender:test",
					borrowerRef: "borrower:test",
					committeeProposalId: "proposal_123456789",
					shadowRecommendationId: "shadow_rec_forbidden",
					idempotencyKey: "shadow-must-not-fund",
				}),
			},
		);
		assert.equal(response.status, 422);
		assert.match(
			JSON.stringify(await response.json()),
			/no funding authority/i,
		);
	} finally {
		delete process.env.CUSTODY_PILOT_FUNDING_ENABLED;
		delete process.env.CUSTODY_SIMULATION_MODE;
		harness.cleanup();
	}
});

test("credit routes are published in OpenAPI", async () => {
	const harness = await createAppHarness();
	try {
		const res = await harness.app.request("http://localhost:8000/openapi.json");
		const document = await res.json();
		assert.ok(document.paths["/credit/events"].post);
		assert.ok(document.paths["/credit/events/{eventId}/verification"].post);
		assert.ok(document.paths["/agents/{agentId}/credit/profile"].get);
		assert.ok(document.paths["/credit/decisions"].post);
		assert.ok(document.paths["/custody/workspace"].get);
		assert.ok(document.paths["/custody/policies"].get);
		assert.ok(document.paths["/custody/policies"].post);
		assert.ok(document.paths["/custody/shadow"].get);
		assert.ok(
			document.paths[
				"/custody/governance/proposals/{proposalId}/shadow-recommendations"
			].post,
		);
		assert.ok(
			document.paths[
				"/custody/shadow/recommendations/{recommendationId}/actual-decision"
			].post,
		);
		assert.ok(document.paths["/custody/assets/{assetId}/proposals"].post);
		assert.ok(
			document.paths["/custody/governance/proposals/{proposalId}/decisions"]
				.post,
		);
		assert.ok(document.paths["/custody/assets/{assetId}/fund"].post);
	} finally {
		harness.cleanup();
	}
});
