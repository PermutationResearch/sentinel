import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

type AppModule = typeof import("../src/index.js");

async function harness() {
	const directory = mkdtempSync(join(tmpdir(), "rep-console-credit-"));
	Object.assign(process.env, {
		DATA_DIR: directory,
		DEV_MODE: "true",
		REPUTATION_BACKEND: "offchain",
		PRIVY_ENABLED: "false",
		REPORTS_ENABLED: "false",
		ADMIN_API_KEY: "console-test-admin-key",
		PORT: "8000",
		BASE_URL: "http://localhost:8000",
		USER_DB_FILE: join(directory, "users.json"),
		PROXY_DB_FILE: join(directory, "proxy-clients.json"),
		PROXY_TOKEN_DB_FILE: join(directory, "proxy-tokens.json"),
		REPORTING_DB_FILE: join(directory, "reporting.json"),
		REPUTATION_DB_FILE: join(directory, "reputation.json"),
		IDENTITY_RECORDS_FILE: join(directory, "identity-records.json"),
		FEEDBACK_RECORDS_FILE: join(directory, "feedback-records.json"),
		VALIDATION_RECORDS_FILE: join(directory, "validation-records.json"),
		TRUST_RECEIPTS_FILE: join(directory, "trust-receipts.json"),
		CREDIT_EVENTS_FILE: join(directory, "credit-events.json"),
		COMPLIANCE_AUDIT_FILE: join(directory, "compliance-audit.json"),
		ASSET_PASSPORT_FILE: join(directory, "asset-passports.json"),
		CUSTODY_AUTHORITY_FILE: join(directory, "custody-authorities.json"),
		CUSTODY_GOVERNANCE_FILE: join(directory, "custody-governance.json"),
		CUSTODY_COMPLIANCE_FILE: join(directory, "custody-compliance.json"),
		CUSTODY_POLICY_FILE: join(directory, "custody-policies.json"),
		CREDIT_SHADOW_FILE: join(directory, "credit-shadow.json"),
		AGENT_SECURITY_HISTORY_FILE: join(directory, "security-history.json"),
		DASHBOARD_SESSION_SECRET: "console-test-session-secret",
	});
	const module = (await import(
		`../src/index.ts?console-credit=${Date.now()}_${Math.random()}`
	)) as AppModule;
	return {
		app: module.app,
		cleanup() {
			rmSync(directory, { recursive: true, force: true });
			for (const key of [
				"DATA_DIR",
				"DEV_MODE",
				"REPUTATION_BACKEND",
				"PRIVY_ENABLED",
				"REPORTS_ENABLED",
				"ADMIN_API_KEY",
				"PORT",
				"BASE_URL",
				"USER_DB_FILE",
				"PROXY_DB_FILE",
				"PROXY_TOKEN_DB_FILE",
				"REPORTING_DB_FILE",
				"REPUTATION_DB_FILE",
				"IDENTITY_RECORDS_FILE",
				"FEEDBACK_RECORDS_FILE",
				"VALIDATION_RECORDS_FILE",
				"TRUST_RECEIPTS_FILE",
				"CREDIT_EVENTS_FILE",
				"COMPLIANCE_AUDIT_FILE",
				"ASSET_PASSPORT_FILE",
				"CUSTODY_AUTHORITY_FILE",
				"CUSTODY_GOVERNANCE_FILE",
				"CUSTODY_COMPLIANCE_FILE",
				"CUSTODY_POLICY_FILE",
				"CREDIT_SHADOW_FILE",
				"AGENT_SECURITY_HISTORY_FILE",
				"DASHBOARD_SESSION_SECRET",
				"CUSTODY_LIVE_MODE",
			])
				delete process.env[key];
		},
	};
}

async function registerAndSignIn(app: AppModule["app"], email: string) {
	const registration = await app.request(
		"http://localhost:8000/auth/register",
		{
			method: "POST",
			headers: { "content-type": "application/json" },
			body: JSON.stringify({ email }),
		},
	);
	assert.equal(registration.status, 201);
	const account = (await registration.json()) as { apiKey: string };
	const signIn = await app.request("http://localhost:8000/console/session", {
		method: "POST",
		headers: { "content-type": "application/x-www-form-urlencoded" },
		body: new URLSearchParams({ apiKey: account.apiKey }).toString(),
	});
	assert.equal(signIn.status, 303);
	const cookie = signIn.headers.get("set-cookie");
	assert.ok(cookie?.includes("rp_dash="));
	assert.ok(cookie?.includes("HttpOnly"));
	assert.ok(cookie?.includes("SameSite=Strict"));
	assert.ok(!cookie?.includes(account.apiKey));
	return { apiKey: account.apiKey, cookie: cookie?.split(";")[0] ?? "" };
}

test("client console binds a user session, bootstraps an organization, and creates an asset", async () => {
	const setup = await harness();
	try {
		const anonymous = await setup.app.request(
			"http://localhost:8000/console/credit",
		);
		assert.equal(anonymous.status, 303);
		assert.equal(anonymous.headers.get("location"), "/console/signin");

		const operator = await registerAndSignIn(
			setup.app,
			"operator@northstar.test",
		);
		const start = await setup.app.request(
			"http://localhost:8000/console/credit",
			{ headers: { cookie: operator.cookie } },
		);
		assert.equal(start.status, 200);
		assert.match(await start.text(), /Establish your lender workspace/);

		const createOrganization = await setup.app.request(
			"http://localhost:8000/console/organizations",
			{
				method: "POST",
				headers: {
					cookie: operator.cookie,
					"content-type": "application/x-www-form-urlencoded",
				},
				body: new URLSearchParams({
					organizationId: "northstar-credit",
				}).toString(),
			},
		);
		assert.equal(createOrganization.status, 303);
		assert.match(
			createOrganization.headers.get("location") ?? "",
			/organizationId=northstar-credit/,
		);

		const workspace = await setup.app.request(
			"http://localhost:8000/console/credit?organizationId=northstar-credit",
			{ headers: { cookie: operator.cookie } },
		);
		assert.equal(workspace.status, 200);
		const workspaceHtml = await workspace.text();
		assert.match(workspaceHtml, /Capital authority control room/);
		assert.match(workspaceHtml, /aria-current="page">Overview/);
		assert.match(workspaceHtml, /pilot mode · live funding disabled/);
		const operations = await setup.app.request(
			"http://localhost:8000/console/credit?organizationId=northstar-credit&view=operations",
			{ headers: { cookie: operator.cookie } },
		);
		assert.equal(operations.status, 200);
		assert.match(await operations.text(), /Operating desk/);
		const lenderSidebar = workspaceHtml.match(
			/<aside class="side"[^>]*>([\s\S]*?)<\/aside>/,
		)?.[1];
		assert.ok(lenderSidebar);
		for (const heading of [
			"ASSESS",
			"PROTECT",
			"INTELLIGENCE",
			"LENDING",
			"TREASURY",
			"GOVERNANCE",
			"BILLING",
		])
			assert.match(lenderSidebar, new RegExp(heading));
		assert.match(lenderSidebar, /Home/);
		assert.match(lenderSidebar, /Get started/);
		assert.match(lenderSidebar, /Collateral register/);
		assert.match(lenderSidebar, /data-nav-section="nav-assess"/);
		assert.match(lenderSidebar, /<summary class="nav-trigger">/);
		assert.match(
			lenderSidebar,
			/<details class="nav-section nav-section--active" open data-nav-section="nav-lending">/,
		);
		assert.doesNotMatch(
			workspaceHtml,
			/\.nav-item--active\{[^}]*inset 2px 0 0 var\(--accent\)/,
		);
		assert.doesNotMatch(lenderSidebar, /Platform home|OPERATE|ASSURANCE/);

		const platformHome = await setup.app.request(
			"http://localhost:8000/console",
			{ headers: { cookie: operator.cookie } },
		);
		const platformSidebar = (await platformHome.text()).match(
			/<aside class="side"[^>]*>([\s\S]*?)<\/aside>/,
		)?.[1];
		assert.ok(platformSidebar);
		for (const heading of [
			"ASSESS",
			"PROTECT",
			"INTELLIGENCE",
			"LENDING",
			"TREASURY",
			"GOVERNANCE",
			"BILLING",
		])
			assert.match(platformSidebar, new RegExp(heading));

		const receipts = await setup.app.request(
			"http://localhost:8000/console/receipts?organizationId=northstar-credit",
			{ headers: { cookie: operator.cookie } },
		);
		assert.equal(receipts.status, 200);
		const receiptsHtml = await receipts.text();
		assert.match(receiptsHtml, /Trust receipt ledger/);
		assert.match(receiptsHtml, /No trust receipts in this view/);
		assert.doesNotMatch(receiptsHtml, /404|Not Found/);

		const privatePayments = await setup.app.request(
			"http://localhost:8000/console/private-payments?organizationId=northstar-credit",
			{ headers: { cookie: operator.cookie } },
		);
		assert.equal(privatePayments.status, 200);
		const privatePaymentsHtml = await privatePayments.text();
		assert.match(
			privatePaymentsHtml,
			/Payment evidence, from instruction to journal/,
		);
		assert.match(privatePaymentsHtml, /Simulation only/);
		assert.match(privatePaymentsHtml, /liveSettlementEnabled: false/);
		assert.match(privatePaymentsHtml, /Download auditor pack/);
		assert.doesNotMatch(privatePaymentsHtml, /404|Not Found/);
		const auditPack = await setup.app.request(
			"http://localhost:8000/console/private-payments/audit-pack.json?organizationId=northstar-credit&releaseId=review-2026-07",
			{ headers: { cookie: operator.cookie } },
		);
		assert.equal(auditPack.status, 200);
		assert.match(
			auditPack.headers.get("content-disposition") ?? "",
			/review-2026-07-audit-pack\.json/,
		);
		const auditBody = (await auditPack.json()) as {
			workstreams: unknown[];
			liveSettlementEnabled: boolean;
		};
		assert.equal(auditBody.workstreams.length, 8);
		assert.equal(auditBody.liveSettlementEnabled, false);

		const proxyEndpoints = await setup.app.request(
			"http://localhost:8000/console/proxy?organizationId=northstar-credit",
			{ headers: { cookie: operator.cookie } },
		);
		assert.equal(proxyEndpoints.status, 200);
		const proxyHtml = await proxyEndpoints.text();
		assert.match(proxyHtml, /Protected gateway inventory/);
		assert.match(proxyHtml, /Register a protected endpoint/);
		assert.doesNotMatch(proxyHtml, /404|Not Found/);

		const reputation = await setup.app.request(
			"http://localhost:8000/console/reputation?organizationId=northstar-credit",
			{ headers: { cookie: operator.cookie } },
		);
		assert.equal(reputation.status, 200);
		const reputationHtml = await reputation.text();
		assert.match(reputationHtml, /Combined security reputation/);
		assert.match(reputationHtml, /Financial reputation/);
		assert.doesNotMatch(reputationHtml, /404|Not Found/);

		for (const route of ["policy", "compliance", "billing"]) {
			const response = await setup.app.request(
				`http://localhost:8000/console/${route}?organizationId=northstar-credit`,
				{ headers: { cookie: operator.cookie } },
			);
			assert.equal(response.status, 200, `${route} console route`);
			assert.doesNotMatch(await response.text(), /404|Not Found/);
		}

		const createAsset = await setup.app.request(
			"http://localhost:8000/console/credit/assets",
			{
				method: "POST",
				headers: {
					cookie: operator.cookie,
					"content-type": "application/x-www-form-urlencoded",
				},
				body: new URLSearchParams({
					organizationId: "northstar-credit",
					assetClass: "high_value_art",
					jurisdiction: "DE",
					description: "Basquiat study, 1982",
					spvComplianceRefHash: "sha256:northstar-spv-evidence",
					serialOrTitleRefHash: "sha256:basquiat-title-evidence",
					physicalLocationRef: "vault:frankfurt:bay-14",
				}).toString(),
			},
		);
		assert.equal(createAsset.status, 303);

		const populated = await setup.app.request(
			"http://localhost:8000/console/credit?organizationId=northstar-credit&view=workflow",
			{ headers: { cookie: operator.cookie } },
		);
		assert.equal(populated.status, 200);
		assert.match(await populated.text(), /Basquiat study, 1982/);

		process.env.CUSTODY_LIVE_MODE = "true";
		const blockedLiveMutation = await setup.app.request(
			"http://localhost:8000/console/credit/assets",
			{
				method: "POST",
				headers: {
					cookie: operator.cookie,
					"content-type": "application/x-www-form-urlencoded",
				},
				body: new URLSearchParams({
					organizationId: "northstar-credit",
					assetClass: "vehicle",
					jurisdiction: "US-FL",
					description: "Vehicle that must not be created in live mode",
					spvComplianceRefHash: "sha256:blocked-live-spv-evidence",
				}).toString(),
			},
		);
		assert.equal(blockedLiveMutation.status, 503);
		delete process.env.CUSTODY_LIVE_MODE;
	} finally {
		setup.cleanup();
	}
});

test("client console rejects cross-organization access", async () => {
	const setup = await harness();
	try {
		const owner = await registerAndSignIn(setup.app, "owner@tenant.test");
		await setup.app.request("http://localhost:8000/console/organizations", {
			method: "POST",
			headers: {
				cookie: owner.cookie,
				"content-type": "application/x-www-form-urlencoded",
			},
			body: new URLSearchParams({ organizationId: "owner-credit" }).toString(),
		});
		const outsider = await registerAndSignIn(setup.app, "outsider@tenant.test");
		const denied = await setup.app.request(
			"http://localhost:8000/console/credit?organizationId=owner-credit",
			{ headers: { cookie: outsider.cookie } },
		);
		assert.equal(denied.status, 403);
	} finally {
		setup.cleanup();
	}
});
