import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

// Every file-backed store the app opens, pointed at a temp folder so the test
// never writes into ./data.
const FILE_SETTINGS = [
	"AGENT_SECURITY_HISTORY_FILE",
	"ASSET_PASSPORT_FILE",
	"COMPLIANCE_AUDIT_FILE",
	"CREDIT_BANDIT_ATTRIBUTIONS_FILE",
	"CREDIT_EVENTS_FILE",
	"CREDIT_SHADOW_FILE",
	"CUSTODY_AUTHORITY_FILE",
	"CUSTODY_COMPLIANCE_FILE",
	"CUSTODY_GOVERNANCE_FILE",
	"CUSTODY_POLICY_FILE",
	"ENTITY_REP_DB_FILE",
	"ESCALATION_DB_FILE",
	"FALSE_POSITIVE_REVIEW_DB_FILE",
	"FEEDBACK_RECORDS_FILE",
	"IDENTITY_RECORDS_FILE",
	"PROXY_DB_FILE",
	"PROXY_TOKEN_DB_FILE",
	"REPORTING_DB_FILE",
	"REPUTATION_DB_FILE",
	"THREAT_INTEL_FILE",
	"TRUST_RECEIPTS_FILE",
	"USER_DB_FILE",
	"VALIDATION_RECORDS_FILE",
	"ERC8004_AGENT_MAPPING_FILE",
];
const OTHER_SETTINGS = [
	"DEV_MODE",
	"DATA_DIR",
	"DATABASE_URL",
	"REDIS_URL",
	"ADMIN_API_KEY",
	"PRIVY_ENABLED",
	"REPORTS_ENABLED",
];

async function withApp(
	run: (ctx: {
		app: typeof import("../src/index.js")["app"];
		apiKey: string;
		base: string;
	}) => Promise<void>,
) {
	const dir = mkdtempSync(join(tmpdir(), "sentinel-proxy-secret-"));
	const saved = new Map<string, string | undefined>();
	for (const key of [...FILE_SETTINGS, ...OTHER_SETTINGS]) {
		saved.set(key, process.env[key]);
	}
	try {
		for (const key of FILE_SETTINGS) {
			process.env[key] = join(dir, `${key.toLowerCase()}.json`);
		}
		process.env.DEV_MODE = "true";
		process.env.DATA_DIR = dir;
		process.env.DATABASE_URL = "";
		process.env.REDIS_URL = "";
		process.env.ADMIN_API_KEY = "admin-proxy-secret-test-key-32chars";
		process.env.PRIVY_ENABLED = "false";
		process.env.REPORTS_ENABLED = "false";

		const { app } = (await import(
			`../src/index.ts?t=${Date.now()}_${Math.random()}`
		)) as typeof import("../src/index.js");
		const base = "http://localhost:8000";
		const reg = await app.request(`${base}/auth/register`, {
			method: "POST",
			headers: { "Content-Type": "application/json" },
			// Stores stay loaded between tests in this file, so each test signs up anew.
			body: JSON.stringify({
				email: `proxy-secret-${Date.now()}-${Math.random()}@test.local`,
			}),
		});
		assert.equal(reg.status, 201);
		const apiKey = ((await reg.json()) as { apiKey: string }).apiKey;
		await run({ app, apiKey, base });
	} finally {
		for (const [key, value] of saved) {
			if (value === undefined) delete process.env[key];
			else process.env[key] = value;
		}
		rmSync(dir, { recursive: true, force: true });
	}
}

// Shaped like a value the store wrote: enc:<iv>:<tag>:<ciphertext>.
const STORED_CIPHERTEXT = "enc:00112233445566778899aabb:00112233:deadbeef";

test("proxy registration refuses secrets already in the stored enc: form", async () => {
	await withApp(async ({ app, apiKey, base }) => {
		const register = (clientId: string, extra: Record<string, unknown>) =>
			app.request(`${base}/proxy/register`, {
				method: "POST",
				headers: { "Content-Type": "application/json", "x-api-key": apiKey },
				body: JSON.stringify({
					clientId,
					name: "Secret input",
					targetBaseUrl: "https://127.0.0.1",
					authValue: "Bearer upstream",
					contacts: [],
					...extra,
				}),
			});

		const authValue = await register("enc-auth-value", {
			authValue: STORED_CIPHERTEXT,
		});
		assert.equal(authValue.status, 422, "enc: authValue must be refused");

		const siemToken = await register("enc-siem-token", {
			siemExport: {
				enabled: true,
				destinations: [
					{
						type: "splunk-hec",
						url: "https://splunk.example.com",
						token: STORED_CIPHERTEXT,
					},
				],
			},
		});
		assert.equal(siemToken.status, 422, "enc: SIEM token must be refused");

		const secureSecret = await register("enc-secure-secret", {
			secureMode: { enabled: true, secret: STORED_CIPHERTEXT },
		});
		assert.equal(
			secureSecret.status,
			422,
			"enc: secure-mode secret must be refused",
		);

		const plain = await register("plain-auth-value", {});
		assert.equal(plain.status, 201, "a plain secret still registers");
	});
});

test("/health publishes dead-letter counts but no job names or errors", async () => {
	await withApp(async ({ app, base }) => {
		const { enqueueJob, drainQueue, queueStats } = await import(
			"../src/job-queue.js"
		);
		const secretName = "ipCluster:rep_do_not_publish_this_key";
		enqueueJob(
			secretName,
			async () => {
				throw new Error("lookup failed for reg-apikey:rep_do_not_publish");
			},
			{ maxRetries: 0 },
		);
		await drainQueue();
		assert.ok(
			queueStats().dlq.recent.some((entry) => entry.name === secretName),
			"the failed job reaches the dead-letter list",
		);

		const health = await app.request(`${base}/health`);
		const text = await health.text();
		assert.ok(
			!text.includes("rep_do_not_publish"),
			"/health must not include dead-letter job names or errors",
		);
		const body = JSON.parse(text) as { queue: { dlq: { size: number } } };
		assert.ok(body.queue.dlq.size >= 1, "/health still counts dead letters");
	});
});
