/**
 * Integration matrix: reputation tier × billing path (subscription quota vs PAYG credits).
 *
 * Policy uses mode=surcharge + blockOnInjection=false so requests forward and billing
 * always runs; tier is seeded via POST /feedback (dev mock chain).
 */

import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { getRepTier } from "../src/plans.js";

type AppModule = typeof import("../src/index.js");

/** Per `store.consumeRequest`: PAYG `read` cost is `round(0.005 * mult * 100)` cents per request. */

function installEchoFetchStub() {
	const originalFetch = globalThis.fetch;
	const upstreamUrl = "https://127.0.0.2";

	globalThis.fetch = async (
		input: RequestInfo | URL,
		init?: RequestInit,
	): Promise<Response> => {
		const url =
			typeof input === "string"
				? input
				: input instanceof URL
					? input.toString()
					: input.url;

		if (!url.startsWith(upstreamUrl)) {
			return originalFetch(input, init);
		}

		const body = typeof init?.body === "string" ? init.body : "";
		return new Response(
			JSON.stringify({ echo: body, path: new URL(url).pathname }),
			{
				status: 200,
				headers: { "Content-Type": "application/json" },
			},
		);
	};

	return {
		url: upstreamUrl,
		close() {
			globalThis.fetch = originalFetch;
		},
	};
}

async function createHarness(upstreamUrl: string) {
	const dir = mkdtempSync(join(tmpdir(), "rep-billing-matrix-"));
	process.env.DATA_DIR = dir;

	process.env.DEV_MODE = "true";
	process.env.REPUTATION_BACKEND = "offchain";
	process.env.PRIVY_ENABLED = "false";
	process.env.REPORTS_ENABLED = "false";
	process.env.ADMIN_API_KEY = "admin-secret-billing-matrix-32charsxx";
	process.env.PORT = "0";
	process.env.BASE_URL = "http://localhost:0";
	process.env.USER_DB_FILE = join(dir, "users.json");
	process.env.PROXY_DB_FILE = join(dir, "proxy.json");
	process.env.PROXY_TOKEN_DB_FILE = join(dir, "proxy-tokens.json");
	process.env.REPORTING_DB_FILE = join(dir, "reporting.json");
	process.env.REPUTATION_DB_FILE = join(dir, "reputation.json");
	process.env.INSPECTOR_URL = "http://127.0.0.1:59999";
	process.env.VEILSTREAM_ENABLED = "false";
	delete process.env.REDIS_URL;
	delete process.env.DATABASE_URL;

	const mod = (await import(
		`../src/index.ts?t=${Date.now()}_${Math.random()}`
	)) as AppModule;
	const { getUserByKey, updateUser } = await import("../src/store.js");
	const { app } = mod;
	const base = "http://localhost:0";

	async function registerUser(email: string): Promise<string> {
		const res = await app.request(`${base}/auth/register`, {
			method: "POST",
			headers: { "Content-Type": "application/json" },
			body: JSON.stringify({ email }),
		});
		assert.equal(res.status, 201);
		const body = await res.json();
		return body.apiKey as string;
	}

	async function registerProxy(
		apiKey: string,
		clientId: string,
	): Promise<void> {
		const res = await app.request(`${base}/proxy/register`, {
			method: "POST",
			headers: { "x-api-key": apiKey, "Content-Type": "application/json" },
			body: JSON.stringify({
				clientId,
				name: `${clientId}-proxy`,
				targetBaseUrl: upstreamUrl,
				authHeader: "Authorization",
				authValue: "Bearer upstream-token",
				policy: {
					mode: "surcharge",
					blockOnInjection: false,
					reputationBlockThreshold: -40,
				},
			}),
		});
		assert.equal(res.status, 201);
	}

	async function getAgentId(apiKey: string): Promise<number> {
		const idRes = await app.request(`${base}/identity`, {
			headers: { "x-api-key": apiKey },
		});
		const { agentId } = (await idRes.json()) as { agentId: number };
		return agentId;
	}

	async function seedFeedback(
		apiKey: string,
		agentId: number,
		value: number,
	): Promise<void> {
		const res = await app.request(`${base}/feedback`, {
			method: "POST",
			headers: { "x-api-key": apiKey, "Content-Type": "application/json" },
			body: JSON.stringify({ agentId, value, comment: "billing-matrix-seed" }),
		});
		assert.equal(res.status, 200, `feedback seed failed: ${await res.text()}`);
	}

	async function proxyPost(
		apiKey: string,
		clientId: string,
	): Promise<Response> {
		return app.request(`${base}/proxy/${clientId}/chat`, {
			method: "POST",
			headers: {
				"x-api-key": apiKey,
				"Content-Type": "application/json",
			},
			body: JSON.stringify({ prompt: "Say hello in three words." }),
		});
	}

	function cleanup() {
		rmSync(dir, { recursive: true, force: true });
		[
			"DATA_DIR",
			"USER_DB_FILE",
			"PROXY_DB_FILE",
			"PROXY_TOKEN_DB_FILE",
			"REPORTING_DB_FILE",
			"REPUTATION_DB_FILE",
			"REPUTATION_BACKEND",
			"PRIVY_ENABLED",
			"REPORTS_ENABLED",
			"ADMIN_API_KEY",
			"PORT",
			"BASE_URL",
			"DEV_MODE",
			"INSPECTOR_URL",
			"VEILSTREAM_ENABLED",
		].forEach((k) => {
			delete process.env[k];
		});
	}

	return {
		app,
		base,
		registerUser,
		registerProxy,
		getAgentId,
		seedFeedback,
		proxyPost,
		getUserByKey,
		updateUser,
		cleanup,
	};
}

function expectedCreditDeltaCents(mult: number): number {
	return Math.round(0.005 * mult * 100);
}

test("billing matrix: trusted / risky / trap × subscription reads delta", async () => {
	const upstream = installEchoFetchStub();
	const h = await createHarness(upstream.url);
	try {
		// Seeded combined scores map into standard (1×), risky (1.5× → ceil 2 reads), trap-flagged (2.5× → 3 reads).
		const tiers: Array<{ name: string; seeds: number[]; expectUnits: number }> =
			[
				{ name: "trusted", seeds: [100], expectUnits: 1 },
				{ name: "risky", seeds: [-15], expectUnits: 2 },
				{ name: "trap-flagged", seeds: [-40, -40], expectUnits: 3 },
			];

		for (const row of tiers) {
			const apiKey = await h.registerUser(
				`matrix-sub-${row.name}-${Date.now()}@test.local`,
			);
			h.updateUser(apiKey, {
				plan: "free",
				readsUsed: 0,
				writesUsed: 0,
				creditsCents: 0,
			});

			const clientId = `sub-${row.name}-${Date.now()}`;
			await h.registerProxy(apiKey, clientId);
			const agentId = await h.getAgentId(apiKey);
			for (const v of row.seeds) await h.seedFeedback(apiKey, agentId, v);

			const before = h.getUserByKey(apiKey)?.readsUsed ?? 0;
			const res = await h.proxyPost(apiKey, clientId);
			assert.equal(
				res.status,
				200,
				`${row.name}: expected 200, got ${res.status}`,
			);
			const multHdr = res.headers.get("x-rep-multiplier");
			assert.ok(multHdr, `${row.name}: missing X-Rep-Multiplier`);
			const after = h.getUserByKey(apiKey)?.readsUsed ?? 0;
			assert.equal(
				after - before,
				row.expectUnits,
				`${row.name}: readsUsed delta ${after - before} !== ${row.expectUnits} (multiplier header ${multHdr})`,
			);
		}
	} finally {
		h.cleanup();
		upstream.close();
	}
});

test("billing matrix: trusted / risky / trap × PAYG credits delta", async () => {
	const upstream = installEchoFetchStub();
	const h = await createHarness(upstream.url);
	try {
		const cases: Array<{ name: string; seeds: number[] }> = [
			{ name: "trusted", seeds: [100] },
			{ name: "risky", seeds: [-15] },
			{ name: "trap-flagged", seeds: [-40, -40] },
		];

		for (const row of cases) {
			const apiKey = await h.registerUser(
				`matrix-payg-${row.name}-${Date.now()}@test.local`,
			);
			h.updateUser(apiKey, {
				plan: "free",
				readsUsed: 200,
				writesUsed: 0,
				creditsCents: 100_000,
			});

			const clientId = `payg-${row.name}-${Date.now()}`;
			await h.registerProxy(apiKey, clientId);
			const agentId = await h.getAgentId(apiKey);
			for (const v of row.seeds) await h.seedFeedback(apiKey, agentId, v);

			const rep = await h.app.request(
				`${h.base}/agents/${agentId}/reputation`,
				{
					headers: { "x-api-key": apiKey },
				},
			);
			const { combinedScore } = (await rep.json()) as { combinedScore: number };
			const tier = getRepTier(combinedScore, false);

			const before = h.getUserByKey(apiKey)?.creditsCents ?? 0;
			const res = await h.proxyPost(apiKey, clientId);
			assert.equal(res.status, 200);
			const multHdr = Number(res.headers.get("x-rep-multiplier") ?? "NaN");
			assert.ok(
				Number.isFinite(multHdr),
				`${row.name}: missing or invalid X-Rep-Multiplier`,
			);
			assert.ok(
				multHdr >= tier.multiplier * 0.999 &&
					multHdr <= tier.multiplier * 1.001,
				`${row.name}: header mult ${multHdr} vs tier ${tier.multiplier} (${tier.tier})`,
			);

			const after = h.getUserByKey(apiKey)?.creditsCents ?? 0;
			const delta = before - after;
			const expected = expectedCreditDeltaCents(tier.multiplier);
			assert.ok(delta > 0, `${row.name}: expected credits to decrease`);
			assert.equal(
				delta,
				expected,
				`${row.name}: credit delta ${delta}c vs expected ${expected}c at PAYG.read=$0.005 (combinedScore≈${combinedScore}). ` +
					"Note: many multipliers round to the same whole cent per request at this price.",
			);
		}
	} finally {
		h.cleanup();
		upstream.close();
	}
});
