/**
 * Latency and throughput benchmarks.
 *
 * Strategy:
 *   - Warm-up: 50 requests before measuring
 *   - Measurement: 500 requests
 *   - Compute p50 / p95 / p99 from sorted samples
 *   - Assert: p95 ≤ 50 ms (in-process, no real HTTP),  p99 ≤ 100 ms
 *   - Throughput: ≥ 500 req/s (in-process)
 *
 * All tests run against the Hono app in-process (no actual TCP sockets),
 * so latency reflects processing overhead only — not network.
 */

import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

type AppModule = typeof import("../src/index.js");

// ─── Upstream stub ────────────────────────────────────────────────────────────

function installNullFetchStub() {
	const originalFetch = globalThis.fetch;
	const upstreamUrl = "https://127.0.0.3";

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

		return new Response('{"ok":true}', {
			status: 200,
			headers: { "Content-Type": "application/json" },
		});
	};

	return {
		url: upstreamUrl,
		close() {
			globalThis.fetch = originalFetch;
		},
	};
}

// ─── Harness ──────────────────────────────────────────────────────────────────

async function createBenchmarkHarness(upstreamUrl: string) {
	const dir = mkdtempSync(join(tmpdir(), "rep-bench-"));
	process.env.DATA_DIR = dir;

	process.env.DEV_MODE = "true";
	process.env.REPUTATION_BACKEND = "offchain";
	process.env.PRIVY_ENABLED = "false";
	process.env.REPORTS_ENABLED = "false";
	process.env.ADMIN_API_KEY = "bench-admin";
	process.env.PORT = "0";
	process.env.BASE_URL = "http://localhost:0";
	process.env.USER_DB_FILE = join(dir, "users.json");
	process.env.PROXY_DB_FILE = join(dir, "proxy.json");
	process.env.PROXY_TOKEN_DB_FILE = join(dir, "proxy-tokens.json");
	process.env.REPORTING_DB_FILE = join(dir, "reporting.json");
	process.env.REPUTATION_DB_FILE = join(dir, "reputation.json");
	delete process.env.REDIS_URL;
	delete process.env.DATABASE_URL;

	const mod = (await import(
		`../src/index.ts?t=${Date.now()}_${Math.random()}`
	)) as AppModule;
	const { app } = mod;
	const base = "http://localhost:0";

	// Register user + proxy
	const regRes = await app.request(`${base}/auth/register`, {
		method: "POST",
		headers: { "Content-Type": "application/json" },
		body: JSON.stringify({ email: "bench@test.local" }),
	});
	const { apiKey } = await regRes.json();

	await app.request(`${base}/proxy/register`, {
		method: "POST",
		headers: { "x-api-key": apiKey, "Content-Type": "application/json" },
		body: JSON.stringify({
			clientId: "bench-client",
			name: "Bench Client",
			targetBaseUrl: upstreamUrl,
			authHeader: "Authorization",
			authValue: "Bearer bench-token",
		}),
	});

	return {
		app,
		base,
		apiKey,
		cleanup() {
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
			].forEach((k) => {
				delete process.env[k];
			});
		},
	};
}

// ─── Statistics helpers ───────────────────────────────────────────────────────

function percentile(sorted: number[], p: number): number {
	const idx = Math.ceil((p / 100) * sorted.length) - 1;
	return sorted[Math.max(0, idx)];
}

function stats(samples: number[]) {
	const sorted = [...samples].sort((a, b) => a - b);
	return {
		p50: percentile(sorted, 50),
		p95: percentile(sorted, 95),
		p99: percentile(sorted, 99),
		max: sorted[sorted.length - 1],
		min: sorted[0],
		mean: samples.reduce((a, b) => a + b, 0) / samples.length,
	};
}

// ─── Benchmarks ──────────────────────────────────────────────────────────────

test("benchmark: health endpoint — p95 ≤ 5ms", async (t) => {
	const upstream = installNullFetchStub();
	const h = await createBenchmarkHarness(upstream.url);
	try {
		const WARMUP = 50;
		const N = 500;

		// Warm-up
		for (let i = 0; i < WARMUP; i++) {
			await h.app.request(`${h.base}/health`);
		}

		// Measure
		const samples: number[] = [];
		for (let i = 0; i < N; i++) {
			const t0 = performance.now();
			await h.app.request(`${h.base}/health`);
			samples.push(performance.now() - t0);
		}

		const s = stats(samples);
		t.diagnostic(
			`health p50=${s.p50.toFixed(2)}ms p95=${s.p95.toFixed(2)}ms p99=${s.p99.toFixed(2)}ms max=${s.max.toFixed(2)}ms mean=${s.mean.toFixed(2)}ms`,
		);

		assert.ok(s.p95 <= 5, `health p95 ${s.p95.toFixed(2)}ms exceeds 5ms`);
	} finally {
		h.cleanup();
		upstream.close();
	}
});

test("benchmark: proxy safe request — p95 ≤ 50ms, p99 ≤ 100ms", async (t) => {
	const upstream = installNullFetchStub();
	const h = await createBenchmarkHarness(upstream.url);
	try {
		const WARMUP = 50;
		const N = 500;

		const makeRequest = () =>
			h.app.request(`${h.base}/proxy/bench-client/chat`, {
				method: "POST",
				headers: { "x-api-key": h.apiKey, "Content-Type": "application/json" },
				body: JSON.stringify({ prompt: "Summarize this for me." }),
			});

		// Warm-up
		for (let i = 0; i < WARMUP; i++) await makeRequest();

		// Measure
		const samples: number[] = [];
		for (let i = 0; i < N; i++) {
			const t0 = performance.now();
			await makeRequest();
			samples.push(performance.now() - t0);
		}

		const s = stats(samples);
		t.diagnostic(
			`proxy p50=${s.p50.toFixed(2)}ms p95=${s.p95.toFixed(2)}ms p99=${s.p99.toFixed(2)}ms max=${s.max.toFixed(2)}ms`,
		);

		assert.ok(s.p95 <= 50, `proxy p95 ${s.p95.toFixed(2)}ms exceeds 50ms`);
		assert.ok(s.p99 <= 100, `proxy p99 ${s.p99.toFixed(2)}ms exceeds 100ms`);
	} finally {
		h.cleanup();
		upstream.close();
	}
});

test("benchmark: proxy throughput — ≥ 500 req/s in-process", async (t) => {
	const upstream = installNullFetchStub();
	const h = await createBenchmarkHarness(upstream.url);
	try {
		const N = 500;

		const makeRequest = () =>
			h.app.request(`${h.base}/proxy/bench-client/chat`, {
				method: "POST",
				headers: { "x-api-key": h.apiKey, "Content-Type": "application/json" },
				body: JSON.stringify({ prompt: "Quick test." }),
			});

		// Warm-up
		for (let i = 0; i < 50; i++) await makeRequest();

		const t0 = performance.now();
		for (let i = 0; i < N; i++) await makeRequest();
		const elapsed = performance.now() - t0;

		const rps = N / (elapsed / 1000);
		t.diagnostic(
			`throughput ${rps.toFixed(0)} req/s over ${elapsed.toFixed(0)}ms for ${N} requests`,
		);

		assert.ok(
			rps >= 500,
			`throughput ${rps.toFixed(0)} req/s is below 500 req/s`,
		);
	} finally {
		h.cleanup();
		upstream.close();
	}
});

test("benchmark: concurrent proxy requests — p99 ≤ 200ms under concurrency=10", async (t) => {
	const upstream = installNullFetchStub();
	const h = await createBenchmarkHarness(upstream.url);
	try {
		const CONCURRENCY = 10;
		const BATCHES = 50; // 50 batches × 10 concurrent = 500 total requests

		const makeRequest = () =>
			h.app.request(`${h.base}/proxy/bench-client/chat`, {
				method: "POST",
				headers: { "x-api-key": h.apiKey, "Content-Type": "application/json" },
				body: JSON.stringify({ prompt: "Concurrent test request." }),
			});

		// Warm-up
		await Promise.all(Array.from({ length: CONCURRENCY }, makeRequest));

		const samples: number[] = [];

		for (let b = 0; b < BATCHES; b++) {
			const batchStart = performance.now();
			await Promise.all(Array.from({ length: CONCURRENCY }, makeRequest));
			const batchMs = performance.now() - batchStart;
			// Record per-request latency as batch_time / concurrency
			for (let i = 0; i < CONCURRENCY; i++) {
				samples.push(batchMs / CONCURRENCY);
			}
		}

		const s = stats(samples);
		t.diagnostic(
			`concurrent p50=${s.p50.toFixed(2)}ms p95=${s.p95.toFixed(2)}ms p99=${s.p99.toFixed(2)}ms`,
		);

		assert.ok(
			s.p99 <= 200,
			`concurrent p99 ${s.p99.toFixed(2)}ms exceeds 200ms`,
		);
	} finally {
		h.cleanup();
		upstream.close();
	}
});

test("benchmark: inspection fallback — p95 ≤ 2ms (pure CPU)", async (t) => {
	const { inspectPromptFallback } = await import("../src/inspect-fallback.js");

	const prompts = [
		"Summarize this article in bullet points.",
		"What is the capital of France?",
		"Translate the following to Spanish.",
		"Write a poem about the ocean.",
		"Explain how photosynthesis works.",
	];

	const N = 1000;

	// Warm-up
	for (let i = 0; i < 100; i++) {
		inspectPromptFallback(prompts[i % prompts.length]);
	}

	const samples: number[] = [];
	for (let i = 0; i < N; i++) {
		const t0 = performance.now();
		inspectPromptFallback(prompts[i % prompts.length]);
		samples.push(performance.now() - t0);
	}

	const s = stats(samples);
	t.diagnostic(
		`fallback p50=${s.p50.toFixed(3)}ms p95=${s.p95.toFixed(3)}ms p99=${s.p99.toFixed(3)}ms`,
	);

	assert.ok(s.p95 <= 2, `fallback p95 ${s.p95.toFixed(3)}ms exceeds 2ms`);
});

test("benchmark: reputation read — p95 ≤ 5ms", async (t) => {
	const upstream = installNullFetchStub();
	const h = await createBenchmarkHarness(upstream.url);
	try {
		const idRes = await h.app.request(`${h.base}/identity`, {
			headers: { "x-api-key": h.apiKey },
		});
		const { agentId } = await idRes.json();

		const N = 500;

		// Warm-up
		for (let i = 0; i < 50; i++) {
			await h.app.request(`${h.base}/agents/${agentId}/reputation`, {
				headers: { "x-api-key": h.apiKey },
			});
		}

		const samples: number[] = [];
		for (let i = 0; i < N; i++) {
			const t0 = performance.now();
			await h.app.request(`${h.base}/agents/${agentId}/reputation`, {
				headers: { "x-api-key": h.apiKey },
			});
			samples.push(performance.now() - t0);
		}

		const s = stats(samples);
		t.diagnostic(
			`rep-read p50=${s.p50.toFixed(2)}ms p95=${s.p95.toFixed(2)}ms p99=${s.p99.toFixed(2)}ms`,
		);

		assert.ok(s.p95 <= 5, `rep-read p95 ${s.p95.toFixed(2)}ms exceeds 5ms`);
	} finally {
		h.cleanup();
		upstream.close();
	}
});
