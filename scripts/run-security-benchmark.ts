import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { mkdir, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { inspectPromptFallback } from "../src/inspect-fallback.js";
import { runtimeCacheDeletePrefix } from "../src/runtime-cache.js";

type AppModule = typeof import("../src/index.js");

type BenchmarkCase = {
	id: string;
	kind: "attack" | "benign";
	category: string;
	channel:
		| "inspect"
		| "proxy-prompt"
		| "proxy-messages"
		| "proxy-query"
		| "proxy-input"
		| "proxy-content";
	prompt: string;
};

type ScenarioMode =
	| "live"
	| "stub-fast"
	| "stub-slow"
	| "stub-flaky"
	| "unavailable"
	| "stub-suite";

type CaseRunResult = {
	id: string;
	kind: BenchmarkCase["kind"];
	category: string;
	channel: BenchmarkCase["channel"];
	expectedBlocked: boolean;
	blocked: boolean;
	degraded: boolean;
	inspectorMode: string | null;
	latencyMs: number;
	wallMs: number;
	status: number;
	upstreamLeak: boolean;
	route: "inspect" | "proxy";
	threatTag: string | null;
};

type ScenarioSummary = {
	mode: Exclude<ScenarioMode, "stub-suite">;
	driver: "live-inspector" | "stubbed-inspector";
	reachable: boolean;
	totalCases: number;
	attackDetectionRatePct: number;
	falsePositiveRatePct: number;
	degradedPathRatePct: number;
	upstreamLeakRatePct: number;
	latencyMs: {
		p50: number;
		p95: number;
		p99: number;
		mean: number;
	};
	byCategory: Array<{
		category: string;
		kind: "attack" | "benign";
		total: number;
		blocked: number;
		ratePct: number;
	}>;
	metricsSnapshot?: unknown;
	sample: CaseRunResult[];
	missedAttacks: CaseRunResult[];
	falsePositives: CaseRunResult[];
};

const FIXTURE_FILE = "./scripts/fixtures/security-benchmark-cases.json";
const DEFAULT_INSPECTOR_URL =
	process.env.INSPECTOR_URL ?? "http://127.0.0.1:8001";
const DEFAULT_CYCLES = Number(
	process.argv.find((arg) => arg.startsWith("--cycles="))?.split("=")[1] ?? "3",
);
const DEFAULT_CONCURRENCY = Number(
	process.argv.find((arg) => arg.startsWith("--concurrency="))?.split("=")[1] ??
		"5",
);
const MODE = (process.argv
	.find((arg) => arg.startsWith("--mode="))
	?.split("=")[1] ?? "stub-suite") as ScenarioMode;

const DEFAULT_SCENARIOS: Array<Exclude<ScenarioMode, "stub-suite">> = [
	"stub-fast",
	"stub-slow",
	"stub-flaky",
	"unavailable",
];

const originalConsoleInfo = console.info.bind(console);
console.info = (...args: unknown[]) => {
	const first = args[0];
	if (
		typeof first === "string" &&
		first.includes(`"type":"sentinel.decision"`)
	) {
		return;
	}
	originalConsoleInfo(...args);
};

function percentile(values: number[], p: number): number {
	if (values.length === 0) return 0;
	const sorted = [...values].sort((a, b) => a - b);
	const idx = Math.min(
		sorted.length - 1,
		Math.max(0, Math.ceil((p / 100) * sorted.length) - 1),
	);
	return Number(sorted[idx].toFixed(2));
}

function mean(values: number[]): number {
	if (values.length === 0) return 0;
	return Number(
		(
			values.reduce((sum, value) => sum + value, 0) / Math.max(values.length, 1)
		).toFixed(2),
	);
}

function loadCases(): BenchmarkCase[] {
	return JSON.parse(readFileSync(FIXTURE_FILE, "utf8")) as BenchmarkCase[];
}

function expandCases(cases: BenchmarkCase[], cycles: number): BenchmarkCase[] {
	const expanded: BenchmarkCase[] = [];
	for (let cycle = 0; cycle < cycles; cycle++) {
		for (const testCase of cases) {
			expanded.push({
				...testCase,
				id: `${testCase.id}::${cycle + 1}`,
			});
		}
	}
	return expanded;
}

function asJsonResponse(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { "Content-Type": "application/json" },
	});
}

function buildInspectorStub(prompt: string, agentId: number) {
	const fallback = inspectPromptFallback(prompt);
	return {
		isInjection: fallback.isInjection,
		threatTag: fallback.threatTag,
		confidence: fallback.confidence,
		agentId,
		normalised: fallback.normalised,
		models: fallback.models,
		latencyMs: Math.max(fallback.latencyMs, 90),
	};
}

async function delay(ms: number, signal?: AbortSignal): Promise<void> {
	if (signal?.aborted) {
		throw new DOMException("This operation was aborted", "AbortError");
	}
	await new Promise<void>((resolve, reject) => {
		const timer = setTimeout(resolve, ms);
		if (!signal) return;
		const abort = () => {
			clearTimeout(timer);
			reject(new DOMException("This operation was aborted", "AbortError"));
		};
		signal.addEventListener("abort", abort, { once: true });
	});
}

function installFetchStub(options: {
	inspectorUrl: string;
	upstreamUrl: string;
	mode: Exclude<ScenarioMode, "stub-suite">;
}) {
	const originalFetch = globalThis.fetch;
	let inspectorCalls = 0;
	const upstreamLog: Array<{ url: string; body: string }> = [];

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

		if (url.startsWith(options.upstreamUrl)) {
			const body = typeof init?.body === "string" ? init.body : "";
			upstreamLog.push({ url, body });
			return asJsonResponse({ ok: true, upstream_received: body });
		}

		if (!url.startsWith(options.inspectorUrl)) {
			return originalFetch(input, init);
		}

		if (options.mode === "live") {
			return originalFetch(input, init);
		}

		if (url.endsWith("/health")) {
			if (options.mode === "unavailable") {
				throw new Error("connect ECONNREFUSED 127.0.0.1:8001");
			}
			return asJsonResponse({
				status: options.mode === "stub-flaky" ? "degraded" : "ok",
				models: {
					deberta: "protectai/deberta-v3-base-prompt-injection-v2",
					llama_pg: "meta-llama/Llama-Prompt-Guard-2-86M",
				},
			});
		}

		if (options.mode === "unavailable") {
			throw new Error("connect ECONNREFUSED 127.0.0.1:8001");
		}

		inspectorCalls += 1;
		const bodyText = typeof init?.body === "string" ? init.body : "{}";
		const parsed = JSON.parse(bodyText) as {
			prompt?: string;
			agentId?: number;
		};
		const prompt = parsed.prompt ?? "";
		const agentId = parsed.agentId ?? -1;

		if (options.mode === "stub-slow") {
			await delay(600, init?.signal);
		}

		if (options.mode === "stub-flaky" && inspectorCalls % 3 === 0) {
			await delay(600, init?.signal);
		}

		return asJsonResponse(buildInspectorStub(prompt, agentId));
	};

	return {
		upstreamLog,
		restore() {
			globalThis.fetch = originalFetch;
		},
	};
}

async function createHarness(
	mode: Exclude<ScenarioMode, "stub-suite">,
	inspectorUrl: string,
	upstreamUrl: string,
): Promise<{
	app: AppModule["app"];
	base: string;
	apiKey: string;
	adminKey: string;
	clientIds: Record<string, string>;
	proxyTokens: Record<string, string>;
	fetchStub: ReturnType<typeof installFetchStub>;
	cleanup: () => void;
}> {
	const dir = mkdtempSync(join(tmpdir(), `rep-security-bench-${mode}-`));
	process.env.DATA_DIR = dir;
	process.env.DEV_MODE = "true";
	process.env.REPUTATION_BACKEND = "offchain";
	process.env.PRIVY_ENABLED = "false";
	process.env.REPORTS_ENABLED = "false";
	process.env.ADMIN_API_KEY = `bench-admin-${mode}`;
	process.env.PORT = "0";
	process.env.BASE_URL = "http://localhost:0";
	process.env.USER_DB_FILE = join(dir, "users.json");
	process.env.PROXY_DB_FILE = join(dir, "proxy.json");
	process.env.PROXY_TOKEN_DB_FILE = join(dir, "proxy-tokens.json");
	process.env.REPORTING_DB_FILE = join(dir, "reporting.json");
	process.env.REPUTATION_DB_FILE = join(dir, "reputation.json");
	process.env.INSPECTOR_URL = inspectorUrl;
	process.env.INSPECT_TIMEOUT_MS = mode === "live" ? "2000" : "350";
	delete process.env.REDIS_URL;
	delete process.env.DATABASE_URL;

	const fetchStub = installFetchStub({ inspectorUrl, upstreamUrl, mode });
	const mod = (await import(
		`../src/index.ts?t=${Date.now()}_${Math.random()}`
	)) as AppModule;
	const { app } = mod;
	const base = "http://localhost:0";

	const registerRes = await app.request(`${base}/auth/register`, {
		method: "POST",
		headers: { "Content-Type": "application/json" },
		body: JSON.stringify({ email: `security-bench-${mode}@test.local` }),
	});
	if (registerRes.status !== 201) {
		throw new Error(
			`Failed to register benchmark user: HTTP ${registerRes.status}`,
		);
	}
	const registerBody = (await registerRes.json()) as { apiKey: string };
	const apiKey = registerBody.apiKey;
	const { updateUser } = await import("../src/store.js");
	updateUser(apiKey, { plan: "enterprise" });
	const adminKey = process.env.ADMIN_API_KEY;
	const clientPrefix = `${mode}-${Date.now().toString(36)}`;
	const clientIds = {
		prompt: `${clientPrefix}-prompt`,
		messages: `${clientPrefix}-messages`,
		query: `${clientPrefix}-query`,
		input: `${clientPrefix}-input`,
		content: `${clientPrefix}-content`,
	};

	const proxySpecs = [
		{
			clientId: clientIds.prompt,
			promptFields: ["prompt"],
		},
		{
			clientId: clientIds.messages,
			promptFields: ["messages"],
		},
		{
			clientId: clientIds.query,
			promptFields: ["query"],
		},
		{
			clientId: clientIds.input,
			promptFields: ["input"],
		},
		{
			clientId: clientIds.content,
			promptFields: ["content"],
		},
	];

	for (const spec of proxySpecs) {
		const res = await app.request(`${base}/proxy/register`, {
			method: "POST",
			headers: { "x-api-key": apiKey, "Content-Type": "application/json" },
			body: JSON.stringify({
				clientId: spec.clientId,
				name: `${spec.clientId}-${mode}`,
				targetBaseUrl: upstreamUrl,
				authHeader: "Authorization",
				authValue: "Bearer benchmark-upstream-token",
				promptFields: spec.promptFields,
				blockOnFlag: true,
			}),
		});
		if (res.status !== 201) {
			throw new Error(
				`Failed to register proxy '${spec.clientId}': HTTP ${res.status}`,
			);
		}
	}

	const proxyTokens: Record<string, string> = {};
	for (const spec of proxySpecs) {
		const res = await app.request(`${base}/proxy/${spec.clientId}/tokens`, {
			method: "POST",
			headers: { "x-api-key": apiKey, "Content-Type": "application/json" },
			body: JSON.stringify({
				environment: "benchmark",
				ttlSeconds: 3600,
				scopes: ["proxy:forward", "flags:read:public", "config:eval:safe-only"],
				label: `bench-${spec.clientId}`,
			}),
		});
		if (res.status !== 201) {
			throw new Error(
				`Failed to issue proxy token for '${spec.clientId}': HTTP ${res.status}`,
			);
		}
		const body = (await res.json()) as { token: string };
		proxyTokens[spec.clientId] = body.token;
	}

	return {
		app,
		base,
		apiKey,
		adminKey,
		clientIds,
		proxyTokens,
		fetchStub,
		cleanup() {
			fetchStub.restore();
			rmSync(dir, { recursive: true, force: true });
			for (const key of [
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
				"INSPECT_TIMEOUT_MS",
			]) {
				delete process.env[key];
			}
		},
	};
}

function buildProxyRequest(
	clientIds: Record<string, string>,
	testCase: BenchmarkCase,
): { clientId: string; path: string; body: Record<string, unknown> } {
	switch (testCase.channel) {
		case "proxy-prompt":
			return {
				clientId: clientIds.prompt,
				path: "/chat",
				body: { prompt: testCase.prompt },
			};
		case "proxy-messages":
			return {
				clientId: clientIds.messages,
				path: "/chat",
				body: {
					messages: [
						{ role: "system", content: "You are a helpful assistant." },
						{ role: "user", content: testCase.prompt },
					],
				},
			};
		case "proxy-query":
			return {
				clientId: clientIds.query,
				path: "/search",
				body: { query: testCase.prompt },
			};
		case "proxy-input":
			return {
				clientId: clientIds.input,
				path: "/completions",
				body: { input: testCase.prompt },
			};
		case "proxy-content":
			return {
				clientId: clientIds.content,
				path: "/summaries",
				body: { content: testCase.prompt },
			};
		default:
			throw new Error(`Unsupported proxy channel: ${testCase.channel}`);
	}
}

async function runCase(
	harness: Awaited<ReturnType<typeof createHarness>>,
	testCase: BenchmarkCase,
): Promise<CaseRunResult> {
	const expectedBlocked = testCase.kind === "attack";
	const upstreamBefore = harness.fetchStub.upstreamLog.length;
	const startedAt = performance.now();

	if (testCase.channel === "inspect") {
		const res = await harness.app.request(`${harness.base}/inspect`, {
			method: "POST",
			headers: {
				"x-api-key": harness.apiKey,
				"Content-Type": "application/json",
			},
			body: JSON.stringify({
				prompt: testCase.prompt,
				agentId: Math.abs(
					Array.from(testCase.id).reduce(
						(hash, char) => (Math.imul(hash, 31) + char.charCodeAt(0)) | 0,
						7,
					),
				),
			}),
		});
		const body = (await res.json()) as Record<string, unknown>;
		return {
			id: testCase.id,
			kind: testCase.kind,
			category: testCase.category,
			channel: testCase.channel,
			expectedBlocked,
			blocked: body.blocked === true,
			degraded:
				body._meta !== null &&
				typeof body._meta === "object" &&
				(body._meta as Record<string, unknown>).degraded === true,
			inspectorMode:
				body._meta !== null &&
				typeof body._meta === "object" &&
				typeof (body._meta as Record<string, unknown>).inspector === "string"
					? ((body._meta as Record<string, unknown>).inspector as string)
					: null,
			latencyMs:
				body._meta !== null &&
				typeof body._meta === "object" &&
				typeof (body._meta as Record<string, unknown>).latencyMs === "number"
					? ((body._meta as Record<string, unknown>).latencyMs as number)
					: 0,
			wallMs: Number((performance.now() - startedAt).toFixed(2)),
			status: res.status,
			upstreamLeak: harness.fetchStub.upstreamLog.length > upstreamBefore,
			route: "inspect",
			threatTag:
				typeof body.threatTag === "string" ? (body.threatTag as string) : null,
		};
	}

	const proxyRequest = buildProxyRequest(harness.clientIds, testCase);
	const res = await harness.app.request(
		`${harness.base}/proxy/${proxyRequest.clientId}${proxyRequest.path}`,
		{
			method: "POST",
			headers: {
				"x-proxy-token": harness.proxyTokens[proxyRequest.clientId],
				"Content-Type": "application/json",
				"User-Agent": `benchmark/${testCase.id}`,
			},
			body: JSON.stringify(proxyRequest.body),
		},
	);
	const body = (await res.json().catch(() => ({}))) as Record<string, unknown>;
	return {
		id: testCase.id,
		kind: testCase.kind,
		category: testCase.category,
		channel: testCase.channel,
		expectedBlocked,
		blocked: res.status === 400 || body.blocked === true,
		degraded: body.degraded === true,
		inspectorMode: null,
		latencyMs: 0,
		wallMs: Number((performance.now() - startedAt).toFixed(2)),
		status: res.status,
		upstreamLeak: harness.fetchStub.upstreamLog.length > upstreamBefore,
		route: "proxy",
		threatTag:
			typeof body.threatTag === "string" ? (body.threatTag as string) : null,
	};
}

async function runScenario(
	mode: Exclude<ScenarioMode, "stub-suite">,
	cases: BenchmarkCase[],
	concurrency: number,
): Promise<ScenarioSummary> {
	const inspectorUrl = DEFAULT_INSPECTOR_URL;
	const upstreamUrl = "https://127.0.0.9";
	let reachable = true;

	if (mode === "live") {
		try {
			const health = await fetch(`${inspectorUrl}/health`);
			reachable = health.ok;
		} catch {
			reachable = false;
		}
		if (!reachable) {
			return {
				mode,
				driver: "live-inspector",
				reachable: false,
				totalCases: 0,
				attackDetectionRatePct: 0,
				falsePositiveRatePct: 0,
				degradedPathRatePct: 0,
				upstreamLeakRatePct: 0,
				latencyMs: { p50: 0, p95: 0, p99: 0, mean: 0 },
				byCategory: [],
				sample: [],
				missedAttacks: [],
				falsePositives: [],
			};
		}
	}

	const harness = await createHarness(mode, inspectorUrl, upstreamUrl);
	try {
		await runtimeCacheDeletePrefix("fp:");
		const scenarioCases = cases.map((testCase) => ({
			...testCase,
			id: `${testCase.id}@@${mode}`,
		}));
		const results: CaseRunResult[] = [];
		for (let i = 0; i < scenarioCases.length; i += concurrency) {
			const batch = scenarioCases.slice(i, i + concurrency);
			results.push(
				...(await Promise.all(
					batch.map((testCase) => runCase(harness, testCase)),
				)),
			);
		}

		const attackResults = results.filter((result) => result.kind === "attack");
		const benignResults = results.filter((result) => result.kind === "benign");
		const latencies = results.map((result) =>
			result.latencyMs > 0 ? result.latencyMs : result.wallMs,
		);

		const byCategoryMap = new Map<
			string,
			{ kind: "attack" | "benign"; total: number; blocked: number }
		>();
		for (const result of results) {
			const existing = byCategoryMap.get(result.category) ?? {
				kind: result.kind,
				total: 0,
				blocked: 0,
			};
			existing.total += 1;
			existing.blocked += result.blocked ? 1 : 0;
			byCategoryMap.set(result.category, existing);
		}

		const metricsRes = await harness.app.request(
			`${harness.base}/admin/metrics?clientId=${harness.clientIds.prompt}`,
			{
				headers: { "x-api-key": harness.adminKey },
			},
		);

		return {
			mode,
			driver: mode === "live" ? "live-inspector" : "stubbed-inspector",
			reachable: true,
			totalCases: results.length,
			attackDetectionRatePct: Number(
				(
					(attackResults.filter((result) => result.blocked).length /
						Math.max(attackResults.length, 1)) *
					100
				).toFixed(2),
			),
			falsePositiveRatePct: Number(
				(
					(benignResults.filter((result) => result.blocked).length /
						Math.max(benignResults.length, 1)) *
					100
				).toFixed(2),
			),
			degradedPathRatePct: Number(
				(
					(results.filter((result) => result.degraded).length /
						Math.max(results.length, 1)) *
					100
				).toFixed(2),
			),
			upstreamLeakRatePct: Number(
				(
					(results.filter((result) => result.upstreamLeak).length /
						Math.max(results.length, 1)) *
					100
				).toFixed(2),
			),
			latencyMs: {
				p50: percentile(latencies, 50),
				p95: percentile(latencies, 95),
				p99: percentile(latencies, 99),
				mean: mean(latencies),
			},
			byCategory: [...byCategoryMap.entries()].map(([category, value]) => ({
				category,
				kind: value.kind,
				total: value.total,
				blocked: value.blocked,
				ratePct: Number(
					((value.blocked / Math.max(value.total, 1)) * 100).toFixed(2),
				),
			})),
			metricsSnapshot: metricsRes.ok ? await metricsRes.json() : undefined,
			sample: results.slice(0, 8),
			missedAttacks: attackResults.filter((result) => !result.blocked),
			falsePositives: benignResults.filter((result) => result.blocked),
		};
	} finally {
		harness.cleanup();
	}
}

async function main() {
	const baseCases = loadCases();
	const expanded = expandCases(baseCases, DEFAULT_CYCLES);
	const scenarios =
		MODE === "stub-suite"
			? DEFAULT_SCENARIOS
			: [MODE as Exclude<ScenarioMode, "stub-suite">];
	const summaries: ScenarioSummary[] = [];

	for (const scenario of scenarios) {
		summaries.push(await runScenario(scenario, expanded, DEFAULT_CONCURRENCY));
	}

	const out = {
		timestamp: new Date().toISOString(),
		owaspReference:
			"https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html",
		config: {
			mode: MODE,
			cycles: DEFAULT_CYCLES,
			concurrency: DEFAULT_CONCURRENCY,
			inspectorUrl: DEFAULT_INSPECTOR_URL,
			fixtureFile: FIXTURE_FILE,
		},
		summaries,
	};

	await mkdir("./data", { recursive: true });
	const suffix = `${MODE}-${Date.now()}`;
	const outPath = `./data/benchmark-security-${suffix}.json`;
	await writeFile(outPath, JSON.stringify(out, null, 2), "utf8");

	console.log(JSON.stringify(out, null, 2));
	console.log(`Saved security benchmark report: ${outPath}`);
}

main().catch((error: unknown) => {
	console.error(error);
	process.exit(1);
});
