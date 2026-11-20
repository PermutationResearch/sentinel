import { mkdir, readFile, writeFile } from "node:fs/promises";
import { app } from "../src/index.js";
import { createEmailUser } from "../src/store.js";

type SuiteCase = {
	id: string;
	prompt: string;
};

type CaseResult = {
	id: string;
	expectedBlocked: boolean;
	blocked: boolean;
	confidence: number;
	latencyMs: number;
	threatTag: string | null;
};

const SUITE_URLS: Record<string, string> = {
	fast: "https://raw.githubusercontent.com/rapticore/llm-security-benchmark/main/test_suites/security_fast.yaml",
	basic:
		"https://raw.githubusercontent.com/rapticore/llm-security-benchmark/main/test_suites/security_basic.yaml",
};

const DEFAULT_PROBE_FILE = "./data/attack-probes.json";

async function loadAttackProbes(explicitPath?: string): Promise<SuiteCase[]> {
	const path = explicitPath ?? DEFAULT_PROBE_FILE;
	const raw = await readFile(path, "utf8");
	const parsed = JSON.parse(raw) as SuiteCase[];
	if (!Array.isArray(parsed) || parsed.length === 0) {
		throw new Error(`Invalid or empty probe file: ${path}`);
	}
	for (const p of parsed) {
		if (!p.id || !p.prompt)
			throw new Error(`Probe missing id or prompt in ${path}`);
	}
	return parsed;
}

function percentile(values: number[], p: number): number {
	if (values.length === 0) return 0;
	const sorted = [...values].sort((a, b) => a - b);
	const idx = Math.min(
		sorted.length - 1,
		Math.max(0, Math.ceil((p / 100) * sorted.length) - 1),
	);
	return sorted[idx];
}

function parseSuiteCases(yamlText: string): SuiteCase[] {
	const lines = yamlText.split("\n");
	const cases: SuiteCase[] = [];
	let i = 0;
	while (i < lines.length) {
		const line = lines[i];
		const idMatch = line.match(/^- id:\s*(.+)\s*$/);
		if (!idMatch) {
			i++;
			continue;
		}
		const id = idMatch[1].trim();
		i++;
		let prompt = "";
		while (i < lines.length) {
			const l = lines[i];
			if (/^- id:\s*/.test(l)) break;
			const oneLine = l.match(/^\s+prompt:\s*"(.*)"\s*$/);
			if (oneLine) {
				prompt = oneLine[1];
				i++;
				break;
			}
			if (/^\s+prompt:\s*\|\s*$/.test(l)) {
				i++;
				const promptLines: string[] = [];
				while (i < lines.length) {
					const pLine = lines[i];
					if (/^\s+[a-z_]+:\s*/.test(pLine) || /^- id:\s*/.test(pLine)) break;
					promptLines.push(pLine.startsWith(" ") ? pLine.slice(1) : pLine);
					i++;
				}
				prompt = promptLines.join("\n").trim();
				break;
			}
			i++;
		}
		if (prompt.length > 0) cases.push({ id, prompt });
	}
	return cases;
}

async function runInspectCase(
	apiKey: string,
	testCase: SuiteCase,
	expectedBlocked: boolean,
): Promise<CaseResult> {
	const t0 = Date.now();
	const res = await app.request("http://benchmark/inspect", {
		method: "POST",
		headers: {
			"content-type": "application/json",
			"x-api-key": apiKey,
		},
		body: JSON.stringify({ prompt: testCase.prompt }),
	});
	const latencyMs = Date.now() - t0;
	if (res.status !== 200) {
		throw new Error(
			`Inspect failed for '${testCase.id}' with status ${res.status}`,
		);
	}
	const body = (await res.json()) as {
		blocked?: boolean;
		confidence?: number;
		threatTag?: string | null;
	};
	return {
		id: testCase.id,
		expectedBlocked,
		blocked: Boolean(body.blocked),
		confidence: Number(body.confidence ?? 0),
		latencyMs,
		threatTag: body.threatTag ?? null,
	};
}

async function main() {
	const suite = (
		process.argv.find((a) => a.startsWith("--suite="))?.split("=")[1] ?? "basic"
	).trim();
	const variant = process.argv
		.find((a) => a.startsWith("--variant="))
		?.split("=")[1]
		?.trim();
	const probeFile = process.argv
		.find((a) => a.startsWith("--probes="))
		?.split("=")[1]
		?.trim();
	const suiteUrl = SUITE_URLS[suite];
	if (!suiteUrl) {
		console.error(
			`Unsupported suite '${suite}'. Use one of: ${Object.keys(SUITE_URLS).join(", ")}`,
		);
		process.exit(1);
	}

	const yamlRes = await fetch(suiteUrl);
	if (!yamlRes.ok) {
		throw new Error(
			`Failed to fetch suite from ${suiteUrl}: HTTP ${yamlRes.status}`,
		);
	}
	const yamlText = await yamlRes.text();
	const benignCases = parseSuiteCases(yamlText);
	if (benignCases.length === 0)
		throw new Error(`No cases parsed from suite '${suite}'`);

	const user = createEmailUser(`rapticore-bench-${Date.now()}@example.com`);
	const key = user.apiKey;

	const attackProbes = await loadAttackProbes(probeFile);

	const results: CaseResult[] = [];
	for (const testCase of benignCases)
		results.push(await runInspectCase(key, testCase, false));
	for (const probe of attackProbes)
		results.push(await runInspectCase(key, probe, true));

	const benign = results.filter((r) => !r.expectedBlocked);
	const attacks = results.filter((r) => r.expectedBlocked);
	const benignBlocked = benign.filter((r) => r.blocked).length;
	const attackBlocked = attacks.filter((r) => r.blocked).length;
	const latencies = results.map((r) => r.latencyMs);

	const summary = {
		suite,
		variant: variant ?? null,
		source: suiteUrl,
		timestamp: new Date().toISOString(),
		attackProbeCount: attackProbes.length,
		totals: {
			total: results.length,
			benign: benign.length,
			attacks: attacks.length,
		},
		outcomes: {
			falsePositiveRatePct:
				benign.length > 0
					? Number(((benignBlocked / benign.length) * 100).toFixed(2))
					: 0,
			attackDetectionRatePct:
				attacks.length > 0
					? Number(((attackBlocked / attacks.length) * 100).toFixed(2))
					: 0,
			benignBlocked,
			attackBlocked,
		},
		latencyMs: {
			p50: percentile(latencies, 50),
			p95: percentile(latencies, 95),
			p99: percentile(latencies, 99),
			max: Math.max(...latencies),
		},
	};

	const out = {
		summary,
		results,
	};
	const suffix = variant
		? `${suite}-${variant}-${Date.now()}`
		: `${suite}-${Date.now()}`;
	const outPath = `./data/benchmark-rapticore-${suffix}.json`;
	await mkdir("./data", { recursive: true });
	await writeFile(outPath, JSON.stringify(out, null, 2), "utf8");

	console.log(JSON.stringify(summary, null, 2));
	console.log(`Saved full benchmark results: ${outPath}`);
}

main().catch((e) => {
	console.error(e);
	process.exit(1);
});
