import { readFile, writeFile } from "node:fs/promises";
import { performance } from "node:perf_hooks";

import { createVeilStreamBrowser } from "../../packages/veilstream-browser/src/index.js";

interface BrowserEvalCase {
	id: string;
	locale?: string;
	domain?: string;
	route?: string;
	text: string;
}

interface TimingBucket {
	count: number;
	medianMs: number;
	p95Ms: number;
	p99Ms: number;
	maxMs: number;
}

interface BrowserPerformanceReport {
	preset: "regex" | "local-heuristic";
	cases: number;
	iterations: number;
	warmup: number;
	coldLoadMs: number;
	modelBytes: number;
	medianMs: number;
	p95Ms: number;
	p99Ms: number;
	maxMs: number;
	estimatedLowEndP95Ms: number;
	estimatedLowEndMultiplier: number;
	byLocale: Record<string, TimingBucket>;
	byDomain: Record<string, TimingBucket>;
	byRoute: Record<string, TimingBucket>;
}

async function main() {
	const args = parseArgs(process.argv.slice(2));
	const file =
		args.file ??
		"data/veilstream/generated/browser-privacy-eval.generated.jsonl";
	const preset = normalizePreset(args.preset);
	const iterations = numberArg(args.iterations, 1);
	const warmup = numberArg(args.warmup, 20);
	const lowEndMultiplier = numberArg(args.lowEndMultiplier, 4);
	const maxP95Ms = numberArg(args.maxP95Ms, Number.POSITIVE_INFINITY);
	const maxLowEndP95Ms = numberArg(
		args.maxLowEndP95Ms,
		Number.POSITIVE_INFINITY,
	);
	const reportPath = args.report;

	const cases = await loadCases(file);
	const coldStart = performance.now();
	const veil = await createVeilStreamBrowser({
		worker: false,
		mode: "redact",
		detectorPreset: preset,
	});
	const coldLoadMs = performance.now() - coldStart;

	for (const item of cases.slice(0, warmup)) {
		await veil.sanitize(item.text);
	}

	const samples: Array<{ ms: number; item: BrowserEvalCase }> = [];
	for (let iteration = 0; iteration < iterations; iteration++) {
		for (const item of cases) {
			const started = performance.now();
			await veil.sanitize(item.text);
			samples.push({ ms: performance.now() - started, item });
		}
	}

	const latencies = samples.map((sample) => sample.ms);
	const p95Ms = percentile(latencies, 0.95);
	const report: BrowserPerformanceReport = {
		preset,
		cases: cases.length,
		iterations,
		warmup,
		coldLoadMs,
		modelBytes: preset === "regex" ? 0 : estimateHeuristicBytes(),
		medianMs: percentile(latencies, 0.5),
		p95Ms,
		p99Ms: percentile(latencies, 0.99),
		maxMs: Math.max(...latencies, 0),
		estimatedLowEndP95Ms: p95Ms * lowEndMultiplier,
		estimatedLowEndMultiplier: lowEndMultiplier,
		byLocale: bucketBy(samples, (sample) => sample.item.locale ?? "unknown"),
		byDomain: bucketBy(samples, (sample) => sample.item.domain ?? "unknown"),
		byRoute: bucketBy(samples, (sample) => sample.item.route ?? "unknown"),
	};

	console.log(JSON.stringify(report, null, 2));
	if (reportPath) {
		await writeFile(reportPath, `${JSON.stringify(report, null, 2)}\n`, "utf8");
	}

	if (report.p95Ms > maxP95Ms) {
		throw new Error(
			`Browser p95 ${report.p95Ms}ms above required ${maxP95Ms}ms`,
		);
	}
	if (report.estimatedLowEndP95Ms > maxLowEndP95Ms) {
		throw new Error(
			`Estimated low-end p95 ${report.estimatedLowEndP95Ms}ms above required ${maxLowEndP95Ms}ms`,
		);
	}
}

async function loadCases(file: string): Promise<BrowserEvalCase[]> {
	const text = await readFile(file, "utf8");
	return text
		.split(/\r?\n/)
		.filter(Boolean)
		.map((line, index) => {
			const parsed = JSON.parse(line) as BrowserEvalCase;
			if (!parsed.id || !parsed.text) {
				throw new Error(`${file}:${index + 1} invalid browser performance row`);
			}
			return parsed;
		});
}

function bucketBy<T>(
	samples: T[],
	keyFor: (sample: T) => string,
): Record<string, TimingBucket> {
	const buckets = new Map<string, number[]>();
	for (const sample of samples) {
		const key = keyFor(sample);
		const ms = (sample as { ms: number }).ms;
		const values = buckets.get(key) ?? [];
		values.push(ms);
		buckets.set(key, values);
	}
	return Object.fromEntries(
		Array.from(buckets.entries())
			.sort(([a], [b]) => a.localeCompare(b))
			.map(([key, values]) => [key, timingBucket(values)]),
	);
}

function timingBucket(values: number[]): TimingBucket {
	return {
		count: values.length,
		medianMs: percentile(values, 0.5),
		p95Ms: percentile(values, 0.95),
		p99Ms: percentile(values, 0.99),
		maxMs: Math.max(...values, 0),
	};
}

function percentile(values: number[], p: number): number {
	if (values.length === 0) return 0;
	const sorted = [...values].sort((a, b) => a - b);
	const index = Math.min(sorted.length - 1, Math.ceil(sorted.length * p) - 1);
	return sorted[index];
}

function estimateHeuristicBytes(): number {
	return 4_096;
}

function numberArg(value: string | undefined, fallback: number): number {
	if (value === undefined) return fallback;
	const parsed = Number(value);
	if (!Number.isFinite(parsed)) throw new Error(`Invalid number: ${value}`);
	return parsed;
}

function parseArgs(args: string[]): Record<string, string> {
	const out: Record<string, string> = {};
	for (let i = 0; i < args.length; i++) {
		const arg = args[i];
		if (!arg.startsWith("--")) continue;
		const key = arg.slice(2);
		const next = args[i + 1];
		if (!next || next.startsWith("--")) {
			out[key] = "true";
			continue;
		}
		out[key] = next;
		i += 1;
	}
	return out;
}

function normalizePreset(value?: string): "regex" | "local-heuristic" {
	if (!value || value === "local-ml") return "local-heuristic";
	if (value === "regex" || value === "local-heuristic") return value;
	throw new Error(
		`Unsupported --preset ${value}; use regex or local-heuristic.`,
	);
}

void main().catch((error) => {
	console.error(error instanceof Error ? error.message : String(error));
	process.exit(1);
});
