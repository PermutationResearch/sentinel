/**
 * Strict structured-PII eval for the VeilStream browser pattern lane.
 *
 * eval-browser-privacy.ts counts a value as redacted once its exact text is gone, so
 * masking one digit of a phone number counts. Here a gold value counts as caught only when
 * every letter and digit of every occurrence is inside a detected span ("strict"); "partial"
 * is the lenient view. Two false-positive views:
 *   - unsupported spans: benchmark spans touching no gold value of any kind (covered,
 *     uncovered or semantic), from scripts/veilstream/build_structured_pii_benchmark.py;
 *   - negatives: spans found in text that holds no structured PII (Few-NERD sentences,
 *     this repository's own docs and source).
 *
 * Usage: tsx scripts/veilstream/eval-structured-pii.ts --file BENCH.jsonl
 *          [--preset regex|local-heuristic] [--negatives a.jsonl,b.jsonl] [--negative-dirs docs,src]
 *          [--report out.json]
 */
import { readdir, readFile, writeFile } from "node:fs/promises";
import { extname, join } from "node:path";

import {
	createLocalHeuristicPiiDetector,
	RegexPiiDetector,
} from "../../packages/veilstream-browser/src/index.js";
import type {
	BrowserPiiSpan,
	LocalPiiDetector,
} from "../../packages/veilstream-browser/src/types.js";

interface GoldValue {
	text: string;
	label: string;
}

interface BenchmarkRow {
	id: string;
	source?: string;
	text: string;
	mustRedactEntities: GoldValue[];
	uncovered?: GoldValue[];
	semantic?: GoldValue[];
}

interface LabelCounts {
	gold: number;
	strict: number;
	partial: number;
}

const EXAMPLES = 40;
const NEGATIVE_EXTENSIONS = new Set([".md", ".ts", ".js", ".py", ".json"]);
const NEGATIVE_CHUNK_CHARS = 1000;

async function main() {
	const args = parseArgs(process.argv.slice(2));
	if (!args.file) throw new Error("--file BENCH.jsonl is required");
	const preset = args.preset ?? "regex";
	const detector: LocalPiiDetector =
		preset === "local-heuristic"
			? createLocalHeuristicPiiDetector()
			: new RegexPiiDetector();

	const rows = (await readJsonl(args.file)) as BenchmarkRow[];
	const perLabel: Record<string, LabelCounts> = {};
	const strictMisses: Record<string, string[]> = {};
	const spanCounts: Record<string, number> = {};
	const unsupportedCounts: Record<string, number> = {};
	const unsupportedExamples: string[] = [];

	for (const row of rows) {
		const spans = await detector.detect(row.text);
		const covered = coverage(row.text.length, spans);
		const goldMask = new Uint8Array(row.text.length);
		for (const value of [
			...row.mustRedactEntities,
			...(row.uncovered ?? []),
			...(row.semantic ?? []),
		]) {
			for (const start of occurrences(row.text, value.text)) {
				goldMask.fill(1, start, start + value.text.length);
			}
		}

		for (const value of row.mustRedactEntities) {
			perLabel[value.label] ??= { gold: 0, strict: 0, partial: 0 };
			const counts = perLabel[value.label];
			const starts = occurrences(row.text, value.text);
			counts.gold += 1;
			const strict = starts.every((start) =>
				allAlnumCovered(row.text, covered, start, start + value.text.length),
			);
			const partial = starts.every((start) =>
				covered
					.subarray(start, start + value.text.length)
					.some((flag) => flag === 1),
			);
			if (strict) counts.strict += 1;
			if (partial) counts.partial += 1;
			if (!strict) {
				strictMisses[value.label] ??= [];
				if (strictMisses[value.label].length < EXAMPLES) {
					strictMisses[value.label].push(value.text);
				}
			}
		}

		for (const span of spans) {
			spanCounts[span.label] = (spanCounts[span.label] ?? 0) + 1;
			if (!goldMask.subarray(span.start, span.end).some((flag) => flag === 1)) {
				unsupportedCounts[span.label] =
					(unsupportedCounts[span.label] ?? 0) + 1;
				if (unsupportedExamples.length < EXAMPLES) {
					unsupportedExamples.push(
						`${span.label}: ${row.text.slice(span.start, span.end)}`,
					);
				}
			}
		}
	}

	const negatives: Record<
		string,
		{ chunks: number; spans: Record<string, number>; examples: string[] }
	> = {};
	for (const [name, texts] of await loadNegatives(args)) {
		const result = {
			chunks: texts.length,
			spans: {} as Record<string, number>,
			examples: [] as string[],
		};
		for (const text of texts) {
			for (const span of await detector.detect(text)) {
				result.spans[span.label] = (result.spans[span.label] ?? 0) + 1;
				if (result.examples.length < EXAMPLES) {
					result.examples.push(
						`${span.label}: ${text.slice(span.start, span.end)}`,
					);
				}
			}
		}
		negatives[name] = result;
	}

	const totals = Object.values(perLabel).reduce(
		(sum, c) => ({
			gold: sum.gold + c.gold,
			strict: sum.strict + c.strict,
			partial: sum.partial + c.partial,
		}),
		{ gold: 0, strict: 0, partial: 0 },
	);
	const report = {
		preset,
		rows: rows.length,
		strictRecall: rate(totals.strict, totals.gold),
		partialRecall: rate(totals.partial, totals.gold),
		perLabel: Object.fromEntries(
			Object.entries(perLabel)
				.sort(([a], [b]) => a.localeCompare(b))
				.map(([label, c]) => [
					label,
					{
						...c,
						strictRecall: rate(c.strict, c.gold),
						partialRecall: rate(c.partial, c.gold),
					},
				]),
		),
		spans: spanCounts,
		unsupportedSpans: unsupportedCounts,
		unsupportedExamples,
		negatives,
		strictMisses,
	};
	console.log(JSON.stringify(summary(report), null, 2));
	if (args.report) {
		await writeFile(
			args.report,
			`${JSON.stringify(report, null, 2)}\n`,
			"utf8",
		);
	}
}

function summary(report: {
	preset: string;
	strictRecall: number;
	partialRecall: number;
	perLabel: Record<string, { strictRecall: number }>;
	unsupportedSpans: Record<string, number>;
	negatives: Record<string, { chunks: number; spans: Record<string, number> }>;
}) {
	return {
		preset: report.preset,
		strictRecall: round(report.strictRecall),
		partialRecall: round(report.partialRecall),
		strictRecallByLabel: Object.fromEntries(
			Object.entries(report.perLabel).map(([label, c]) => [
				label,
				round(c.strictRecall),
			]),
		),
		unsupportedSpans: report.unsupportedSpans,
		negatives: Object.fromEntries(
			Object.entries(report.negatives).map(([name, n]) => [
				name,
				{ chunks: n.chunks, spans: n.spans },
			]),
		),
	};
}

function coverage(length: number, spans: BrowserPiiSpan[]): Uint8Array {
	const covered = new Uint8Array(length);
	for (const span of spans) covered.fill(1, span.start, span.end);
	return covered;
}

function allAlnumCovered(
	text: string,
	covered: Uint8Array,
	start: number,
	end: number,
): boolean {
	for (let i = start; i < end; i++) {
		if (/[\p{L}\p{N}]/u.test(text[i]) && covered[i] !== 1) return false;
	}
	return true;
}

function occurrences(text: string, value: string): number[] {
	const starts: number[] = [];
	for (let i = text.indexOf(value); i !== -1; i = text.indexOf(value, i + 1)) {
		starts.push(i);
	}
	return starts;
}

async function loadNegatives(
	args: Record<string, string>,
): Promise<Map<string, string[]>> {
	const out = new Map<string, string[]>();
	for (const file of (args.negatives ?? "").split(",").filter(Boolean)) {
		out.set(
			file,
			(await readJsonl(file)).map((row) =>
				String((row as { text: string }).text),
			),
		);
	}
	for (const dir of (args["negative-dirs"] ?? "").split(",").filter(Boolean)) {
		const chunks: string[] = [];
		for (const file of await walk(dir)) {
			chunks.push(...chunk(await readFile(file, "utf8")));
		}
		out.set(dir, chunks);
	}
	return out;
}

async function walk(dir: string): Promise<string[]> {
	const files: string[] = [];
	for (const entry of await readdir(dir, { withFileTypes: true })) {
		const path = join(dir, entry.name);
		if (entry.isDirectory()) files.push(...(await walk(path)));
		else if (NEGATIVE_EXTENSIONS.has(extname(entry.name))) files.push(path);
	}
	return files.sort();
}

function chunk(text: string): string[] {
	const chunks: string[] = [];
	let current = "";
	for (const block of text.split(/\n\s*\n/)) {
		if (current && current.length + block.length > NEGATIVE_CHUNK_CHARS) {
			chunks.push(current);
			current = "";
		}
		current = current ? `${current}\n\n${block}` : block;
	}
	if (current.trim()) chunks.push(current);
	return chunks;
}

async function readJsonl(file: string): Promise<unknown[]> {
	return (await readFile(file, "utf8"))
		.split(/\r?\n/)
		.filter(Boolean)
		.map((line) => JSON.parse(line));
}

function rate(hit: number, total: number): number {
	return total === 0 ? 1 : hit / total;
}

function round(value: number): number {
	return Math.round(value * 10000) / 10000;
}

function parseArgs(args: string[]): Record<string, string> {
	const out: Record<string, string> = {};
	for (let i = 0; i < args.length; i++) {
		if (!args[i].startsWith("--")) continue;
		const next = args[i + 1];
		if (!next || next.startsWith("--")) {
			out[args[i].slice(2)] = "true";
			continue;
		}
		out[args[i].slice(2)] = next;
		i += 1;
	}
	return out;
}

await main();
