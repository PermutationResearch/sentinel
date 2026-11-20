import { readFile, writeFile } from "node:fs/promises";

import { createVeilStreamBrowser } from "../../packages/veilstream-browser/src/index.js";

type BrowserPrivacyEvalPreset = "regex" | "local-heuristic";
type RedactionLane = "structured" | "semantic" | "unknown";

interface BrowserPrivacyExpectedEntity {
	text: string;
	label: string;
	start?: number;
	end?: number;
}

interface BrowserPrivacyEvalCase {
	id: string;
	locale?: string;
	domain?: string;
	route?: string;
	text: string;
	mustRedact: string[];
	mustRedactEntities?: BrowserPrivacyExpectedEntity[];
	mustKeep?: string[];
	expectedLabels?: string[];
}

interface BrowserPrivacyMiss {
	id: string;
	value: string;
	label: string;
	lane: RedactionLane;
}

interface BrowserPrivacyEvalReport {
	preset: BrowserPrivacyEvalPreset;
	cases: number;
	expectedRedactions: number;
	redacted: number;
	structuredExpectedRedactions: number;
	structuredRedacted: number;
	semanticExpectedRedactions: number;
	semanticRedacted: number;
	unknownExpectedRedactions: number;
	unknownRedacted: number;
	misses: BrowserPrivacyMiss[];
	structuredMisses: BrowserPrivacyMiss[];
	semanticMisses: BrowserPrivacyMiss[];
	falsePositiveCases: string[];
	recall: number;
	structuredRecall: number;
	semanticRecall: number;
	falsePositiveCaseRate: number;
}

const STRUCTURED_LABELS = new Set([
	"ACCOUNT_NUMBER",
	"ADDRESS",
	"CREDIT_CARD",
	"DATE",
	"EMAIL",
	"GOV_ID",
	"IP_ADDRESS",
	"PHONE",
	"SSN",
	"URL",
]);

const SEMANTIC_LABELS = new Set(["LOCATION", "ORG", "PERSON"]);

const LABEL_ALIASES: Record<string, string> = {
	ACCT: "ACCOUNT_NUMBER",
	ACCOUNT: "ACCOUNT_NUMBER",
	ACCOUNT_ID: "ACCOUNT_NUMBER",
	ADDR: "ADDRESS",
	BANK_ACCOUNT: "ACCOUNT_NUMBER",
	CARD: "CREDIT_CARD",
	CC: "CREDIT_CARD",
	E_MAIL: "EMAIL",
	EMAIL_ADDRESS: "EMAIL",
	GOVERNMENT_ID: "GOV_ID",
	GPE: "LOCATION",
	IP: "IP_ADDRESS",
	LOC: "LOCATION",
	NAME: "PERSON",
	ORGANIZATION: "ORG",
	PER: "PERSON",
	PERSON_NAME: "PERSON",
	PHONE_NUMBER: "PHONE",
	STREET_ADDRESS: "ADDRESS",
	URI: "URL",
};

async function main() {
	const args = parseArgs(process.argv.slice(2));
	const file = args.file ?? "data/veilstream/browser-privacy-eval.jsonl";
	const preset = normalizePreset(args.preset);
	const minRecall = numberArg(args.minRecall, 0);
	const minStructuredRecall = numberArg(args.minStructuredRecall, 0);
	const minSemanticRecall = numberArg(args.minSemanticRecall, 0);
	const maxFalsePositiveRate = numberArg(args.maxFalsePositiveRate, 1);
	const reportPath = args.report;
	const cases = await loadCases(file);
	const veil = await createVeilStreamBrowser({
		worker: false,
		mode: "redact",
		detectorPreset: preset,
	});

	const misses: BrowserPrivacyMiss[] = [];
	const falsePositiveCases: string[] = [];
	let expectedRedactions = 0;
	let redacted = 0;
	let structuredExpectedRedactions = 0;
	let structuredRedacted = 0;
	let semanticExpectedRedactions = 0;
	let semanticRedacted = 0;
	let unknownExpectedRedactions = 0;
	let unknownRedacted = 0;

	for (const item of cases) {
		const result = await veil.sanitize(item.text);
		const expectedEntities = expectedRedactionEntities(item);
		if (expectedEntities.length === 0 && result.receipt.spansCount > 0) {
			falsePositiveCases.push(item.id);
		}

		for (const entity of expectedEntities) {
			const lane = redactionLane(entity.label);
			const wasRedacted = !result.text.includes(entity.text);
			expectedRedactions += 1;
			if (wasRedacted) redacted += 1;

			if (lane === "structured") {
				structuredExpectedRedactions += 1;
				if (wasRedacted) structuredRedacted += 1;
			} else if (lane === "semantic") {
				semanticExpectedRedactions += 1;
				if (wasRedacted) semanticRedacted += 1;
			} else {
				unknownExpectedRedactions += 1;
				if (wasRedacted) unknownRedacted += 1;
			}

			if (!wasRedacted) {
				misses.push({
					id: item.id,
					value: entity.text,
					label: entity.label,
					lane,
				});
			}
		}
	}

	const report: BrowserPrivacyEvalReport = {
		preset,
		cases: cases.length,
		expectedRedactions,
		redacted,
		structuredExpectedRedactions,
		structuredRedacted,
		semanticExpectedRedactions,
		semanticRedacted,
		unknownExpectedRedactions,
		unknownRedacted,
		misses,
		structuredMisses: misses.filter((miss) => miss.lane === "structured"),
		semanticMisses: misses.filter((miss) => miss.lane === "semantic"),
		falsePositiveCases,
		recall: rate(redacted, expectedRedactions),
		structuredRecall: rate(structuredRedacted, structuredExpectedRedactions),
		semanticRecall: rate(semanticRedacted, semanticExpectedRedactions),
		falsePositiveCaseRate: rate(falsePositiveCases.length, cases.length),
	};

	console.log(JSON.stringify(report, null, 2));
	if (reportPath) {
		await writeFile(reportPath, `${JSON.stringify(report, null, 2)}\n`, "utf8");
	}

	if (report.recall < minRecall) {
		throw new Error(`Recall ${report.recall} below required ${minRecall}`);
	}
	if (report.structuredRecall < minStructuredRecall) {
		throw new Error(
			`Structured recall ${report.structuredRecall} below required ${minStructuredRecall}`,
		);
	}
	if (report.semanticRecall < minSemanticRecall) {
		throw new Error(
			`Semantic recall ${report.semanticRecall} below required ${minSemanticRecall}`,
		);
	}
	if (report.falsePositiveCaseRate > maxFalsePositiveRate) {
		throw new Error(
			`False-positive case rate ${report.falsePositiveCaseRate} above required ${maxFalsePositiveRate}`,
		);
	}
}

async function loadCases(file: string): Promise<BrowserPrivacyEvalCase[]> {
	const text = await readFile(file, "utf8");
	return text
		.split(/\r?\n/)
		.filter(Boolean)
		.map((line, index) => {
			const parsed = JSON.parse(line) as BrowserPrivacyEvalCase;
			if (!parsed.id || !parsed.text || !Array.isArray(parsed.mustRedact)) {
				throw new Error(
					`${file}:${index + 1} invalid browser privacy eval row`,
				);
			}
			return parsed;
		});
}

function expectedRedactionEntities(
	item: BrowserPrivacyEvalCase,
): BrowserPrivacyExpectedEntity[] {
	if (
		Array.isArray(item.mustRedactEntities) &&
		item.mustRedactEntities.length > 0
	) {
		return item.mustRedactEntities
			.filter(
				(entity) => typeof entity.text === "string" && entity.text.length > 0,
			)
			.map((entity) => ({
				...entity,
				label: normalizeLabel(entity.label),
			}));
	}
	return item.mustRedact.map((text) => ({ text, label: inferLabel(text) }));
}

function redactionLane(label: string): RedactionLane {
	if (STRUCTURED_LABELS.has(label)) return "structured";
	if (SEMANTIC_LABELS.has(label)) return "semantic";
	return "unknown";
}

function normalizeLabel(raw: string): string {
	const normalized = raw
		.trim()
		.toUpperCase()
		.replace(/[\s-]+/g, "_");
	return LABEL_ALIASES[normalized] ?? normalized;
}

function inferLabel(value: string): string {
	if (/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/.test(value)) {
		return "EMAIL";
	}
	if (/^https?:\/\//.test(value) || /^ftp:\/\//.test(value)) return "URL";
	if (/\b\d{1,3}(?:\.\d{1,3}){3}\b/.test(value)) return "IP_ADDRESS";
	if (/\b\d{3}[-\s]\d{2}[-\s]\d{4}\b/.test(value)) return "GOV_ID";
	if (/\bACCT-\d{6,18}\b/i.test(value)) return "ACCOUNT_NUMBER";
	if (/\b(?:\d[ -]?){13,19}\b/.test(value)) return "CREDIT_CARD";
	if (
		/(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}/.test(value) ||
		/\+\d{1,3}[-.\s]\d{1,4}[-.\s]\d{2,4}[-.\s]\d{2,4}/.test(value)
	) {
		return "PHONE";
	}
	if (
		/^\d{1,6}\s+\S+(?:\s+\S+){0,7}\s+(?:Street|St\.?|Avenue|Ave\.?|Road|Rd\.?|Boulevard|Blvd\.?|Lane|Ln\.?|Drive|Dr\.?|Court|Ct\.?|Place|Pl\.?|Way|Circle|Cir\.?|Terrace|Ter\.?|Parkway|Pkwy\.?|Rue|Calle|Camino|Strasse|Straße)\b/i.test(
			value,
		) ||
		/^(?:Rue|Calle|Rua|Via)\s+\S+(?:\s+\S+){0,6}\s+\d{1,6}\b/i.test(value)
	) {
		return "ADDRESS";
	}
	return "UNKNOWN";
}

function rate(numerator: number, denominator: number): number {
	return denominator === 0 ? 1 : numerator / denominator;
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

function normalizePreset(value?: string): BrowserPrivacyEvalPreset {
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
