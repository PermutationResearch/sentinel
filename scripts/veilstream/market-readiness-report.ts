import { readFile, writeFile } from "node:fs/promises";

interface Gate {
	id: string;
	label: string;
	passed: boolean;
	value?: number | string;
	required?: number | string;
	note?: string;
}

interface MarketReadinessReport {
	readyForMarket: boolean;
	stage: "blocked" | "pilot-ready" | "market-ready";
	createdAt: string;
	gates: Gate[];
	inputs: Record<string, string | undefined>;
}

async function main() {
	const args = parseArgs(process.argv.slice(2));
	const gates: Gate[] = [];

	const onnxEval = await readJson(args.onnxEval);
	const browserPerf = await readJson(args.browserPerf);
	const browserPrivacy = await readJson(args.browserPrivacy);
	const falsePositiveReview = await readJson(args.falsePositiveReview);
	const externalBenchmark = await readJson(args.externalBenchmark);
	const externalOnnxEval = await readJson(args.externalOnnxEval);

	addNumberGate(gates, {
		id: "onnx-exact-span-f1",
		label: "ONNX exact-span F1",
		value: numberValue(onnxEval, "exactSpanF1"),
		required: numberArg(args.minExactSpanF1, 0.9),
		direction: "gte",
		missingNote: "Missing ONNX exact-span eval report.",
	});
	addNumberGate(gates, {
		id: "onnx-exact-span-recall",
		label: "ONNX exact-span recall",
		value: numberValue(onnxEval, "exactSpanRecall"),
		required: numberArg(args.minExactSpanRecall, 0.95),
		direction: "gte",
		missingNote: "Missing ONNX exact-span eval report.",
	});
	addPerLabelGate(
		gates,
		onnxEval,
		"onnx",
		"ONNX",
		"PERSON",
		numberArg(args.minPersonRecall, 0.95),
	);
	addPerLabelGate(
		gates,
		onnxEval,
		"onnx",
		"ONNX",
		"LOCATION",
		numberArg(args.minLocationRecall, 0.9),
	);
	addPerLabelGate(
		gates,
		onnxEval,
		"onnx",
		"ONNX",
		"ORG",
		numberArg(args.minOrgRecall, 0.9),
	);
	addNumberGate(gates, {
		id: "model-size",
		label: "Quantized model size",
		value: numberValue(onnxEval, "modelBytes"),
		required: numberArg(args.maxModelBytes, 16 * 1024 * 1024),
		direction: "lte",
		missingNote: "Missing modelBytes in ONNX eval report.",
	});
	addNumberGate(gates, {
		id: "browser-p95",
		label: "Browser p95 latency",
		value: numberValue(browserPerf, "p95Ms"),
		required: numberArg(args.maxBrowserP95Ms, 50),
		direction: "lte",
		missingNote: "Missing browser performance report.",
	});
	addNumberGate(gates, {
		id: "browser-low-end-p95",
		label: "Estimated low-end browser p95 latency",
		value: numberValue(browserPerf, "estimatedLowEndP95Ms"),
		required: numberArg(args.maxLowEndP95Ms, 200),
		direction: "lte",
		missingNote: "Missing browser low-end performance estimate.",
	});
	addNumberGate(gates, {
		id: "browser-cold-load",
		label: "Browser cold-load time",
		value: numberValue(browserPerf, "coldLoadMs"),
		required: numberArg(args.maxColdLoadMs, 1000),
		direction: "lte",
		missingNote: "Missing browser cold-load report.",
	});
	addNumberGate(gates, {
		id: "browser-privacy-recall",
		label: "Browser structured PII recall",
		value:
			numberValue(browserPrivacy, "structuredRecall") ??
			numberValue(browserPrivacy, "recall"),
		required: numberArg(args.minBrowserPrivacyRecall, 0.99),
		direction: "gte",
		missingNote: "Missing browser privacy eval report.",
	});
	addNumberGate(gates, {
		id: "browser-privacy-fp",
		label: "Browser false-positive case rate",
		value: numberValue(browserPrivacy, "falsePositiveCaseRate"),
		required: numberArg(args.maxBrowserFalsePositiveRate, 0.01),
		direction: "lte",
		missingNote: "Missing browser privacy eval report.",
	});
	addNumberGate(gates, {
		id: "external-benchmark-coverage",
		label: "External benchmark normalized rows",
		value: numberValue(externalBenchmark, "rows"),
		required: numberArg(args.minExternalRows, 1),
		direction: "gte",
		missingNote:
			"Missing external PIIBench-style benchmark normalization report.",
	});
	addNumberGate(gates, {
		id: "external-exact-span-f1",
		label: "External benchmark exact-span F1",
		value: numberValue(externalOnnxEval, "exactSpanF1"),
		required: numberArg(args.minExternalExactSpanF1, 0.85),
		direction: "gte",
		missingNote: "Missing external PIIBench-style ONNX eval report.",
	});
	addNumberGate(gates, {
		id: "external-exact-span-recall",
		label: "External benchmark exact-span recall",
		value: numberValue(externalOnnxEval, "exactSpanRecall"),
		required: numberArg(args.minExternalExactSpanRecall, 0.9),
		direction: "gte",
		missingNote: "Missing external PIIBench-style ONNX eval report.",
	});
	addPerLabelGate(
		gates,
		externalOnnxEval,
		"external",
		"External benchmark",
		"PERSON",
		numberArg(args.minExternalPersonRecall, 0.9),
	);
	addPerLabelGate(
		gates,
		externalOnnxEval,
		"external",
		"External benchmark",
		"LOCATION",
		numberArg(args.minExternalLocationRecall, 0.85),
	);
	addPerLabelGate(
		gates,
		externalOnnxEval,
		"external",
		"External benchmark",
		"ORG",
		numberArg(args.minExternalOrgRecall, 0.85),
	);
	addNumberGate(gates, {
		id: "review-coverage",
		label: "Pilot false-positive review coverage",
		value: numberValue(falsePositiveReview, "reviewCoverage"),
		required: numberArg(args.minReviewCoverage, 0.8),
		direction: "gte",
		missingNote: "Missing pilot false-positive review report.",
	});
	addNumberGate(gates, {
		id: "review-false-positive-rate",
		label: "Pilot reviewed false-positive rate",
		value: numberValue(falsePositiveReview, "falsePositiveRate"),
		required: numberArg(args.maxReviewedFalsePositiveRate, 0.05),
		direction: "lte",
		missingNote: "Missing pilot false-positive review report.",
	});

	const readyForMarket = gates.every((gate) => gate.passed);
	const criticalDataPresent = Boolean(
		onnxEval && browserPerf && browserPrivacy,
	);
	const report: MarketReadinessReport = {
		readyForMarket,
		stage: readyForMarket
			? "market-ready"
			: criticalDataPresent
				? "pilot-ready"
				: "blocked",
		createdAt: new Date().toISOString(),
		gates,
		inputs: {
			onnxEval: args.onnxEval,
			browserPerf: args.browserPerf,
			browserPrivacy: args.browserPrivacy,
			falsePositiveReview: args.falsePositiveReview,
			externalBenchmark: args.externalBenchmark,
			externalOnnxEval: args.externalOnnxEval,
		},
	};

	console.log(JSON.stringify(report, null, 2));
	if (args.output) {
		await writeFile(
			args.output,
			`${JSON.stringify(report, null, 2)}\n`,
			"utf8",
		);
	}
	if (!readyForMarket && args.failOnNotReady === "true") {
		process.exitCode = 1;
	}
}

function addPerLabelGate(
	gates: Gate[],
	report: unknown,
	idPrefix: string,
	labelPrefix: string,
	label: string,
	required: number,
): void {
	const value = nestedNumberValue(report, ["byLabel", label, "recall"]);
	addNumberGate(gates, {
		id: `${idPrefix}-${label.toLowerCase()}-recall`,
		label: `${labelPrefix} ${label} exact-span recall`,
		value,
		required,
		direction: "gte",
		missingNote: `Missing byLabel.${label}.recall in ${labelPrefix} eval report.`,
	});
}

function addNumberGate(
	gates: Gate[],
	input: {
		id: string;
		label: string;
		value?: number;
		required: number;
		direction: "gte" | "lte";
		missingNote: string;
	},
): void {
	if (input.value === undefined) {
		gates.push({
			id: input.id,
			label: input.label,
			passed: false,
			required: input.required,
			note: input.missingNote,
		});
		return;
	}
	const passed =
		input.direction === "gte"
			? input.value >= input.required
			: input.value <= input.required;
	gates.push({
		id: input.id,
		label: input.label,
		passed,
		value: input.value,
		required: input.required,
	});
}

async function readJson(path: string | undefined): Promise<unknown> {
	if (!path) return undefined;
	try {
		return JSON.parse(await readFile(path, "utf8")) as unknown;
	} catch (error) {
		if ((error as NodeJS.ErrnoException).code === "ENOENT") return undefined;
		throw error;
	}
}

function numberValue(report: unknown, key: string): number | undefined {
	if (!report || typeof report !== "object") return undefined;
	const value = (report as Record<string, unknown>)[key];
	return typeof value === "number" && Number.isFinite(value)
		? value
		: undefined;
}

function nestedNumberValue(
	report: unknown,
	keys: string[],
): number | undefined {
	let cursor = report;
	for (const key of keys) {
		if (!cursor || typeof cursor !== "object") return undefined;
		cursor = (cursor as Record<string, unknown>)[key];
	}
	return typeof cursor === "number" && Number.isFinite(cursor)
		? cursor
		: undefined;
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

void main().catch((error) => {
	console.error(error instanceof Error ? error.message : String(error));
	process.exit(1);
});
