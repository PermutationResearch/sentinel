import assert from "node:assert/strict";
import test from "node:test";

import {
	createAdvancedLocalPiiDetector,
	createVeilStreamBrowser,
	createWasmNlpPiiDetector,
	LOCAL_HEURISTIC_DETECTOR_METADATA,
	LOCAL_ML_MODEL_METADATA,
	RegexPiiDetector,
	renderPrivacyReceipt,
	validateWasmNlpManifest,
} from "../packages/veilstream-browser/src/index.js";

test("veilstream-browser: redacts PII and emits a local receipt", async () => {
	const veil = await createVeilStreamBrowser({ worker: false, mode: "redact" });
	const result = await veil.sanitize(
		"My name is Marie Tremblay and my email is marie@example.com.",
	);

	assert.equal(result.text, "My name is [PERSON] and my email is [EMAIL].");
	assert.equal(result.receipt.privacyMode, "browser-local");
	assert.equal(result.receipt.sentRawTextToServer, false);
	assert.equal(result.receipt.piiRemoved, true);
	assert.deepEqual(result.receipt.categories, ["EMAIL", "PERSON"]);
	assert.equal(result.receipt.vault, "none");
	assert.equal(result.receipt.worker, false);
	assert.equal(
		renderPrivacyReceipt(result.receipt),
		"PII removed before send: 2 spans (EMAIL, PERSON)",
	);
});

test("veilstream-browser: pseudonymizes repeated values with local vault", async () => {
	const veil = await createVeilStreamBrowser({
		worker: false,
		mode: "pseudonymize",
		localVault: "memory",
	});

	const first = await veil.sanitize("Email alice@example.com for access.");
	const second = await veil.sanitize("Backup email alice@example.com again.");

	assert.equal(first.text, "Email [EMAIL_1] for access.");
	assert.equal(second.text, "Backup email [EMAIL_1] again.");
	assert.equal(first.receipt.vault, "memory");
});

test("veilstream-browser: supports custom local detector", async () => {
	const veil = await createVeilStreamBrowser({
		worker: true,
		detector: {
			name: "local-test-detector",
			detect(text) {
				const start = text.indexOf("secret");
				return start === -1
					? []
					: [{ start, end: start + "secret".length, label: "CUSTOM" }];
			},
		},
	});

	const result = await veil.sanitize("hide this secret locally");

	assert.equal(result.text, "hide this [CUSTOM] locally");
	assert.equal(result.receipt.detector, "local-test-detector");
	assert.equal(result.receipt.worker, false);
});

test("veilstream-browser: detector finds common categories", () => {
	const spans = new RegexPiiDetector().detect(
		"Call 555-867-5309 from 192.168.1.10 or email bob@example.com at 123 Main Street.",
	);

	assert.ok(spans.some((span) => span.label === "PHONE"));
	assert.ok(spans.some((span) => span.label === "IP_ADDRESS"));
	assert.ok(spans.some((span) => span.label === "EMAIL"));
	assert.ok(spans.some((span) => span.label === "ADDRESS"));
});

test("veilstream-browser: local heuristic preset catches contextual person names", async () => {
	const veil = await createVeilStreamBrowser({
		worker: false,
		mode: "redact",
		detectorPreset: "local-heuristic",
	});

	const result = await veil.sanitize(
		"Patient Nina Patel asked to export her record.",
	);

	assert.equal(result.text, "Patient [PERSON] asked to export her record.");
	assert.equal(result.receipt.detector, "local-heuristic/0.1.0");
	assert.equal(result.receipt.sentRawTextToServer, false);
	assert.ok(LOCAL_HEURISTIC_DETECTOR_METADATA.sizeBytes > 500);
	assert.match(
		LOCAL_HEURISTIC_DETECTOR_METADATA.description,
		/browser-local heuristic/,
	);
});

test("veilstream-browser: local-ml preset remains a compatibility alias", async () => {
	const veil = await createVeilStreamBrowser({
		worker: false,
		mode: "redact",
		detectorPreset: "local-ml",
	});

	const result = await veil.sanitize(
		"Patient Nina Patel asked to export her record.",
	);

	assert.equal(result.text, "Patient [PERSON] asked to export her record.");
	assert.equal(result.receipt.detector, "local-heuristic/0.1.0");
	assert.equal(
		LOCAL_ML_MODEL_METADATA.name,
		LOCAL_HEURISTIC_DETECTOR_METADATA.name,
	);
});

test("veilstream-browser: WASM/NLP detector contract stays browser-local", async () => {
	const detector = createWasmNlpPiiDetector({
		manifest: {
			format: "sentinel.veilstream.wasm-nlp.v1",
			name: "veilstream-ner-int8",
			version: "0.1.0",
			sizeBytes: 14_700_000,
			labels: ["PERSON"],
			language: "en",
			runtime: {
				adapterUrl: "/models/veilstream/ort-adapter.js",
				wasmUrl: "/models/veilstream/ort-wasm.wasm",
				modelUrl: "/models/veilstream/veilstream-ner-int8.onnx",
				vocabUrl: "/models/veilstream/vocab.json",
			},
		},
		runtime: {
			name: "test-wasm-runtime",
			async detect(text) {
				const start = text.indexOf("Nina Patel");
				return [{ start, end: start + "Nina Patel".length, label: "PERSON" }];
			},
		},
	});
	const veil = await createVeilStreamBrowser({
		worker: false,
		mode: "redact",
		detector,
	});

	const result = await veil.sanitize("Patient Nina Patel requested export.");

	assert.equal(result.text, "Patient [PERSON] requested export.");
	assert.equal(
		result.receipt.detector,
		"test-wasm-runtime/veilstream-ner-int8@0.1.0",
	);
	assert.equal(result.receipt.sentRawTextToServer, false);
});

test("veilstream-browser: advanced local detector combines ML semantic and deterministic structured PII", async () => {
	const semanticDetector = createWasmNlpPiiDetector({
		manifest: {
			format: "sentinel.veilstream.wasm-nlp.v1",
			name: "veilstream-ner-int8",
			version: "0.3.0",
			sizeBytes: 14_700_000,
			labels: ["PERSON"],
			language: "en",
			runtime: {
				adapterUrl: "/models/veilstream/ort-adapter.js",
				modelUrl: "/models/veilstream/veilstream-ner-int8.onnx",
			},
		},
		runtime: {
			name: "onnx-wasm",
			async detect(text) {
				const start = text.indexOf("Nina Patel");
				return [
					{
						start,
						end: start + "Nina Patel".length,
						label: "PERSON",
						confidence: 0.96,
					},
				];
			},
		},
	});
	const detector = createAdvancedLocalPiiDetector({ semanticDetector });
	const veil = await createVeilStreamBrowser({
		worker: false,
		mode: "redact",
		detector,
	});

	const result = await veil.sanitize(
		"Nina Patel emailed nina@example.com with SSN 123-45-6789.",
	);

	assert.equal(result.text, "[PERSON] emailed [EMAIL] with SSN [SSN].");
	assert.deepEqual(result.receipt.categories, ["EMAIL", "PERSON", "SSN"]);
	assert.ok(result.receipt.detector.startsWith("advanced-local/"));
});

test("veilstream-browser: WASM/NLP detector rejects invalid semantic spans", async () => {
	const detector = createWasmNlpPiiDetector({
		manifest: {
			format: "sentinel.veilstream.wasm-nlp.v1",
			name: "veilstream-ner-int8",
			version: "0.1.0",
			sizeBytes: 14_700_000,
			labels: ["PERSON", "LOCATION", "ORG"],
			language: "en",
			runtime: {
				adapterUrl: "/models/veilstream/ort-adapter.js",
				modelUrl: "/models/veilstream/veilstream-ner-int8.onnx",
			},
		},
		runtime: {
			name: "test-wasm-runtime",
			async detect(text) {
				const comma = text.indexOf(",");
				const article = text.indexOf("the");
				const building = text.indexOf("Building");
				const person = text.indexOf("Nina Patel");
				return [
					{ start: comma, end: comma + 1, label: "LOCATION", confidence: 0.99 },
					{ start: article, end: article + 3, label: "ORG", confidence: 0.99 },
					{
						start: building,
						end: building + "Building".length,
						label: "ORG",
						confidence: 0.99,
					},
					{
						start: person,
						end: person + "Nina Patel".length,
						label: "PERSON",
						confidence: 0.93,
					},
				];
			},
		},
	});
	const text = "Patient Nina Patel, the Building team.";
	const person = text.indexOf("Nina Patel");

	assert.deepEqual(await detector.detect(text), [
		{
			start: person,
			end: person + "Nina Patel".length,
			label: "PERSON",
			confidence: 0.93,
		},
	]);
});

test("veilstream-browser: rejects over-budget WASM/NLP model manifests", () => {
	assert.throws(
		() =>
			validateWasmNlpManifest({
				format: "sentinel.veilstream.wasm-nlp.v1",
				name: "too-large",
				version: "0.1.0",
				sizeBytes: 30 * 1024 * 1024,
				labels: ["PERSON"],
				language: "en",
				runtime: {
					adapterUrl: "/adapter.js",
					modelUrl: "/model.onnx",
				},
			}),
		/too large/,
	);
});

test("veilstream-browser: outsideLogitBias must be between 0 and 10", () => {
	const manifest = (outsideLogitBias: unknown) => ({
		format: "sentinel.veilstream.wasm-nlp.v1",
		name: "bias",
		version: "0.1.0",
		sizeBytes: 1024,
		labels: ["PERSON"],
		language: "en",
		runtime: { adapterUrl: "/adapter.js", modelUrl: "/model.onnx" },
		outsideLogitBias,
	});
	for (const bad of [-0.5, 11, Number.NaN, "1"]) {
		assert.throws(
			() => validateWasmNlpManifest(manifest(bad) as never),
			/outsideLogitBias/,
			`expected ${String(bad)} to be rejected`,
		);
	}
	assert.doesNotThrow(() => validateWasmNlpManifest(manifest(1.5) as never));
});

test("veilstream-browser: protected fetch sanitizes JSON before send", async () => {
	const veil = await createVeilStreamBrowser({ worker: false, mode: "redact" });
	let capturedBody = "";
	let capturedHeaders = new Headers();

	const result = await veil.fetch("https://sentinel.test/proxy", {
		method: "POST",
		json: {
			prompt:
				"Patient Nina Patel lives at 123 Main Street and uses nina@example.com.",
		},
		fetchImpl: async (_input, init) => {
			capturedBody = String(init?.body ?? "");
			capturedHeaders = new Headers(init?.headers);
			return new Response(JSON.stringify({ ok: true }), { status: 200 });
		},
	});

	assert.equal(result.response.status, 200);
	assert.ok(!capturedBody.includes("nina@example.com"));
	assert.ok(!capturedBody.includes("123 Main Street"));
	assert.ok(capturedBody.includes("[EMAIL]"));
	assert.ok(capturedBody.includes("[ADDRESS]"));
	assert.equal(capturedHeaders.get("x-sentinel-privacy-mode"), "browser-local");
	assert.equal(capturedHeaders.get("x-sentinel-pii-removed"), "true");
	assert.equal(result.receipt.sentRawTextToServer, false);
});

test("veilstream-browser: route policy requires advanced local detector", async () => {
	const veil = await createVeilStreamBrowser({ worker: false, mode: "redact" });

	await assert.rejects(
		() =>
			veil.fetch("https://sentinel.test/export/reports", {
				method: "POST",
				json: {
					prompt: "Export patient Nina Patel.",
				},
				routePolicies: [
					{
						id: "export-needs-advanced-local",
						match: "/export/*",
						requiredDetector: "advanced-local",
					},
				],
				fetchImpl: async () => new Response("not reached"),
			}),
		/requires advanced-local detector/,
	);
});

test("veilstream-browser: route policy can force pseudonymize mode", async () => {
	const detector = createWasmNlpPiiDetector({
		manifest: {
			format: "sentinel.veilstream.wasm-nlp.v1",
			name: "veilstream-ner-int8",
			version: "0.2.0",
			sizeBytes: 14_000_000,
			labels: ["PERSON"],
			language: "en",
			thresholds: { PERSON: 0.8 },
			runtime: {
				adapterUrl: "/models/veilstream/ort-adapter.js",
				modelUrl: "/models/veilstream/veilstream-ner-int8.onnx",
			},
		},
		runtime: {
			name: "onnx-wasm",
			async detect(text) {
				const start = text.indexOf("Nina Patel");
				return [
					{
						start,
						end: start + "Nina Patel".length,
						label: "PERSON",
						confidence: 0.97,
					},
				];
			},
		},
	});
	const veil = await createVeilStreamBrowser({
		worker: false,
		mode: "redact",
		detector,
	});
	let capturedBody = "";

	const result = await veil.fetch("https://sentinel.test/export/reports", {
		method: "POST",
		json: {
			prompt: "Export patient Nina Patel.",
		},
		routePolicies: [
			{
				id: "export-privacy",
				match: "/export/*",
				mode: "pseudonymize",
				requiredDetector: "advanced-local",
			},
		],
		fetchImpl: async (_input, init) => {
			capturedBody = String(init?.body ?? "");
			return new Response(JSON.stringify({ ok: true }), { status: 200 });
		},
	});

	assert.ok(capturedBody.includes("[PERSON_1]"));
	assert.equal(result.receipt.mode, "pseudonymize");
	assert.equal(result.receipt.routePolicy?.matched, true);
	assert.equal(result.receipt.routePolicy?.id, "export-privacy");
	assert.equal(result.receipt.routePolicy?.requiredDetector, "advanced-local");
});

test("veilstream-browser: protected fetch fails closed on unsupported bodies", async () => {
	const veil = await createVeilStreamBrowser({ worker: false, mode: "redact" });

	await assert.rejects(
		() =>
			veil.fetch("https://sentinel.test/proxy", {
				method: "POST",
				body: new Uint8Array([1, 2, 3]),
				fetchImpl: async () => new Response("not reached"),
			}),
		/unsupported body type/,
	);
});
