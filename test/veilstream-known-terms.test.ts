import assert from "node:assert/strict";
import test from "node:test";

import {
	createAdvancedLocalPiiDetector,
	KnownTermsPiiDetector,
} from "../packages/veilstream-browser/src/index.js";
import type { LocalPiiDetector } from "../packages/veilstream-browser/src/types.js";

function found(
	spans: { start: number; end: number; label: string }[],
	text: string,
) {
	return spans.map(
		(span) => `${span.label}:${text.slice(span.start, span.end)}`,
	);
}

test("known-terms: whole words, any case, any whitespace, longest term first", () => {
	const detector = new KnownTermsPiiDetector([
		{ text: "Tremblay", label: "PERSON" },
		{ text: "Gestion Tremblay", label: "ORG" },
		{ text: "Le Rive-Boisé", label: "LOCATION" },
		{ text: "Marie", label: "PERSON" },
		{ text: "Marie Gagnon", label: "PERSON" },
	]);
	const text =
		"GESTION  TREMBLAY écrit au sujet du le rive-boisé; M. Tremblay et Marie Gagnon signent.";
	assert.deepEqual(found(detector.detect(text), text), [
		"ORG:GESTION  TREMBLAY",
		"LOCATION:le rive-boisé",
		"PERSON:Tremblay",
		"PERSON:Marie Gagnon",
	]);
});

test("known-terms: no match inside a longer word, and very short terms are skipped", () => {
	const detector = new KnownTermsPiiDetector([
		{ text: "Ann", label: "PERSON" },
		{ text: "Al", label: "PERSON" },
	]);
	const text = "Annual report by Al and Ann.";
	assert.deepEqual(found(detector.detect(text), text), ["PERSON:Ann"]);
	assert.deepEqual(new KnownTermsPiiDetector([]).detect(text), []);
});

test("known-terms: the combined detector redacts known names the other lanes miss, and their label wins", async () => {
	const text =
		"Facture de Gestion Lavoie pour Le Rive-Boisé, écrire à marie@example.com";
	const start = text.indexOf("Gestion Lavoie");
	// A model that reads the company as a person: the caller's own term decides the label.
	const semanticDetector: LocalPiiDetector = {
		name: "stub",
		detect: () => [
			{ start, end: start + "Gestion Lavoie".length, label: "PERSON" },
		],
	};
	const detector = createAdvancedLocalPiiDetector({
		semanticDetector,
		knownTerms: [
			{ text: "Le Rive-Boisé", label: "LOCATION" },
			{ text: "Gestion Lavoie", label: "ORG" },
		],
	});
	assert.deepEqual(found(await detector.detect(text), text), [
		"ORG:Gestion Lavoie",
		"LOCATION:Le Rive-Boisé",
		"EMAIL:marie@example.com",
	]);
	assert.ok(detector.name.startsWith("advanced-local/"));
});
