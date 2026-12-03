/**
 * VeilStream leak regressions: values that reached the upstream model in
 * clear through the proxy's default regex detector (2026-12-01 check).
 *
 * Each case runs a real Session with the default policy, as the proxy does,
 * and asserts that no secret survives in the text sent upstream.
 */

import assert from "node:assert/strict";
import test from "node:test";

import { Session } from "../src/veilstream/session.js";

function sanitized(text: string): string {
	return new Session().pseudonymize(text);
}

function assertNoLeak(text: string, secrets: string[]) {
	const out = sanitized(text);
	for (const secret of secrets) {
		assert.ok(
			!out.includes(secret),
			`leaked ${JSON.stringify(secret)}\nsent upstream: ${out}`,
		);
	}
}

test("veilstream: Canadian SIN with spaces is removed", () => {
	assertNoLeak("Hi, my SIN 046 454 286 is on file.", ["046 454 286"]);
});

test("veilstream: French NAS with dashes is removed", () => {
	assertNoLeak("Mon NAS 046-454-286, merci.", ["046-454-286"]);
});

test("veilstream: a valid SIN is removed without a keyword", () => {
	assertNoLeak("Reference 046 454 286 attached.", ["046 454 286"]);
});

test("veilstream: unformatted SIN in a JSON field is removed", () => {
	assertNoLeak('{"sin":"046454286"}', ["046454286"]);
});

test("veilstream: street addresses in English and French are removed", () => {
	assertNoLeak(
		"Lives at 1234 Rue Sainte-Catherine Ouest, Montreal QC H3G 1P1.",
		["1234 Rue Sainte-Catherine Ouest", "H3G 1P1"],
	);
	assertNoLeak("j'habite au 88 boulevard René-Lévesque Est, Québec.", [
		"88 boulevard René-Lévesque Est",
	]);
	assertNoLeak('{"address":"77 Main Street, Laval"}', ["77 Main Street"]);
});

test("veilstream: accented and hyphenated names after French introductions are removed", () => {
	assertNoLeak("Bonjour, je m'appelle Élodie Gagnon-Bouchard.", [
		"Élodie",
		"Gagnon-Bouchard",
	]);
});

test("veilstream: names in name fields are removed", () => {
	assertNoLeak('{"user":{"name":"Paul Roy","email":"paul.roy@example.org"}}', [
		"Paul Roy",
		"paul.roy@example.org",
	]);
});

test("veilstream: PII split across lines is removed", () => {
	assertNoLeak(
		"Contact: Marie\nCurie, card number 4242 4242\n4242 4242, SIN 046\n454\n286, email marie.curie@\nexample.com",
		[
			"Marie\nCurie",
			"Curie",
			"4242 4242\n4242 4242",
			"046\n454\n286",
			"marie.curie@\nexample.com",
			// Fake emails may use example.com, so check the real local part.
			"marie.curie",
		],
	);
});

test("veilstream: ordinary text with numbers and capitals is left alone", () => {
	for (const text of [
		"Order 123 456 789 shipped on time.",
		"The Montreal Canadiens won last night.",
		"Je suis content de te voir.",
		"Version 1.2.3 fixed 42 bugs in 7 modules.",
		"Meet me on the second floor at 3 pm.",
		"Le Québec est beau en automne.",
	]) {
		assert.equal(sanitized(text), text, `changed: ${text}`);
	}
});
