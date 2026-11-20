import assert from "node:assert/strict";
import test from "node:test";
import {
	createPrivatePaymentOperationsSnapshot,
	renderPrivatePaymentWorkspace,
} from "../src/console/private-payments-workspace.js";

test("private-payment workspace exposes proof, finality, disclosure, reconciliation, exceptions, and hard gates", () => {
	const snapshot = createPrivatePaymentOperationsSnapshot("org_1");
	const html = renderPrivatePaymentWorkspace(snapshot);
	for (const label of [
		"Settlement evidence",
		"Disclosure requests",
		"Chain finality",
		"Double-entry journal",
		"Exceptions",
		"Launch evidence",
		"Simulation only",
	])
		assert.match(html, new RegExp(label));
	assert.match(html, /liveSettlementEnabled: false/);
	assert.doesNotMatch(html, /type="submit"/);
});
