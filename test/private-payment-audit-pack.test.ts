import assert from "node:assert/strict";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
	buildPrivatePaymentAuditPack,
	PRIVATE_PAYMENT_AUDIT_WORKSTREAMS,
} from "../src/private-payment-audit-pack.js";

const rootDir = fileURLToPath(new URL("../", import.meta.url));

test("audit pack binds every external workstream to source, tests, acceptance, and blockers", async () => {
	const pack = await buildPrivatePaymentAuditPack({
		rootDir,
		releaseId: "private-payments-2026-07-14",
		generatedAt: "2026-07-14T19:00:00.000Z",
	});
	assert.deepEqual(
		pack.workstreams.map((item) => item.workstream),
		PRIVATE_PAYMENT_AUDIT_WORKSTREAMS,
	);
	for (const workstream of pack.workstreams) {
		assert.ok(workstream.sourceFiles.length > 0);
		assert.ok(workstream.testFiles.length > 0);
		assert.ok(workstream.acceptanceCriteria.length > 0);
		assert.ok(workstream.externalInputs.length > 0);
		assert.equal(workstream.sourceHashes.length, workstream.sourceFiles.length);
	}
	assert.equal(
		pack.workstreams.find((item) => item.workstream === "circuit")?.status,
		"BLOCKED_ON_PRODUCTION_ARTIFACT",
	);
	assert.equal(pack.liveSettlementEnabled, false);
	assert.equal(pack.fundingAuthority, "none");
	assert.match(pack.manifestHash, /^sha256:[a-f0-9]{64}$/);
	assert.ok(
		pack.files.some((file) => file.path === "src/iso20022-schema-pack.ts"),
	);
	assert.ok(
		pack.files.some(
			(file) => file.path === "src/private-payment-audit-verification.ts",
		),
	);
});

test("audit pack is deterministic for one release snapshot", async () => {
	const input = {
		rootDir,
		releaseId: "release-1",
		generatedAt: "2026-07-14T19:00:00.000Z",
	};
	const first = await buildPrivatePaymentAuditPack(input);
	const second = await buildPrivatePaymentAuditPack(input);
	assert.equal(first.manifestHash, second.manifestHash);
});
