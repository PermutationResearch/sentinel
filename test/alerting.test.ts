import assert from "node:assert/strict";
import test from "node:test";

type AlertingModule = typeof import("../src/alerting.js");

function freshImport(): Promise<AlertingModule> {
	return import(
		`../src/alerting.ts?t=${Date.now()}_${Math.random()}`
	) as Promise<AlertingModule>;
}

test("alerting is a no-op when ALERT_WEBHOOK_URL is unset", async () => {
	delete process.env.ALERT_WEBHOOK_URL;
	const alerting = await freshImport();
	assert.equal(alerting.alertingEnabled(), false);
	// Must not throw even when hammered past any threshold
	for (let i = 0; i < 50; i++) alerting.recordAlertableError("test-kind");
	alerting.sendAlert("test-kind", "should be dropped silently");
});

test("threshold crossing with unreachable webhook never throws", async () => {
	process.env.ALERT_WEBHOOK_URL = "https://alerts.sentinel-test.invalid/hook";
	process.env.ALERT_ERROR_THRESHOLD = "3";
	try {
		const alerting = await freshImport();
		assert.equal(alerting.alertingEnabled(), true);
		// Crossing the threshold triggers fire-and-forget delivery; DNS resolution
		// of .invalid fails and must be swallowed by the internal catch.
		for (let i = 0; i < 5; i++) {
			alerting.recordAlertableError("burst-kind", `detail-${i}`);
		}
		// Give the async delivery path a beat to fail and log
		await new Promise((r) => setTimeout(r, 100));
	} finally {
		delete process.env.ALERT_WEBHOOK_URL;
		delete process.env.ALERT_ERROR_THRESHOLD;
	}
});
