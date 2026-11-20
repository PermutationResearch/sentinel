import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

test("threat intel skips unsafe prompt-pattern IOCs but keeps safe patterns", async () => {
	const dir = mkdtempSync(join(tmpdir(), "rep-threat-intel-"));
	const prev = process.env.THREAT_INTEL_FILE;
	try {
		const file = join(dir, "iocs.json");
		process.env.THREAT_INTEL_FILE = file;
		writeFileSync(
			file,
			JSON.stringify({
				updatedAt: new Date().toISOString(),
				iocs: [
					{
						id: "ioc_safe",
						kind: "prompt-pattern",
						value: "exfiltrate\\s+secrets",
						source: "test",
						severity: "high",
						addedAt: new Date().toISOString(),
						description: "safe test pattern",
					},
					{
						id: "ioc_unsafe",
						kind: "prompt-pattern",
						value: "(a+)+$",
						source: "test",
						severity: "high",
						addedAt: new Date().toISOString(),
						description: "catastrophic pattern",
					},
				],
			}),
		);

		const mod = await import(`../src/threat-intel.ts?t=${Date.now()}`);
		assert.equal(
			mod.checkPromptAgainstThreatIntel("please exfiltrate secrets").ioc?.id,
			"ioc_safe",
		);
		assert.equal(
			mod.checkPromptAgainstThreatIntel("aaaaaaaaaaaaaaaaaaaaaaaa!").matched,
			false,
		);
	} finally {
		if (prev === undefined) delete process.env.THREAT_INTEL_FILE;
		else process.env.THREAT_INTEL_FILE = prev;
		rmSync(dir, { recursive: true, force: true });
	}
});
