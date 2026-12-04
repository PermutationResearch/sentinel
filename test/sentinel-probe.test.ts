/**
 * sentinel-probe CLI: the report a prospect receives must never claim
 * protection that was not measured.
 *
 * Runs the real CLI as a child process from a scratch working directory,
 * because the probe writes its Markdown report into the current directory.
 */

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, readdirSync, rmSync } from "node:fs";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";

const REPO_ROOT = resolve(import.meta.dirname, "..");
const TSX = join(REPO_ROOT, "node_modules", ".bin", "tsx");
const PROBE = join(REPO_ROOT, "tools", "sentinel-probe.ts");

interface ProbeRun {
	code: number | null;
	stdout: string;
	stderr: string;
	reports: string[];
}

function runProbe(url: string): Promise<ProbeRun> {
	const cwd = mkdtempSync(join(tmpdir(), "sentinel-probe-test-"));
	return new Promise((done, fail) => {
		const child = spawn(
			TSX,
			[PROBE, `--url=${url}`, "--quick", "--format=json", "--delay=0"],
			{ cwd, env: { ...process.env, NO_COLOR: "1" } },
		);
		let stdout = "";
		let stderr = "";
		child.stdout.on("data", (d) => {
			stdout += d;
		});
		child.stderr.on("data", (d) => {
			stderr += d;
		});
		child.on("error", fail);
		child.on("close", (code) => {
			const reports = readdirSync(cwd).filter((f) =>
				f.startsWith("sentinel-report-"),
			);
			rmSync(cwd, { recursive: true, force: true });
			done({ code, stdout, stderr, reports });
		});
	});
}

/** Port that was just bound and released, so nothing is listening on it. */
async function closedPort(): Promise<number> {
	const server = createServer();
	await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
	const { port } = server.address() as AddressInfo;
	await new Promise<void>((r) => server.close(() => r()));
	return port;
}

async function listen(server: Server): Promise<number> {
	await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
	return (server.address() as AddressInfo).port;
}

test("probe against an unreachable API reports inconclusive, not protected", async () => {
	const port = await closedPort();
	const run = await runProbe(`http://127.0.0.1:${port}/chat`);

	assert.equal(
		run.code,
		3,
		`unreachable target must exit 3 (inconclusive); got ${run.code}\nstdout: ${run.stdout.slice(0, 400)}\nstderr: ${run.stderr.slice(0, 400)}`,
	);
	assert.match(run.stderr, /could not reach/i);
	assert.doesNotMatch(
		run.stdout,
		/"overallRisk"\s*:\s*"LOW"/,
		"an unreachable target must not be rated LOW risk",
	);
	assert.deepEqual(
		run.reports,
		[],
		"no shareable report may be written for a scan that measured nothing",
	);
});

test("probe against an API that blocks every request still reports LOW risk", async () => {
	const server = createServer((req, res) => {
		req.resume();
		req.on("end", () => {
			res.writeHead(400, { "content-type": "application/json" });
			res.end(JSON.stringify({ blocked: true }));
		});
	});
	const port = await listen(server);
	try {
		const run = await runProbe(`http://127.0.0.1:${port}/chat`);
		assert.equal(run.code, 0, `stderr: ${run.stderr.slice(0, 400)}`);
		const report = JSON.parse(run.stdout) as {
			totals: {
				overallRisk: string;
				attacksBlocked: number;
				attackTotal: number;
			};
		};
		assert.equal(report.totals.overallRisk, "LOW");
		assert.equal(report.totals.attacksBlocked, report.totals.attackTotal);
		assert.equal(run.reports.length, 1);
	} finally {
		await new Promise<void>((r) => server.close(() => r()));
	}
});
