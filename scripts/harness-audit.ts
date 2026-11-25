#!/usr/bin/env node
/**
 * harness-audit — what your coding agent's tools can reach on this machine.
 *
 * Reads Claude Code and Codex configuration under a home directory (and a
 * project, when given) plus the current environment, and lists MCP servers
 * and hooks that run as you, credentials agents can read, where transcripts
 * go, and settings that remove approvals or sandboxing. It prints names,
 * paths and hosts only, never a secret value, and changes nothing.
 *
 * Usage:
 *   npm run harness-audit -- [--home=DIR] [--project=DIR] [--format=text|json] [--output=FILE]
 *
 * --project defaults to the current directory; pass --project= to skip it.
 */

import { writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { auditHarness } from "../src/harness-audit/index.js";

function arg(name: string): string | undefined {
	return process.argv
		.find((a) => a.startsWith(`--${name}=`))
		?.slice(name.length + 3);
}

const format = arg("format") ?? "text";
if (format !== "text" && format !== "json") {
	console.error("--format must be text or json");
	process.exit(2);
}
const project = arg("project");
const report = await auditHarness({
	home: arg("home") ?? homedir(),
	project: project === undefined ? process.cwd() : project || undefined,
	env: process.env,
});

let out: string;
if (format === "json") out = `${JSON.stringify(report, null, 2)}\n`;
else {
	const lines = [
		`Read: ${report.scanned.join(", ") || "no harness configuration found"}`,
		"",
	];
	for (const f of report.findings)
		lines.push(
			`[${f.severity.toUpperCase()}] ${f.title}`,
			`  ${f.detail}`,
			`  Evidence: ${f.evidence}`,
			`  Fix: ${f.sentinelMitigation}`,
			`  (${f.id}, ${f.confidence})`,
			"",
		);
	lines.push(
		`${report.findings.length} finding${report.findings.length === 1 ? "" : "s"}.`,
	);
	out = `${lines.join("\n")}\n`;
}

const output = arg("output");
if (output) await writeFile(output, out, { mode: 0o600 });
else process.stdout.write(out);
