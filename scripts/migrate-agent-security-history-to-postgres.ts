import "dotenv/config";
import { createHash } from "node:crypto";
import {
	importLegacyAgentSecurityEvent,
	type LegacyAgentSecurityEvent,
} from "../src/agent-security-history.js";
import { assertSafeDbPath, readJsonFile } from "../src/file-store.js";
import { getPgPool } from "../src/pg-storage.js";

type MigrationMap = { clients?: Record<string, string> };
type LegacyDb = { events?: LegacyAgentSecurityEvent[] };

const apply = process.argv.includes("--apply");
const sourceFile = process.env.AGENT_SECURITY_HISTORY_FILE?.trim();
const mappingFile = process.env.AGENT_SECURITY_MIGRATION_MAP_FILE?.trim();
if (!process.env.DATABASE_URL?.trim())
	throw new Error("DATABASE_URL is required for agent-security migration");
if (!sourceFile)
	throw new Error(
		"AGENT_SECURITY_HISTORY_FILE must explicitly identify the legacy history file",
	);
assertSafeDbPath(sourceFile);
if (mappingFile) assertSafeDbPath(mappingFile);
const events = readJsonFile<LegacyDb>(sourceFile, {}).events ?? [];
const mapping = mappingFile ? readJsonFile<MigrationMap>(mappingFile, {}) : {};
const results: Array<{
	eventRef: string;
	status: "would-import" | "imported" | "already-present" | "unresolved";
	tenantId?: string;
}> = [];

const pool = await getPgPool();
if (!pool)
	throw new Error("PostgreSQL agent-security authority is unavailable");

try {
	for (const event of events) {
		const eventRef = createHash("sha256")
			.update(event.eventId)
			.digest("hex")
			.slice(0, 16);
		const tenantId =
			event.tenantId?.trim() ||
			(event.clientId ? mapping.clients?.[event.clientId]?.trim() : undefined);
		if (!tenantId) {
			results.push({ eventRef, status: "unresolved" });
			continue;
		}
		if (!apply) {
			results.push({ eventRef, tenantId, status: "would-import" });
			continue;
		}
		const status = await importLegacyAgentSecurityEvent({ event, tenantId });
		results.push({ eventRef, tenantId, status });
	}

	const counts = results.reduce<Record<string, number>>((summary, result) => {
		summary[result.status] = (summary[result.status] ?? 0) + 1;
		return summary;
	}, {});
	console.log(
		JSON.stringify(
			{
				mode: apply ? "apply" : "dry-run",
				source: sourceFile,
				mapping: mappingFile ?? null,
				total: events.length,
				counts,
				results,
				note: apply
					? "Re-run with --apply; every imported event should report already-present"
					: "No history rows were written",
			},
			null,
			2,
		),
	);
	if ((counts.unresolved ?? 0) > 0) process.exitCode = 2;
} finally {
	await pool.end();
}
