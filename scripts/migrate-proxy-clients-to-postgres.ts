import "dotenv/config";
import { createHash } from "node:crypto";
import {
	activeCustodyMembership,
	listCustodyMemberships,
} from "../src/custody-authority.js";
import { assertSafeDbPath, readJsonFile } from "../src/file-store.js";
import {
	getProxyClientAuthoritative,
	type ProxyClient,
	registerProxyClientAuthoritative,
} from "../src/proxy-store.js";
import { getUserByKeyAuthoritative } from "../src/user-authority.js";

type MigrationMapping = {
	clients?: Record<string, { organizationId: string; principalRef?: string }>;
};

const apply = process.argv.includes("--apply");
const sourceFile = process.env.PROXY_DB_FILE?.trim();
const mappingFile = process.env.PROXY_MIGRATION_MAP_FILE?.trim();
if (!process.env.DATABASE_URL?.trim())
	throw new Error("DATABASE_URL is required for proxy-client migration");
if (!sourceFile)
	throw new Error(
		"PROXY_DB_FILE must explicitly identify the legacy proxy-clients.json",
	);
if (!process.env.PROXY_ENCRYPTION_KEY?.trim())
	throw new Error(
		"PROXY_ENCRYPTION_KEY is required to preserve and verify encrypted upstream credentials",
	);
assertSafeDbPath(sourceFile);
if (mappingFile) assertSafeDbPath(mappingFile);

const clients = readJsonFile<ProxyClient[]>(sourceFile, []);
const mapping = mappingFile
	? readJsonFile<MigrationMapping>(mappingFile, {})
	: {};
const results: Array<{
	clientRef: string;
	status: "would-import" | "imported" | "already-present" | "unresolved";
	organizationId?: string;
	principalRef?: string;
	reason?: string;
}> = [];

for (const legacy of clients) {
	const clientRef = createHash("sha256")
		.update(legacy.clientId)
		.digest("hex")
		.slice(0, 16);
	const existing = await getProxyClientAuthoritative(legacy.clientId);
	if (existing) {
		results.push({
			clientRef,
			status: "already-present",
			organizationId: existing.organizationId,
			principalRef: existing.registeredBy,
		});
		continue;
	}

	const explicit = mapping.clients?.[legacy.clientId];
	let principalRef = explicit?.principalRef?.trim();
	if (!principalRef && legacy.registeredBy.startsWith("user:"))
		principalRef = legacy.registeredBy;
	if (!principalRef) {
		const user = await getUserByKeyAuthoritative(legacy.registeredBy);
		if (user) principalRef = `user:${user.id}`;
	}
	if (!principalRef) {
		results.push({
			clientRef,
			status: "unresolved",
			reason:
				"registeredBy did not resolve to a PostgreSQL user; add an explicit principalRef mapping",
		});
		continue;
	}

	let organizationId =
		explicit?.organizationId?.trim() ?? legacy.organizationId?.trim();
	if (!organizationId) {
		const memberships = (
			await listCustodyMemberships(undefined, principalRef)
		).filter((membership) => membership.status === "active");
		if (memberships.length === 1)
			organizationId = memberships[0].organizationId;
		else {
			results.push({
				clientRef,
				status: "unresolved",
				principalRef,
				reason:
					memberships.length === 0
						? "principal has no active organization membership"
						: "principal has multiple organizations; add an explicit organizationId mapping",
			});
			continue;
		}
	}
	if (!(await activeCustodyMembership(principalRef, organizationId))) {
		results.push({
			clientRef,
			status: "unresolved",
			organizationId,
			principalRef,
			reason: "principal is not an active member of the mapped organization",
		});
		continue;
	}

	if (!apply) {
		results.push({
			clientRef,
			status: "would-import",
			organizationId,
			principalRef,
		});
		continue;
	}
	const { registeredAt, ...legacyData } = legacy;
	await registerProxyClientAuthoritative(
		{
			...legacyData,
			organizationId,
			registeredBy: principalRef,
		},
		{ principalRef, organizationId },
		{
			registeredAt,
			action: "migrated",
			reason: `Imported from ${sourceFile}`,
		},
	);
	results.push({
		clientRef,
		status: "imported",
		organizationId,
		principalRef,
	});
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
			total: clients.length,
			counts,
			results,
			note: apply
				? "Re-run without --apply; every imported row should report already-present"
				: "No PostgreSQL proxy rows were written; resolve every unresolved row before apply",
		},
		null,
		2,
	),
);
if ((counts.unresolved ?? 0) > 0) process.exitCode = 2;
