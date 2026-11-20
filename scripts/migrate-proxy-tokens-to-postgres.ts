import "dotenv/config";
import { createHash } from "node:crypto";
import { assertSafeDbPath, readJsonFile } from "../src/file-store.js";
import { getPgPool } from "../src/pg-storage.js";
import { getProxyClientAuthoritative } from "../src/proxy-store.js";
import {
	importLegacyProxyToken,
	type LegacyProxyToken,
} from "../src/proxy-token-store.js";
import { getUserByKeyAuthoritative } from "../src/user-authority.js";

const apply = process.argv.includes("--apply");
const sourceFile = process.env.PROXY_TOKEN_DB_FILE?.trim();
if (!process.env.DATABASE_URL?.trim())
	throw new Error("DATABASE_URL is required for proxy-token migration");
if (!sourceFile)
	throw new Error(
		"PROXY_TOKEN_DB_FILE must explicitly identify the legacy proxy-tokens.json",
	);
assertSafeDbPath(sourceFile);

const legacyTokens = readJsonFile<LegacyProxyToken[]>(sourceFile, []);
const pool = await getPgPool();
if (!pool) throw new Error("PostgreSQL proxy-token authority is unavailable");
const results: Array<{
	tokenRef: string;
	clientId: string;
	status: "would-import" | "imported" | "already-present" | "unresolved";
	reason?: string;
}> = [];

try {
	for (const legacy of legacyTokens) {
		const tokenRef = createHash("sha256")
			.update(legacy.tokenId)
			.digest("hex")
			.slice(0, 16);
		const existing = await pool.query<{ token_id: string }>(
			"SELECT token_id FROM rep_proxy_tokens WHERE token_id=$1 OR token_hash=$2",
			[legacy.tokenId, legacy.tokenHash],
		);
		if (existing.rows[0]) {
			results.push({
				tokenRef,
				clientId: legacy.clientId,
				status: "already-present",
			});
			continue;
		}
		const [user, client] = await Promise.all([
			getUserByKeyAuthoritative(legacy.ownerApiKey),
			getProxyClientAuthoritative(legacy.clientId),
		]);
		if (!user || !client?.organizationId) {
			results.push({
				tokenRef,
				clientId: legacy.clientId,
				status: "unresolved",
				reason: !user
					? "Legacy owner API key does not resolve to a PostgreSQL user"
					: "Proxy client has no authoritative organization",
			});
			continue;
		}
		if (!apply) {
			results.push({
				tokenRef,
				clientId: legacy.clientId,
				status: "would-import",
			});
			continue;
		}
		const status = await importLegacyProxyToken({
			legacy,
			organizationId: client.organizationId,
			ownerUserId: user.id,
			ownerPrincipalRef: `user:${user.id}`,
			actorRef: "system:proxy-token-migration",
		});
		results.push({ tokenRef, clientId: legacy.clientId, status });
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
				total: legacyTokens.length,
				counts,
				results,
				note: apply
					? "Re-run with --apply; every imported row should report already-present"
					: "No token rows were written",
			},
			null,
			2,
		),
	);
	if ((counts.unresolved ?? 0) > 0) process.exitCode = 2;
} finally {
	await pool.end();
}
