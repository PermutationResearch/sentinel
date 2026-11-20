import "dotenv/config";
import { createHash } from "node:crypto";
import { listLegacyFileUsers } from "../src/store.js";
import { importLegacyUserAuthoritative } from "../src/user-authority.js";

const apply = process.argv.includes("--apply");
const dryRun = !apply;
const includeUsers = !process.argv.includes("--summary-only");
if (!process.env.DATABASE_URL?.trim())
	throw new Error("DATABASE_URL is required for user migration");
if (!process.env.USER_DB_FILE?.trim())
	throw new Error(
		"USER_DB_FILE must explicitly identify the legacy users.json",
	);

const users = listLegacyFileUsers();
const results: Array<{
	userRef: string;
	status: "would-import" | "imported" | "already-present";
}> = [];

for (const user of users) {
	const result = await importLegacyUserAuthoritative(user, { dryRun });
	results.push({
		userRef: createHash("sha256").update(user.id).digest("hex").slice(0, 16),
		status: result.status,
	});
}

const counts = results.reduce<Record<string, number>>((summary, result) => {
	summary[result.status] = (summary[result.status] ?? 0) + 1;
	return summary;
}, {});

console.log(
	JSON.stringify(
		{
			mode: dryRun ? "dry-run" : "apply",
			source: process.env.USER_DB_FILE,
			total: users.length,
			counts,
			users: includeUsers ? results : undefined,
			note: dryRun
				? "No PostgreSQL user rows were written"
				: "Re-run in dry-run mode; every row should report already-present",
		},
		null,
		2,
	),
);
