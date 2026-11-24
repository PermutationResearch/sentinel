import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import type { ChatPasskey, ChatPasskeyStore } from "../src/chat-passkeys.js";

// Development stores only: the user store is a JSON file when there is no
// database. Settings are read on import, so they are set first.
const dir = mkdtempSync(join(tmpdir(), "chat-account-stores-"));
process.env.DEV_MODE = "true";
process.env.DATABASE_URL = "";
process.env.DATA_DIR = dir;
process.env.USER_DB_FILE = join(dir, "users.json");
const users = await import("../src/user-authority.js");
const { filePasskeyStore, memoryPasskeyStore } = await import(
	"../src/chat-passkeys.js"
);
after(() => rmSync(dir, { recursive: true, force: true }));

test("deleting a development account removes it from the file and keeps the others", async () => {
	const gone = await users.createEmailUserAuthoritative("gone@example.test");
	const kept = await users.createEmailUserAuthoritative("kept@example.test");

	assert.deepEqual(await users.deleteUserAuthoritative(gone.id), {
		deleted: true,
	});
	// Writes merge the file with memory, so the file itself must lose it.
	const onDisk = JSON.parse(
		readFileSync(process.env.USER_DB_FILE as string, "utf8"),
	) as { id: string }[];
	assert.deepEqual(
		onDisk.map((user) => user.id),
		[kept.id],
		"only the kept account is on disk",
	);
	assert.equal(await users.getUserByIdAuthoritative(gone.id), undefined);
	assert.equal(
		await users.getUserByEmailAuthoritative("gone@example.test"),
		undefined,
	);
	assert.equal((await users.getUserByIdAuthoritative(kept.id))?.id, kept.id);

	assert.deepEqual(await users.deleteUserAuthoritative(gone.id), {
		deleted: false,
		reason: "not_found",
	});
});

const passkey = (id: string, userId: string): ChatPasskey => ({
	id,
	userId,
	publicKey: "public-key",
	counter: 0,
	transports: [],
	backedUp: false,
	createdAt: 1,
	lastUsedAt: null,
});

for (const [name, make] of [
	["memory", () => memoryPasskeyStore()],
	["file", () => filePasskeyStore(join(dir, "passkeys.json"))],
] as const satisfies readonly (readonly [string, () => ChatPasskeyStore])[]) {
	test(`the ${name} passkey store removes every passkey of one account only`, async () => {
		const store = make();
		await store.add(passkey("a1", "a"));
		await store.add(passkey("a2", "a"));
		await store.add(passkey("b1", "b"));

		assert.equal(await store.removeAllForUser("a"), 2);
		assert.deepEqual(await store.listByUser("a"), []);
		assert.deepEqual(
			(await store.listByUser("b")).map((key) => key.id),
			["b1"],
		);
		assert.equal(await store.removeAllForUser("a"), 0);
	});
}
