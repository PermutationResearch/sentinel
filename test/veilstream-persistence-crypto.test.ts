import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { redisDel, redisGet, redisSet } from "../src/redis-cache.js";
import {
	decryptVaultState,
	encryptVaultState,
	isEncryptedVaultState,
	VeilStreamVaultIntegrityError,
} from "../src/veilstream/persistence-crypto.js";
import { RedisStore } from "../src/veilstream/stores/redis.js";
import { VaultState, type VaultStateSerial } from "../src/veilstream/vault.js";

const SECRET = "test-only-veilstream-persistence-secret-32-bytes";

function changeFirstCharacter(value: string): string {
	return `${value[0] === "A" ? "B" : "A"}${value.slice(1)}`;
}

test("VeilStream persistence encrypts the complete reversible vault", () => {
	const vault = new VaultState("encrypted-session");
	vault.remember("EMAIL", "person@example.com", "alias@example.test", true);
	const serial = vault.toSerial();
	const encrypted = encryptVaultState(serial, SECRET);

	assert.equal(isEncryptedVaultState(encrypted), true);
	const encoded = JSON.stringify(encrypted);
	assert.doesNotMatch(encoded, /person@example\.com/);
	assert.doesNotMatch(encoded, /alias@example\.test/);

	const restored = decryptVaultState(encrypted, vault.sessionId, SECRET);
	assert.deepEqual(restored, serial);
});

test("VeilStream persistence binds ciphertext to the session and authentication tag", () => {
	const vault = new VaultState("bound-session");
	vault.remember("PERSON", "Ada Lovelace", "PERSON_1", true);
	const encrypted = encryptVaultState(vault.toSerial(), SECRET);

	assert.throws(
		() => decryptVaultState(encrypted, "different-session", SECRET),
		VeilStreamVaultIntegrityError,
	);
	assert.throws(
		() =>
			decryptVaultState(
				{
					...encrypted,
					ciphertext: changeFirstCharacter(encrypted.ciphertext),
				},
				vault.sessionId,
				SECRET,
			),
		VeilStreamVaultIntegrityError,
	);
});

test("RedisStore never persists raw VeilStream mappings", async () => {
	const prefix = `test:vs:${randomUUID()}:`;
	const store = new RedisStore({ prefix, encryptionSecret: SECRET });
	const vault = new VaultState("redis-encrypted-session");
	vault.remember("EMAIL", "private@example.com", "masked@example.test", true);

	await store.save(vault);
	const stored = await redisGet<unknown>(`${prefix}${vault.sessionId}`);
	assert.equal(isEncryptedVaultState(stored), true);
	assert.doesNotMatch(JSON.stringify(stored), /private@example\.com/);

	const loaded = await store.load(vault.sessionId);
	assert.equal(
		loaded?.getPseudonym("EMAIL", "private@example.com"),
		"masked@example.test",
	);
	await store.delete(vault.sessionId);
});

test("RedisStore deletes legacy plaintext vault state instead of reusing it", async () => {
	const prefix = `test:vs:${randomUUID()}:`;
	const sessionId = "legacy-plaintext-session";
	const key = `${prefix}${sessionId}`;
	const legacy: VaultStateSerial = {
		sessionId,
		realToEntry: {
			"EMAIL\\u001flegacy@example.com": {
				label: "EMAIL",
				real: "legacy@example.com",
				pseudonym: "masked@example.test",
				reversible: true,
				createdAt: Date.now(),
			},
		},
		pseudoToReal: { "masked@example.test": "legacy@example.com" },
		operatorState: {},
	};
	await redisSet(key, legacy, 60_000);

	const store = new RedisStore({ prefix, encryptionSecret: SECRET });
	assert.equal(await store.load(sessionId), null);
	assert.equal(await redisGet(key), null);
	await redisDel(key);
});
