import { createHash, randomBytes } from "node:crypto";
import {
	assertSafeDbPath,
	fileMtimeMs,
	readJsonFile,
	tryPersist,
	withFileLock,
	writeJsonFileAtomic,
} from "./file-store.js";
import { PAYG, type PaygOp, PLANS } from "./plans.js";
import {
	decryptSecretField,
	encryptSecretField,
	isEncryptedSecret,
} from "./user-store-crypto.js";
import type { ConsumeResult, User } from "./user-types.js";

export type { AuthMethod, ConsumeResult, User } from "./user-types.js";

const DEV_MODE = process.env.DEV_MODE === "true";

const DB_FILE = process.env.USER_DB_FILE ?? "./data/users.json";
assertSafeDbPath(DB_FILE);

const db = new Map<string, User>();
const byEmail = new Map<string, string>();
const byPrivy = new Map<string, string>();
const byWallet = new Map<string, string>();
/** Index: SHA-256(verifyToken) → apiKey for O(1) timing-safe token lookup */
const byVerifyToken = new Map<string, string>();

function hashToken(token: string): string {
	return createHash("sha256").update(token).digest("hex");
}

function normalizeEmail(email: string): string {
	return email.trim().toLowerCase();
}

let lastMtime = 0;
let encryptionMigrationScheduled = false;

/** Serialize a user for disk — secret fields (API key, verify token) encrypted at rest. */
function toDiskUser(u: User): User {
	return {
		...u,
		apiKey: encryptSecretField(u.apiKey),
		emailVerifyToken: u.emailVerifyToken
			? encryptSecretField(u.emailVerifyToken)
			: undefined,
	};
}

/** Restore a user from disk, decrypting secret fields. Legacy plaintext passes through. */
function fromDiskUser(u: User): User {
	return {
		...u,
		apiKey: decryptSecretField(u.apiKey),
		emailVerifyToken: u.emailVerifyToken
			? decryptSecretField(u.emailVerifyToken)
			: undefined,
	};
}

function readUsersFromDisk(): { users: User[]; hadPlaintext: boolean } {
	const raw = readJsonFile<User[]>(DB_FILE, []);
	const hadPlaintext = raw.some((u) => !isEncryptedSecret(u.apiKey));
	return { users: raw.map(fromDiskUser), hadPlaintext };
}

function clearIndexes() {
	db.clear();
	byEmail.clear();
	byPrivy.clear();
	byWallet.clear();
	byVerifyToken.clear();
}

function indexUser(u: User) {
	db.set(u.apiKey, u);
	if (u.email) byEmail.set(normalizeEmail(u.email), u.apiKey);
	if (u.privyUserId) byPrivy.set(u.privyUserId, u.apiKey);
	if (u.walletAddress) byWallet.set(u.walletAddress.toLowerCase(), u.apiKey);
	if (u.emailVerifyToken)
		byVerifyToken.set(hashToken(u.emailVerifyToken), u.apiKey);
}

function rebuild(users: User[]) {
	clearIndexes();
	for (const u of users) indexUser(u);
}

function refreshFromDisk(force = false) {
	const mtime = fileMtimeMs(DB_FILE);
	if (!force && mtime <= lastMtime) return;
	const { users, hadPlaintext } = readUsersFromDisk();
	rebuild(users);
	lastMtime = mtime;
	// Pre-encryption stores carry plaintext API keys — rewrite once so secrets
	// don't linger on disk any longer than the first load.
	if (hadPlaintext && users.length > 0 && !encryptionMigrationScheduled) {
		encryptionMigrationScheduled = true;
		persistBestEffort("encrypt-at-rest-migration");
	}
}

/** Writes the users out; `drop` removes matching users from disk and memory. Returns how many it dropped. */
async function persist(drop?: (user: User) => boolean): Promise<number> {
	let dropped = 0;
	await withFileLock(DB_FILE, () => {
		// Refresh in-lock to merge external writes made by other instances.
		const onDisk = readUsersFromDisk().users;
		const merged = new Map<string, User>(onDisk.map((u) => [u.apiKey, u]));
		for (const [apiKey, user] of db.entries()) merged.set(apiKey, user);
		if (drop)
			for (const [apiKey, user] of merged)
				if (drop(user)) {
					merged.delete(apiKey);
					dropped += 1;
				}
		writeJsonFileAtomic(DB_FILE, [...merged.values()].map(toDiskUser));
		rebuild([...merged.values()]);
		lastMtime = fileMtimeMs(DB_FILE);
	});
	return dropped;
}

function persistBestEffort(context: string): void {
	tryPersist(async () => {
		await persist();
	}, context);
}

refreshFromDisk(true);

function newUser(fields: Partial<User>): User {
	return {
		id: randomBytes(8).toString("hex"),
		authMethod: "email",
		apiKey: `rep_${randomBytes(20).toString("hex")}`,
		plan: "free",
		readsUsed: 0,
		writesUsed: 0,
		billingCycleStart: new Date().toISOString(),
		creditsCents: 0,
		createdAt: new Date().toISOString(),
		emailVerified: false,
		...fields,
	};
}

/**
 * Create a new email user.
 *
 * In production (DEV_MODE=false) the account starts unverified and the caller
 * must send the returned emailVerifyToken to the user's address.  The API key
 * is inactive until verifyEmail() is called.
 *
 * In DEV_MODE the account is immediately verified so local testing requires no
 * mail server.
 */
export function createEmailUser(email: string): User {
	refreshFromDisk();
	const normalizedEmail = normalizeEmail(email);
	if (byEmail.has(normalizedEmail)) throw new Error("Email already registered");
	const verifyToken = DEV_MODE ? undefined : randomBytes(32).toString("hex");
	const verifyExpiry = verifyToken
		? new Date(Date.now() + 72 * 60 * 60 * 1000).toISOString()
		: undefined;
	const user = newUser({
		email: normalizedEmail,
		authMethod: "email",
		emailVerified: DEV_MODE,
		emailVerifyToken: verifyToken,
		emailVerifyTokenExpiresAt: verifyExpiry,
	});
	indexUser(user);
	persistBestEffort("createEmailUser");
	return user;
}

/**
 * Confirm an email address using the one-time token sent to the user.
 * Returns the verified user on success, or null if the token is unknown/expired.
 */
export function verifyEmail(token: string): User | null {
	refreshFromDisk();
	// O(1) lookup via hashed token index — timing-safe by design (compare hashes, not raw tokens)
	const tokenHash = hashToken(token);
	const apiKey = byVerifyToken.get(tokenHash);
	if (!apiKey) return null;
	const user = db.get(apiKey);
	if (!user) return null;
	if (
		user.emailVerifyTokenExpiresAt &&
		new Date(user.emailVerifyTokenExpiresAt) < new Date()
	) {
		return null; // token expired
	}
	// Clear token from index before clearing from user
	byVerifyToken.delete(tokenHash);
	user.emailVerified = true;
	user.emailVerifyToken = undefined;
	user.emailVerifyTokenExpiresAt = undefined;
	persistBestEffort("verifyEmail");
	return user;
}

export function createPrivyUser(
	privyUserId: string,
	walletAddress?: string,
	email?: string,
): User {
	refreshFromDisk();
	if (byPrivy.has(privyUserId)) throw new Error("Privy account already linked");
	const normalizedEmail = email ? normalizeEmail(email) : undefined;
	const user = newUser({
		privyUserId,
		walletAddress,
		email: normalizedEmail,
		authMethod: "privy",
		emailVerified: true,
	});
	indexUser(user);
	persistBestEffort("createPrivyUser");
	return user;
}

export function getUserByKey(k: string) {
	refreshFromDisk();
	return db.get(k);
}

export function getUserById(id: string) {
	refreshFromDisk();
	return [...db.values()].find((user) => user.id === id);
}

export function getUserByEmail(e: string) {
	refreshFromDisk();
	const key = byEmail.get(normalizeEmail(e));
	return key ? db.get(key) : undefined;
}

export function getUserByPrivy(id: string) {
	refreshFromDisk();
	const key = byPrivy.get(id);
	return key ? db.get(key) : undefined;
}

export function getUserByWallet(w: string) {
	refreshFromDisk();
	const key = byWallet.get(w.toLowerCase());
	return key ? db.get(key) : undefined;
}

export function getUserByStripe(id: string) {
	refreshFromDisk();
	return [...db.values()].find((u) => u.stripeCustomerId === id);
}

/** Explicit legacy-migration boundary; production request paths never call this. */
export function listLegacyFileUsers(): User[] {
	refreshFromDisk();
	return [...db.values()].map((user) => ({ ...user }));
}

export function updateUser(apiKey: string, patch: Partial<User>): User {
	refreshFromDisk();
	const user = db.get(apiKey);
	if (!user) throw new Error("User not found");
	if (patch.email) patch.email = normalizeEmail(patch.email);
	Object.assign(user, patch);
	persistBestEffort("updateUser");
	return user;
}

/** Deletes a user for good (account deletion). False when there is no such user. */
export async function deleteUser(id: string): Promise<boolean> {
	refreshFromDisk();
	return (await persist((user) => user.id === id)) > 0;
}

export function addCredits(apiKey: string, usdCents: number): User {
	refreshFromDisk();
	const user = db.get(apiKey);
	if (!user) throw new Error("User not found");
	user.creditsCents += usdCents;
	persistBestEffort("addCredits");
	return user;
}

export function consumeRequest(
	apiKey: string,
	op: PaygOp,
	multiplier = 1.0,
	repTier = "standard",
): ConsumeResult {
	refreshFromDisk();
	const user = db.get(apiKey);
	if (!user)
		return {
			allowed: false,
			reason: "Unknown API key",
			upgradeRequired: false,
		};

	const cycleStart = new Date(user.billingCycleStart);
	const now = new Date();
	const months =
		(now.getFullYear() - cycleStart.getFullYear()) * 12 +
		(now.getMonth() - cycleStart.getMonth());
	if (months >= 1) {
		user.readsUsed = 0;
		user.writesUsed = 0;
		user.billingCycleStart = now.toISOString();
	}

	const plan = PLANS[user.plan];
	const readLimit = plan.reads === Infinity ? Infinity : plan.reads;
	const writeLimit = plan.writes === Infinity ? Infinity : plan.writes;

	// Subscription reads/writes are whole quota units: surcharge tiers bill ceil(multiplier)
	// (matches X-Rep-Multiplier semantics and proxy blocked-traffic surcharges). PAYG credits
	// still use the exact multiplier via costCents = round(rate × multiplier × 100).
	const units = Math.max(1, Math.ceil(multiplier));
	const isRead = op === "read";
	const limit = isRead ? readLimit : writeLimit;
	const used = isRead ? user.readsUsed : user.writesUsed;

	if (used + units <= limit) {
		if (isRead) user.readsUsed += units;
		else user.writesUsed += units;
		persistBestEffort(`consumeRequest:${op}:subscription`);
		return {
			allowed: true,
			source: "subscription",
			units,
			multiplier,
			repTier,
			remaining: {
				reads: readLimit - user.readsUsed,
				writes: writeLimit - user.writesUsed,
			},
		};
	}

	const costCents = Math.round(PAYG[op] * multiplier * 100);
	if (user.creditsCents >= costCents) {
		user.creditsCents -= costCents;
		persistBestEffort(`consumeRequest:${op}:credits`);
		return {
			allowed: true,
			source: "credits",
			units,
			multiplier,
			repTier,
			remaining: { creditsCents: user.creditsCents },
		};
	}

	return {
		allowed: false,
		reason: `Quota exhausted (${used}/${limit}) and insufficient credits${
			multiplier > 1
				? ` — ${repTier} surcharge (${multiplier}×) requires ${units} units`
				: ""
		}`,
		upgradeRequired: true,
	};
}

export function consumeInferenceCredits(
	apiKey: string,
	costCents: number,
): ConsumeResult {
	refreshFromDisk();
	const user = db.get(apiKey);
	if (!user)
		return {
			allowed: false,
			reason: "Unknown API key",
			upgradeRequired: false,
		};
	if (user.creditsCents >= costCents) {
		user.creditsCents -= costCents;
		persistBestEffort("consumeInferenceCredits");
		return {
			allowed: true,
			source: "credits",
			units: 1,
			multiplier: 1,
			repTier: "inference",
			remaining: { creditsCents: user.creditsCents },
		};
	}
	const plan = PLANS[user.plan];
	if (plan.monthlyPrice === null || user.plan === "enterprise") {
		return {
			allowed: true,
			source: "subscription",
			units: 1,
			multiplier: 1,
			repTier: "inference",
			remaining: { reads: Infinity, writes: Infinity },
		};
	}
	return {
		allowed: false,
		reason: `Insufficient credits for inference ($${(costCents / 100).toFixed(4)} required, $${(user.creditsCents / 100).toFixed(2)} available)`,
		upgradeRequired: true,
	};
}
