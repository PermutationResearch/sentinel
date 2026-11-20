/**
 * Entity reputation store — domain / IP / package trust scores.
 *
 * Agents may interact with external entities (call domains, originate from IPs,
 * depend on packages).  Knowing that an entity has a poor reputation adds a
 * second signal beyond the agent's own history and enables cross-agent blocking
 * when a single bad domain or package is observed across many tenants.
 *
 * Storage: Redis-primary (TTL-backed), JSON-file fallback (same pattern as the
 * agent reputation store).  Scores use the same exponential-decay model as agent
 * scores so they age out without manual cleanup.
 *
 * Entity types: 'domain' | 'ip' | 'package'
 * Key format:   entity:{type}:{normalised-value}
 *
 * Score semantics: identical to agent scores.
 *   ≥ 20   trusted
 *   0–20   questionable
 *   −20–0  risky
 *   −50–−20 flagged
 *   < −50  trap-flagged / blocked
 */

import {
	fileMtimeMs,
	readJsonFile,
	withFileLock,
	writeJsonFileAtomic,
} from "./file-store.js";
import { redisDel, redisGet, redisSet } from "./redis-cache.js";

export type EntityType = "domain" | "ip" | "package";

export interface EntityScore {
	type: EntityType;
	value: string; // normalised value (lowercase domain/IP, semver package@version)
	score: number; // combined reputation score
	count: number; // total feedback events
	firstSeenAt: number; // epoch ms
	lastSeenAt: number; // epoch ms
	tags: string[]; // e.g. ['malware', 'phishing', 'typosquat']
	updatedAt: number; // epoch ms of last write
}

export interface EntityFeedbackEvent {
	type: EntityType;
	value: string;
	delta: number;
	reason: string;
	sourceId?: string; // agentId or clientId that triggered the signal
}

// ─── Normalisation ────────────────────────────────────────────────────────────

export function normaliseEntity(type: EntityType, raw: string): string {
	switch (type) {
		case "domain":
			// Strip protocol, www prefix, trailing slash, and lowercase
			return raw
				.toLowerCase()
				.replace(/^https?:\/\//, "")
				.replace(/^www\./, "")
				.split("/")[0]
				.split("?")[0];
		case "ip":
			return raw.trim().toLowerCase();
		case "package":
			// npm/pypi: lowercase; keep @scope and @version if present
			return raw.trim().toLowerCase();
		default:
			return raw.trim().toLowerCase();
	}
}

// ─── Storage key helpers ──────────────────────────────────────────────────────

const ENTITY_KEY = (type: EntityType, value: string) =>
	`entity:${type}:${value}`;
const ENTITY_TTL_MS = 30 * 24 * 60 * 60 * 1000; // 30 days
const DB_FILE =
	process.env.ENTITY_REP_DB_FILE ?? "./data/entity-reputation.json";

type EntityDb = Record<string, EntityScore>;

let db: EntityDb = {};
let lastMtime = 0;
const mutationLocks = new Map<string, Promise<void>>();

function refresh(force = false): void {
	const mtime = fileMtimeMs(DB_FILE);
	if (!force && mtime <= lastMtime) return;
	db = readJsonFile<EntityDb>(DB_FILE, {});
	lastMtime = mtime;
}

async function persist(): Promise<void> {
	await withFileLock(DB_FILE, () => {
		const onDisk = readJsonFile<EntityDb>(DB_FILE, {});
		const merged = { ...onDisk, ...db };
		writeJsonFileAtomic(DB_FILE, merged);
		db = merged;
		lastMtime = fileMtimeMs(DB_FILE);
	});
}

async function withEntityMutation<T>(
	key: string,
	fn: () => Promise<T>,
): Promise<T> {
	const prev = mutationLocks.get(key) ?? Promise.resolve();
	let release!: () => void;
	const next = new Promise<void>((resolve) => {
		release = resolve;
	});
	const chained = prev.then(
		() => next,
		() => next,
	);
	mutationLocks.set(key, chained);
	await prev.catch(() => {});
	try {
		return await fn();
	} finally {
		release();
		if (mutationLocks.get(key) === chained) mutationLocks.delete(key);
	}
}

refresh(true);

// ─── Public API ───────────────────────────────────────────────────────────────

/**
 * Retrieve the current reputation score for an entity.
 * Returns null when the entity has never been seen.
 */
export async function getEntityScore(
	type: EntityType,
	rawValue: string,
): Promise<EntityScore | null> {
	const value = normaliseEntity(type, rawValue);
	const key = ENTITY_KEY(type, value);

	// Redis first
	const cached = await redisGet<EntityScore>(key).catch(() => null);
	if (cached) return cached;

	// File fallback
	refresh();
	const record = db[key];
	if (!record) return null;

	// Warm Redis cache from file
	await redisSet(key, record, ENTITY_TTL_MS).catch(() => {});
	return record;
}

/**
 * Apply a delta to an entity's reputation score.
 * Creates the entity record on first observation.
 */
export async function writeEntityFeedback(
	event: EntityFeedbackEvent,
): Promise<EntityScore> {
	const value = normaliseEntity(event.type, event.value);
	const key = ENTITY_KEY(event.type, value);
	return withEntityMutation(key, async () => {
		refresh(true);
		const existing = db[key] ?? (await getEntityScore(event.type, value));
		const now = Date.now();
		const updated: EntityScore = existing
			? {
					...existing,
					score: existing.score + event.delta,
					count: existing.count + 1,
					lastSeenAt: now,
					updatedAt: now,
				}
			: {
					type: event.type,
					value,
					score: event.delta,
					count: 1,
					firstSeenAt: now,
					lastSeenAt: now,
					tags: [],
					updatedAt: now,
				};

		// Clamp score to [-100, 100]
		updated.score = Math.max(-100, Math.min(100, updated.score));
		db[key] = updated;
		await persist();
		await redisSet(key, updated, ENTITY_TTL_MS).catch(() => {});
		return updated;
	});
}

/**
 * Add or remove tags from an entity record.
 */
export async function tagEntity(
	type: EntityType,
	rawValue: string,
	addTags: string[],
	removeTags: string[] = [],
): Promise<EntityScore> {
	const value = normaliseEntity(type, rawValue);
	const key = ENTITY_KEY(type, value);
	return withEntityMutation(key, async () => {
		refresh(true);
		const existing = db[key] ?? (await getEntityScore(type, value));
		const now = Date.now();
		const current = existing ?? {
			type,
			value,
			score: 0,
			count: 0,
			firstSeenAt: now,
			lastSeenAt: now,
			tags: [],
			updatedAt: now,
		};

		const tagSet = new Set(current.tags);
		for (const t of addTags) tagSet.add(t);
		for (const t of removeTags) tagSet.delete(t);

		const updated: EntityScore = {
			...current,
			tags: [...tagSet],
			updatedAt: now,
		};

		db[key] = updated;
		await persist();
		await redisSet(key, updated, ENTITY_TTL_MS).catch(() => {});
		return updated;
	});
}

/**
 * Delete an entity record entirely (admin use).
 */
export async function deleteEntityScore(
	type: EntityType,
	rawValue: string,
): Promise<void> {
	const value = normaliseEntity(type, rawValue);
	const key = ENTITY_KEY(type, value);
	await withEntityMutation(key, async () => {
		refresh(true);
		delete db[key];
		await persist();
		await redisDel(key).catch(() => {});
	});
}

/**
 * List entity scores, optionally filtered by type.
 * Returns in descending order of lastSeenAt.
 */
export function listEntityScores(
	type?: EntityType,
	limit = 200,
): EntityScore[] {
	refresh();
	const all = Object.values(db);
	const filtered = type ? all.filter((e) => e.type === type) : all;
	return filtered.sort((a, b) => b.lastSeenAt - a.lastSeenAt).slice(0, limit);
}

/**
 * Bulk inspect a list of entities and return their scores (or null for unseen ones).
 * Used by the proxy pipeline to check whether a request's target domain or
 * originating IP has a known-bad reputation before forwarding.
 */
export async function inspectEntities(
	entities: Array<{ type: EntityType; value: string }>,
): Promise<
	Array<{ type: EntityType; value: string; score: EntityScore | null }>
> {
	return Promise.all(
		entities.map(async ({ type, value }) => ({
			type,
			value,
			score: await getEntityScore(type, value),
		})),
	);
}

/**
 * Derive a risk summary from a list of entity scores.
 * Returns the worst-case score across all entities and a list of flagged entities.
 */
export function entityRiskSummary(scores: Array<EntityScore | null>): {
	worstScore: number | null;
	flaggedEntities: EntityScore[];
	blocked: boolean;
} {
	const present = scores.filter(Boolean) as EntityScore[];
	if (present.length === 0)
		return { worstScore: null, flaggedEntities: [], blocked: false };

	const worstScore = Math.min(...present.map((e) => e.score));
	const flaggedEntities = present.filter(
		(e) => e.score < -20 || e.tags.length > 0,
	);
	const blocked =
		worstScore < -50 || flaggedEntities.some((e) => e.tags.includes("blocked"));

	return { worstScore, flaggedEntities, blocked };
}
