/**
 * ERC-8004 agent mapping store — Redis-primary, JSON-file fallback.
 *
 * Maps internal numeric agentId (FNV-1a hash) → ERC-8004 on-chain agent id
 * (decimal string).
 *
 * Problem with the previous implementation: the mapping was stored exclusively
 * in a per-instance JSON file.  In a multi-instance deployment each instance
 * maintained its own copy; a mapping written on instance A was invisible to
 * instance B, causing on-chain reputation reads/writes to target the wrong
 * (or no) token id.
 *
 * Fix: write to Redis first (TTL = 90 days; long enough to be effectively
 * permanent for any live deployment) and use the JSON file only as a
 * last-resort fallback when Redis is unavailable.  On every successful Redis
 * read the file is kept warm; on every file read a best-effort Redis write is
 * attempted so the entry propagates back as soon as Redis recovers.
 */

import {
	fileMtimeMs,
	readJsonFile,
	tryPersist,
	withFileLock,
	writeJsonFileAtomic,
} from "./file-store.js";
import { redisGet, redisSet } from "./redis-cache.js";
import { resolvePortableIdentity } from "./reputation-authority.js";

const DB_FILE =
	process.env.ERC8004_AGENT_MAPPING_FILE ?? "./data/erc8004-agent-mapping.json";
const REDIS_TTL = 90 * 24 * 60 * 60 * 1000; // 90 days in ms
const REDIS_KEY = (id: number) => `erc8004-map:${id}`;

type MappingEntry = { id: string; updatedAt: number };
type Row = { byInternalAgentId: Record<string, string | MappingEntry> };

async function verifiedMapping(
	internalAgentId: number,
	entry: MappingEntry | null,
): Promise<MappingEntry | null> {
	if (!entry?.id) return null;
	try {
		const binding = await resolvePortableIdentity({
			namespace: "erc8004",
			identifier: entry.id,
		});
		return binding?.canonicalAgentId === internalAgentId ? entry : null;
	} catch {
		// PostgreSQL identity authority is mandatory for portable mappings. A
		// stale Redis/file entry is never accepted when authority is unavailable.
		return null;
	}
}

// ─── File-cache layer (unchanged logic from original) ─────────────────────────

let fileCache: Map<string, MappingEntry> = new Map();
let lastMtime = 0;

function normalizeEntry(raw: unknown): MappingEntry | null {
	if (raw === null || raw === undefined) return null;
	if (typeof raw === "string") {
		const id = raw.trim();
		return id ? { id, updatedAt: 0 } : null;
	}
	if (typeof raw === "object" && raw !== null && "id" in raw) {
		const o = raw as { id?: unknown; updatedAt?: unknown };
		const id = String(o.id ?? "").trim();
		if (!id) return null;
		const updatedAt =
			typeof o.updatedAt === "number" && Number.isFinite(o.updatedAt)
				? o.updatedAt
				: 0;
		return { id, updatedAt };
	}
	return null;
}

function rowToCache(row: Row): Map<string, MappingEntry> {
	const m = new Map<string, MappingEntry>();
	for (const [k, v] of Object.entries(row.byInternalAgentId ?? {})) {
		const e = normalizeEntry(v);
		if (e) m.set(k, e);
	}
	return m;
}

function cacheToRow(c: Map<string, MappingEntry>): Row {
	const byInternalAgentId: Record<string, MappingEntry> = {};
	for (const [k, v] of c) byInternalAgentId[k] = { ...v };
	return { byInternalAgentId };
}

function mergeEntries(a: MappingEntry, b: MappingEntry): MappingEntry {
	if (a.updatedAt > b.updatedAt) return a;
	if (b.updatedAt > a.updatedAt) return b;
	return a.id === b.id ? a : b;
}

function refreshFile(force = false): void {
	const mtime = fileMtimeMs(DB_FILE);
	if (!force && mtime <= lastMtime) return;
	const row = readJsonFile<Row>(DB_FILE, { byInternalAgentId: {} });
	fileCache = rowToCache(row);
	lastMtime = mtime;
}

async function persistFile(): Promise<void> {
	await withFileLock(DB_FILE, () => {
		const onDisk = readJsonFile<Row>(DB_FILE, { byInternalAgentId: {} });
		const diskMap = rowToCache(onDisk);
		const merged = new Map<string, MappingEntry>(diskMap);
		for (const [k, v] of fileCache) {
			const existing = merged.get(k);
			merged.set(k, existing ? mergeEntries(existing, v) : v);
		}
		writeJsonFileAtomic(DB_FILE, cacheToRow(merged));
		fileCache = merged;
		lastMtime = fileMtimeMs(DB_FILE);
	});
}

refreshFile(true);

// ─── Redis helpers ────────────────────────────────────────────────────────────

async function redisPut(
	internalAgentId: number,
	entry: MappingEntry,
): Promise<void> {
	await redisSet(REDIS_KEY(internalAgentId), entry, REDIS_TTL);
}

async function redisLookup(
	internalAgentId: number,
): Promise<MappingEntry | null> {
	return redisGet<MappingEntry>(REDIS_KEY(internalAgentId)).catch(() => null);
}

// ─── Public API ───────────────────────────────────────────────────────────────

/**
 * Map internal numeric agentId → ERC-8004 on-chain agent id.
 *
 * Resolution order:
 *   1. Redis (authoritative; shared across all instances)
 *   2. JSON file (fallback when Redis is unavailable)
 *
 * When the entry is found in the file but not Redis, a best-effort write
 * propagates it to Redis so subsequent cross-instance lookups succeed.
 */
export async function getMappedErc8004AgentId(
	internalAgentId: number,
): Promise<bigint | null> {
	// 1. Redis
	const fromRedis = await verifiedMapping(
		internalAgentId,
		await redisLookup(internalAgentId),
	);
	if (fromRedis?.id) {
		try {
			return BigInt(fromRedis.id);
		} catch {
			return null;
		}
	}

	// 2. JSON file fallback
	refreshFile();
	const fromFile = await verifiedMapping(
		internalAgentId,
		fileCache.get(String(internalAgentId)) ?? null,
	);
	if (!fromFile?.id) return null;

	// Best-effort: propagate file entry back to Redis for cross-instance visibility
	redisPut(internalAgentId, fromFile).catch(() => {});

	try {
		return BigInt(fromFile.id);
	} catch {
		return null;
	}
}

/**
 * Write a mapping entry.  Writes to Redis first (shared) then persists to the
 * JSON file for durability if Redis is unavailable.
 */
export async function setMappedErc8004AgentId(
	internalAgentId: number,
	erc8004AgentId: bigint,
): Promise<void> {
	const entry: MappingEntry = {
		id: erc8004AgentId.toString(),
		updatedAt: Date.now(),
	};
	if (!(await verifiedMapping(internalAgentId, entry)))
		throw new Error(
			"ERC-8004 mapping requires an active provider-verified portable identity binding for this canonical agent",
		);

	// 1. Redis (primary — cross-instance)
	await redisPut(internalAgentId, entry).catch(() => {});

	// 2. JSON file (durability fallback)
	refreshFile();
	fileCache.set(String(internalAgentId), entry);
	tryPersist(persistFile, "erc8004-mapping");
}

export async function getMappingSnapshot(
	internalAgentId: number,
): Promise<{ erc8004AgentId: string | null }> {
	const verified = await getMappedErc8004AgentId(internalAgentId);
	return { erc8004AgentId: verified?.toString() ?? null };
}
