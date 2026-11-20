/**
 * Attack-pattern fingerprinting via SimHash of character 3-grams.
 *
 * When a prompt injection is confirmed we store two Redis keys per prompt:
 *   injfp:{fullHash}     — exact match (catches identical / normalized variants)
 *   injfp:24:{top24bits} — fuzzy match (catches prompts differing only in ~8 bits)
 *
 * On every subsequent request we check both keys before running the full ML
 * scan.  A hit applies a −40 pre-emptive penalty to the effective score for
 * that request and short-circuits the scan when policy.blockOnInjection is set.
 *
 * Rotating API keys does NOT help attackers: the fingerprint is tied to the
 * attack template, not the identity.
 *
 * Cluster centroid (arXiv:2410.22284)
 * ────────────────────────────────────
 * Every confirmed injection updates a global SimHash centroid.  At inference
 * time we compute the Hamming similarity between the incoming prompt and the
 * centroid — high similarity flags semantic variants that slip past both exact
 * and fuzzy fingerprint matching.  This soft pre-filter is returned as
 * `clusterSimilarity` in [0, 1]; callers apply an additional −20 penalty when
 * the value exceeds CLUSTER_SIM_THRESHOLD.
 */

import { redisGet, redisSet } from "./redis-cache.js";

const FP_TTL_MS = 86_400_000; // 24 hours
const FP_PENALTY = -40;

// ── Cluster centroid ──────────────────────────────────────────────────────────
const CLUSTER_KEY = "injcluster:global";
const CLUSTER_TTL_MS = 30 * 24 * 60 * 60 * 1000; // 30 days rolling
const MIN_CLUSTER_OBS = 5; // need at least this many injections before using centroid

interface ClusterState {
	votes: number[]; // 32-element int array; positive = bit tends to 1, negative = bit tends to 0
	count: number;
}

export const CLUSTER_SIM_THRESHOLD = 0.75; // above this → soft semantic match
export const CLUSTER_SOFT_PENALTY = -20;

// ─── SimHash ──────────────────────────────────────────────────────────────────

function simHash32(text: string): number {
	const normalized = text.toLowerCase().replace(/\s+/g, " ").trim();
	const bits = new Int32Array(32).fill(0);

	for (let i = 0; i < normalized.length - 2; i++) {
		// FNV-1a hash of each character 3-gram
		let h = 0x811c9dc5;
		for (let j = 0; j < 3; j++) {
			h ^= normalized.charCodeAt(i + j);
			h = Math.imul(h, 0x01000193) >>> 0;
		}
		for (let b = 0; b < 32; b++) {
			bits[b] += (h >>> b) & 1 ? 1 : -1;
		}
	}

	let result = 0;
	for (let b = 0; b < 32; b++) {
		if (bits[b] > 0) result |= 1 << b;
	}
	return result >>> 0;
}

function hammingDistance(a: number, b: number): number {
	let x = (a ^ b) >>> 0;
	let n = 0;
	while (x) {
		n += x & 1;
		x >>>= 1;
	}
	return n;
}

function centroidHashFromVotes(votes: number[]): number {
	let h = 0;
	for (let b = 0; b < 32; b++) {
		if (votes[b] > 0) h |= 1 << b;
	}
	return h >>> 0;
}

// ─── Cluster centroid update ──────────────────────────────────────────────────

async function updateClusterCentroid(hash: number): Promise<void> {
	const existing = await redisGet<ClusterState>(CLUSTER_KEY);
	const votes = existing?.votes ?? (new Array(32).fill(0) as number[]);
	for (let b = 0; b < 32; b++) {
		votes[b] += (hash >>> b) & 1 ? 1 : -1;
	}
	await redisSet<ClusterState>(
		CLUSTER_KEY,
		{ votes, count: (existing?.count ?? 0) + 1 },
		CLUSTER_TTL_MS,
	);
}

// ─── Public API ───────────────────────────────────────────────────────────────

/**
 * Record the structural fingerprint of a confirmed-injection prompt.
 * Stores an exact-match key, a 24-bit fuzzy-match key, and updates the global
 * cluster centroid used for semantic similarity pre-filtering.
 */
export async function storeAttackFingerprint(
	prompt: string,
	agentId: number,
): Promise<void> {
	const hash = simHash32(prompt);
	const agentStr = String(agentId);
	await Promise.all([
		redisSet(`injfp:${hash.toString(16)}`, agentStr, FP_TTL_MS),
		redisSet(`injfp:24:${(hash >>> 8).toString(16)}`, agentStr, FP_TTL_MS),
		updateClusterCentroid(hash),
	]);
}

/**
 * Check whether this prompt matches a previously-seen attack pattern.
 *
 * Returns:
 *   hit              — exact or fuzzy fingerprint match → apply FP_PENALTY (−40)
 *   penalty          — FP_PENALTY when hit, 0 otherwise
 *   clusterSimilarity — [0,1] cosine-like Hamming similarity to the global
 *                       injection centroid; > CLUSTER_SIM_THRESHOLD warrants
 *                       an additional CLUSTER_SOFT_PENALTY (−20)
 */
export async function checkAttackFingerprint(
	prompt: string,
): Promise<{ hit: boolean; penalty: number; clusterSimilarity: number }> {
	const hash = simHash32(prompt);

	const [exact, fuzzy, cluster] = await Promise.all([
		redisGet<string>(`injfp:${hash.toString(16)}`),
		redisGet<string>(`injfp:24:${(hash >>> 8).toString(16)}`),
		redisGet<ClusterState>(CLUSTER_KEY),
	]);

	const hit = exact !== null || fuzzy !== null;

	let clusterSimilarity = 0;
	if (cluster && cluster.count >= MIN_CLUSTER_OBS) {
		const centroid = centroidHashFromVotes(cluster.votes);
		const dist = hammingDistance(hash, centroid);
		clusterSimilarity = 1 - dist / 32;
	}

	return { hit, penalty: hit ? FP_PENALTY : 0, clusterSimilarity };
}
