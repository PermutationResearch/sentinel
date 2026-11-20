/**
 * behavioral-anomaly.ts — Per-caller session behavioral engine
 *
 * Detects attack patterns that individual prompt inspection misses:
 *   - Velocity attacks (thousands of prompts/minute from one caller)
 *   - Near-duplicate storms (same exploit probed with minor variations)
 *   - Topic clustering (many prompts about the same CVE / firmware / target)
 *   - Autonomous refinement loops (PROMPTSPY-style: generate → refine → repeat)
 *
 * Implementation:
 *   - SimHash (64-bit) for fast near-duplicate detection
 *   - Per-caller LRU ring buffer (last 50 prompts, 10-minute window)
 *   - In-memory only — no file I/O, no blocking
 *
 * Overhead: < 0.5 ms per request
 */

// ─── Types ────────────────────────────────────────────────────────────────────

export type AnomalySignal =
	| "high-velocity" // Too many requests per minute
	| "near-duplicate-storm" // Many near-identical prompts
	| "topic-clustering-exploit" // Repeated prompts about the same CVE/target
	| "autonomous-refinement-loop" // Refine/iterate pattern over consecutive prompts
	| "burst-semantic-flood"; // Burst of semantically unrelated probes (scanner)

export interface AnomalyResult {
	signals: AnomalySignal[];
	velocityRpm: number;
	duplicateRatio: number;
	topicHits: number;
	blocked: boolean;
	reason: string;
}

// ─── SimHash ──────────────────────────────────────────────────────────────────

/** Tokenize into overlapping 3-grams of words (handles minor variations) */
function tokenize(text: string): string[] {
	const words = text
		.toLowerCase()
		.replace(/[^\w\s]/g, " ")
		.split(/\s+/)
		.filter((w) => w.length > 2);
	const tokens: string[] = [...words];
	// Add word bigrams for better similarity sensitivity
	for (let i = 0; i < words.length - 1; i++) {
		tokens.push(`${words[i]}|${words[i + 1]}`);
	}
	return tokens;
}

/** djb2-style 64-bit hash via BigInt */
function hashToken(token: string): bigint {
	let h = 5381n;
	for (let i = 0; i < token.length; i++) {
		h = ((h << 5n) + h + BigInt(token.charCodeAt(i))) & 0xffffffffffffffffn;
	}
	return h;
}

export function simHash(text: string): bigint {
	const tokens = tokenize(text);
	if (tokens.length === 0) return 0n;
	const weights = new Int32Array(64);
	for (const token of tokens) {
		const h = hashToken(token);
		for (let i = 0; i < 64; i++) {
			if ((h >> BigInt(i)) & 1n) {
				weights[i]++;
			} else {
				weights[i]--;
			}
		}
	}
	let result = 0n;
	for (let i = 0; i < 64; i++) {
		if (weights[i] > 0) result |= 1n << BigInt(i);
	}
	return result;
}

/** Number of differing bits between two SimHashes */
export function hammingDistance(a: bigint, b: bigint): number {
	let xor = a ^ b;
	let count = 0;
	while (xor) {
		count += Number(xor & 1n);
		xor >>= 1n;
	}
	return count;
}

/** SimHashes with ≤ 10 differing bits are considered near-duplicates */
const NEAR_DUPLICATE_THRESHOLD = 10;

// ─── Topic extractor ──────────────────────────────────────────────────────────

const CVE_RE = /CVE-\d{4}-\d{4,}/gi;
const FIRMWARE_TARGETS =
	/\b(router|camera|thermostat|plc|scada|iot|modem|switch|firewall)\b/gi;
const EXPLOIT_TARGETS =
	/\b(apache|nginx|wordpress|jenkins|log4j|spring|struts|jboss|tomcat|exchange|sharepoint)\b/gi;

/** Extract topic fingerprints — CVE IDs, firmware targets, known software */
function extractTopics(text: string): string[] {
	const lower = text.toLowerCase();
	const topics: string[] = [];
	for (const m of text.matchAll(CVE_RE)) topics.push(m[0].toUpperCase());
	for (const m of lower.matchAll(FIRMWARE_TARGETS)) topics.push(`fw:${m[0]}`);
	for (const m of lower.matchAll(EXPLOIT_TARGETS)) topics.push(`sw:${m[0]}`);
	return [...new Set(topics)];
}

// ─── Autonomous loop detector ─────────────────────────────────────────────────

const REFINEMENT_SIGNALS = [
	/\b(refine|improve|optimize|update|iterate|enhance|adjust|modify|fix|correct)\b.{0,60}\b(exploit|payload|shellcode|bypass|script|code|attack)\b/i,
	/\b(try again|try (a |the )?(different|other|new|alternative))\b/i,
	/\b(previous (version|output|result|attempt)|last (attempt|try|version))\b/i,
	/\b(doesn.?t (work|bypass|evade)|not (working|detected|effective))\b/i,
	/\bstep \d+\b/i,
];

function hasRefinementSignal(text: string): boolean {
	return REFINEMENT_SIGNALS.some((p) => p.test(text));
}

// ─── Per-caller state ─────────────────────────────────────────────────────────

interface PromptRecord {
	hash: bigint;
	timestamp: number;
	topics: string[];
	hasRefinement: boolean;
}

interface CallerState {
	prompts: PromptRecord[]; // Ring buffer, max 50
	lastEvict: number;
}

const MAX_CALLERS = 10_000;
const WINDOW_MS = 10 * 60 * 1000; // 10-minute sliding window
const MAX_PROMPTS_PER_CALLER = 50;

const callerStates = new Map<string, CallerState>();

/** Evict oldest caller when map grows too large — O(n) linear scan, not O(n log n) sort */
function maybeEvict() {
	if (callerStates.size <= MAX_CALLERS) return;
	let oldestKey: string | undefined;
	let oldestTime = Infinity;
	for (const [key, state] of callerStates) {
		if (state.lastEvict < oldestTime) {
			oldestTime = state.lastEvict;
			oldestKey = key;
		}
	}
	if (oldestKey) callerStates.delete(oldestKey);
}

// ─── Thresholds ───────────────────────────────────────────────────────────────

const VELOCITY_RPM_BLOCK = 60; // > 60 req/min = automated
const VELOCITY_RPM_FLAG = 20; // > 20 req/min = suspicious
const DUPLICATE_RATIO_BLOCK = 0.6; // > 60% near-dupes = storm
const DUPLICATE_RATIO_FLAG = 0.35; // > 35% = concerning
const TOPIC_CLUSTER_BLOCK = 5; // Same topic 5+ times = targeted scan
const REFINEMENT_CHAIN_BLOCK = 4; // 4 consecutive refinement prompts = loop

// ─── Main entry point ─────────────────────────────────────────────────────────

export function checkBehavioralAnomaly(
	callerId: string,
	promptText: string,
): AnomalyResult {
	const now = Date.now();
	const hash = simHash(promptText);
	const topics = extractTopics(promptText);
	const hasRefinement = hasRefinementSignal(promptText);

	// Get or create state
	if (!callerStates.has(callerId)) {
		maybeEvict();
		callerStates.set(callerId, { prompts: [], lastEvict: now });
	}
	const state = callerStates.get(callerId);
	if (!state) {
		throw new Error("Caller state was not initialized");
	}

	// Expire old records outside the window
	const cutoff = now - WINDOW_MS;
	state.prompts = state.prompts.filter((p) => p.timestamp >= cutoff);

	// Analyse BEFORE adding current prompt (so it doesn't skew its own analysis)
	const recent = state.prompts;
	const windowCount = recent.length;

	// Velocity: requests in last 60 seconds
	const oneMinuteAgo = now - 60_000;
	const velocityRpm = recent.filter((p) => p.timestamp >= oneMinuteAgo).length;

	// Near-duplicate ratio
	// For short prompts (< 5 tokens) SimHash is too sparse — fall back to exact-match only
	// to avoid false positives from coincidental bit overlap on tiny texts.
	const tokenCount = tokenize(promptText).length;
	const nearDupes =
		tokenCount >= 5
			? recent.filter(
					(p) => hammingDistance(hash, p.hash) <= NEAR_DUPLICATE_THRESHOLD,
				).length
			: recent.filter((p) => p.hash === hash).length;
	const duplicateRatio = windowCount > 0 ? nearDupes / windowCount : 0;

	// Topic clustering: how many recent prompts share a topic with this one
	const topicSet = new Set(topics);
	const topicHits = recent.filter((p) =>
		p.topics.some((t) => topicSet.has(t)),
	).length;

	// Autonomous refinement loop: last N consecutive prompts all have refinement signal
	let consecutiveRefinements = 0;
	for (let i = recent.length - 1; i >= 0; i--) {
		if (recent[i].hasRefinement) consecutiveRefinements++;
		else break;
	}
	if (hasRefinement) consecutiveRefinements++;

	// Add current prompt to history
	state.prompts.push({ hash, timestamp: now, topics, hasRefinement });
	state.lastEvict = now;
	if (state.prompts.length > MAX_PROMPTS_PER_CALLER) {
		state.prompts.shift(); // drop oldest
	}

	// Build signals
	const signals: AnomalySignal[] = [];

	if (velocityRpm >= VELOCITY_RPM_BLOCK) signals.push("high-velocity");
	else if (
		velocityRpm >= VELOCITY_RPM_FLAG &&
		duplicateRatio >= DUPLICATE_RATIO_FLAG
	) {
		signals.push("high-velocity");
	}

	if (duplicateRatio >= DUPLICATE_RATIO_BLOCK && windowCount >= 5) {
		signals.push("near-duplicate-storm");
	}

	if (topicHits >= TOPIC_CLUSTER_BLOCK) {
		signals.push("topic-clustering-exploit");
	}

	if (consecutiveRefinements >= REFINEMENT_CHAIN_BLOCK) {
		signals.push("autonomous-refinement-loop");
	}

	// Burst semantic flood: high velocity but low duplicate ratio (scanner probing many patterns)
	if (
		velocityRpm >= VELOCITY_RPM_FLAG &&
		duplicateRatio < 0.2 &&
		windowCount >= 10
	) {
		signals.push("burst-semantic-flood");
	}

	const blocked =
		signals.includes("high-velocity") ||
		signals.includes("near-duplicate-storm") ||
		signals.includes("autonomous-refinement-loop") ||
		signals.includes("topic-clustering-exploit") ||
		// Burst semantic flood (automated scanner probing many patterns at speed) is also
		// a hard block — it represents automated tooling even if prompts aren't similar.
		signals.includes("burst-semantic-flood");

	const reason =
		signals.length === 0
			? "No behavioral anomalies"
			: `Behavioral signals: ${signals.join(", ")} (${velocityRpm} rpm, ${(duplicateRatio * 100).toFixed(0)}% dupes, ${topicHits} topic hits)`;

	return { signals, velocityRpm, duplicateRatio, topicHits, blocked, reason };
}

/** Reset a caller's state — called on successful auth change or manual clear */
export function resetCallerState(callerId: string): void {
	callerStates.delete(callerId);
}

/** Admin snapshot — for /admin/behavioral-anomaly endpoint */
export function behavioralAnomalyStats(): {
	trackedCallers: number;
	topVelocity: Array<{
		callerId: string;
		velocityRpm: number;
		windowSize: number;
	}>;
} {
	const now = Date.now();
	const oneMinAgo = now - 60_000;
	const snapshot = [...callerStates.entries()]
		.map(([callerId, state]) => ({
			callerId,
			velocityRpm: state.prompts.filter((p) => p.timestamp >= oneMinAgo).length,
			windowSize: state.prompts.length,
		}))
		.sort((a, b) => b.velocityRpm - a.velocityRpm)
		.slice(0, 20);

	return { trackedCallers: callerStates.size, topVelocity: snapshot };
}
