/**
 * crawler-shield.ts -- Passive bot/crawler detection for API security proxy.
 *
 * Detects abusive crawlers, scrapers, and automated tools hitting the API
 * through a combination of static signal analysis (User-Agent, headers) and
 * accumulated behavioral profiling (cadence, burst patterns, sequential crawl).
 *
 * Architecture:
 *   - classifyRequestor()         -- stateless signal scoring + optional profile merge
 *   - recordRequestFingerprint()  -- per-caller ring buffer with LRU eviction
 *   - getCrawlerScore()           -- retrieve accumulated behavioral profile
 *
 * Storage: in-memory Map with LRU eviction (max 5 000 callers, 100 requests each).
 * Zero external dependencies (no imports beyond node builtins).
 *
 * Overhead target: < 0.3 ms per classifyRequestor() call.
 */

// ─── Types ───────────────────────────────────────────────────────────────────

export type BotCategory =
	| "human"
	| "benign-bot"
	| "suspicious-bot"
	| "malicious-bot"
	| "unknown";

export type RequestSignals = {
	userAgent: string;
	acceptHeader: string;
	acceptLanguage: string;
	acceptEncoding: string;
	ip: string;
	method: string;
	path: string;
	/** Whether a Referer header was present */
	hasReferer: boolean;
	/** Whether a Cookie header was present */
	hasCookie: boolean;
	/** Value of the Connection header (keep-alive / close / empty string if missing) */
	connectionHeader: string;
	/** Ordered list of HTTP header names as received from the client */
	headerOrder: string[];
	contentType?: string;
};

export type RequestFingerprint = {
	ip: string;
	callerId: string;
	timestamp: number;
	/** Depth of the URL path segments (/a/b/c = 3) */
	pathDepth: number;
	/** Time in ms the client took to consume the response */
	responseTimeMs: number;
	bodySize: number;
};

export type CrawlerProfile = {
	callerId: string;
	requestCount: number;
	distinctPaths: number;
	avgIntervalMs: number;
	stdDevIntervalMs: number;
	/** True when std-dev of inter-request interval < 50 ms (machine cadence) */
	perfectCadence: boolean;
	/** True when paths are being hit in alphabetical / sequential order */
	sequentialCrawl: boolean;
	/** True when every request carries identical header fingerprints */
	noVariation: boolean;
	/** Number of burst windows (>10 requests within 5 seconds) */
	burstPatterns: number;
	/** Composite score 0-100, higher = more bot-like */
	score: number;
	category: BotCategory;
};

export type CrawlerVerdict = {
	category: BotCategory;
	/** Confidence in the classification (0.0 - 1.0) */
	confidence: number;
	/** Composite score 0-100, higher = more bot-like */
	score: number;
	/** Human-readable descriptions of which signals fired */
	signals: string[];
	action: "allow" | "challenge" | "throttle" | "block";
};

// ─── Constants ───────────────────────────────────────────────────────────────

const MAX_CALLERS = 5_000;
const MAX_REQUESTS_PER_CALLER = 100;
const BURST_WINDOW_MS = 5_000;
const BURST_THRESHOLD = 10;
const PERFECT_CADENCE_THRESHOLD_MS = 50;

// ─── Known Bot User-Agent Patterns ───────────────────────────────────────────

/** CLI / library user-agents that are unambiguously automated */
const KNOWN_BOT_UA_PATTERNS: readonly RegExp[] = [
	/\bcurl\b/i,
	/\bwget\b/i,
	/\bpython-requests\b/i,
	/\bpython-httpx\b/i,
	/\bhttpx\b/i,
	/\bgo-http-client\b/i,
	/\bnode-fetch\b/i,
	/\baxios\b/i,
	/\bscrapy\b/i,
	/\baiohttp\b/i,
	/\bhttp\.rb\b/i,
	/\blibwww-perl\b/i,
	/\bJava\//i,
	/\bokhttp\b/i,
	/\bundici\b/i,
	/\bgot\//i,
	/\bpostman/i,
	/\binsomnia\b/i,
] as const;

/** Headless browser / automation framework signatures */
const HEADLESS_UA_PATTERNS: readonly RegExp[] = [
	/HeadlessChrome/i,
	/PhantomJS/i,
	/\bSelenium\b/i,
	/\bPuppeteer\b/i,
	/\bPlaywright\b/i,
	/\bCypress\b/i,
] as const;

/**
 * Benign crawlers that should be allowed through.
 * NOTE: in production these should be validated via reverse DNS to prevent spoofing.
 */
const BENIGN_BOT_PATTERNS: readonly RegExp[] = [
	/Googlebot/i,
	/Bingbot/i,
	/Slurp/i, // Yahoo
	/DuckDuckBot/i,
	/Baiduspider/i,
	/YandexBot/i,
	/GPTBot/i,
	/ClaudeBot/i,
	/Applebot/i,
	/facebookexternalhit/i,
	/Twitterbot/i,
	/LinkedInBot/i,
] as const;

/** Browser UAs typically contain one of these engine tokens */
const BROWSER_UA_PATTERNS: readonly RegExp[] = [
	/Mozilla\//i,
	/Chrome\//i,
	/Safari\//i,
	/Firefox\//i,
	/Edg\//i,
	/Opera\//i,
] as const;

/**
 * Canonical header order for major browsers.
 * Real browsers send headers in a predictable order; most HTTP libraries do not.
 * We check if at least the first few canonical headers appear in the right relative order.
 */
const BROWSER_HEADER_ORDER_PREFIX: readonly string[] = [
	"host",
	"connection",
	"cache-control",
	"sec-ch-ua",
	"accept",
	"user-agent",
] as const;

// ─── In-Memory Storage ───────────────────────────────────────────────────────

/**
 * Ring buffer holding the last N request fingerprints for a single caller.
 * Fixed-size array with a write cursor avoids allocation churn.
 */
type CallerRingBuffer = {
	entries: (RequestFingerprint | null)[];
	cursor: number;
	totalCount: number;
	/** Tracks distinct paths seen (set of path-depth values as a proxy) */
	pathSet: Set<number>;
	/** Last access timestamp for LRU eviction */
	lastAccessMs: number;
};

const callerStore = new Map<string, CallerRingBuffer>();

/** LRU insertion-order tracking — Map iteration order is insertion order in ES2015+ */
function touchCaller(callerId: string, buf: CallerRingBuffer): void {
	buf.lastAccessMs = Date.now();
	// Move to end of iteration order for LRU
	callerStore.delete(callerId);
	callerStore.set(callerId, buf);
}

/** Evict the oldest callers when the store exceeds MAX_CALLERS */
function evictIfNeeded(): void {
	if (callerStore.size <= MAX_CALLERS) return;
	const excess = callerStore.size - MAX_CALLERS;
	let removed = 0;
	for (const key of Array.from(callerStore.keys())) {
		if (removed >= excess) break;
		callerStore.delete(key);
		removed++;
	}
}

// ─── Utility Helpers ─────────────────────────────────────────────────────────

/** Compute mean of a number array. Returns 0 for empty input. */
function mean(values: number[]): number {
	if (values.length === 0) return 0;
	let sum = 0;
	for (const value of values) {
		sum += value;
	}
	return sum / values.length;
}

/** Compute population standard deviation. Returns 0 for fewer than 2 values. */
function stdDev(values: number[]): number {
	if (values.length < 2) return 0;
	const avg = mean(values);
	let sumSq = 0;
	for (const value of values) {
		const d = value - avg;
		sumSq += d * d;
	}
	return Math.sqrt(sumSq / values.length);
}

/** Check whether a string matches any pattern in a list */
function matchesAny(value: string, patterns: readonly RegExp[]): boolean {
	for (const p of patterns) {
		if (p.test(value)) return true;
	}
	return false;
}

/**
 * Check if array `actual` preserves the relative order of elements in `expected`.
 * Returns true if the order is consistent (items that appear do so in the right sequence).
 */
function hasConsistentOrder(
	actual: string[],
	expected: readonly string[],
): boolean {
	let expectIdx = 0;
	for (const header of actual) {
		const lower = header.toLowerCase();
		if (expectIdx < expected.length && lower === expected[expectIdx]) {
			expectIdx++;
		}
	}
	// If we matched at least 3 of the canonical headers in order, consider it consistent
	return expectIdx >= 3;
}

/**
 * Detect whether paths in a sequence are being crawled in approximate alphabetical
 * or monotonically increasing depth order. Uses Kendall-like adjacent-pair test
 * on the last N path depths.
 */
function detectSequentialCrawl(
	entries: (RequestFingerprint | null)[],
): boolean {
	const depths: number[] = [];
	for (const e of entries) {
		if (e !== null) depths.push(e.pathDepth);
	}
	if (depths.length < 5) return false;

	let orderedPairs = 0;
	const total = depths.length - 1;
	for (let i = 0; i < total; i++) {
		const current = depths[i];
		const next = depths[i + 1];
		if (current !== undefined && next !== undefined && current <= next) {
			orderedPairs++;
		}
	}
	// If > 85% of adjacent pairs are non-decreasing, flag as sequential
	return orderedPairs / total > 0.85;
}

/**
 * Count burst windows: sliding 5-second windows containing more than
 * BURST_THRESHOLD requests.
 */
function countBursts(entries: (RequestFingerprint | null)[]): number {
	const timestamps: number[] = [];
	for (const e of entries) {
		if (e !== null) timestamps.push(e.timestamp);
	}
	if (timestamps.length < BURST_THRESHOLD) return 0;

	timestamps.sort((a, b) => a - b);

	let burstCount = 0;
	let windowStart = 0;

	for (let windowEnd = 0; windowEnd < timestamps.length; windowEnd++) {
		// Slide the start forward until within the window
		while (
			timestamps[windowEnd] !== undefined &&
			timestamps[windowStart] !== undefined &&
			timestamps[windowEnd] - timestamps[windowStart] > BURST_WINDOW_MS
		) {
			windowStart++;
		}
		const windowSize = windowEnd - windowStart + 1;
		if (windowSize > BURST_THRESHOLD) {
			burstCount++;
			// Skip ahead so we don't double-count the same burst
			windowStart = windowEnd + 1;
		}
	}
	return burstCount;
}

// ─── Core API ────────────────────────────────────────────────────────────────

/**
 * Record a request fingerprint for a given caller.
 *
 * Stores up to MAX_REQUESTS_PER_CALLER entries in a ring buffer.
 * Callers beyond MAX_CALLERS are subject to LRU eviction.
 *
 * @param callerId  Unique caller identifier (API key hash, IP, etc.)
 * @param fp        The request fingerprint to record
 */
export function recordRequestFingerprint(
	callerId: string,
	fp: RequestFingerprint,
): void {
	let buf = callerStore.get(callerId);

	if (!buf) {
		evictIfNeeded();
		buf = {
			entries: new Array<RequestFingerprint | null>(
				MAX_REQUESTS_PER_CALLER,
			).fill(null),
			cursor: 0,
			totalCount: 0,
			pathSet: new Set<number>(),
			lastAccessMs: Date.now(),
		};
		callerStore.set(callerId, buf);
	}

	buf.entries[buf.cursor] = fp;
	buf.cursor = (buf.cursor + 1) % MAX_REQUESTS_PER_CALLER;
	buf.totalCount++;
	buf.pathSet.add(fp.pathDepth);
	touchCaller(callerId, buf);
}

/**
 * Retrieve the accumulated crawler profile for a caller.
 *
 * Computes behavioral statistics from the ring buffer. Returns null
 * if no data has been recorded for the given caller.
 *
 * @param callerId  Unique caller identifier
 * @returns         Computed profile or null if caller is unknown
 */
export function getCrawlerScore(callerId: string): CrawlerProfile | null {
	const buf = callerStore.get(callerId);
	if (!buf) return null;

	touchCaller(callerId, buf);

	// Collect non-null entries in chronological order
	const entries: RequestFingerprint[] = [];
	for (const e of buf.entries) {
		if (e !== null) entries.push(e);
	}
	if (entries.length === 0) return null;

	entries.sort((a, b) => a.timestamp - b.timestamp);

	// Compute inter-request intervals
	const intervals: number[] = [];
	for (let i = 1; i < entries.length; i++) {
		const current = entries[i];
		const previous = entries[i - 1];
		if (current && previous)
			intervals.push(current.timestamp - previous.timestamp);
	}

	const avgInterval = mean(intervals);
	const stdDevInterval = stdDev(intervals);
	const isPerfectCadence =
		intervals.length >= 3 && stdDevInterval < PERFECT_CADENCE_THRESHOLD_MS;
	const isSequential = detectSequentialCrawl(buf.entries);
	const bursts = countBursts(buf.entries);

	// Distinct paths approximation via path depth set size
	const distinctPaths = buf.pathSet.size;

	// Compute behavioral score (0-50 range, profile portion only)
	let score = 0;
	if (isPerfectCadence) score += 20;
	if (isSequential) score += 15;
	score += Math.min(bursts * 10, 30);
	if (entries.length > 1 && distinctPaths / entries.length > 0.9) score += 10;
	if (avgInterval > 0 && avgInterval < 200) score += 15;

	// Cap at 100
	score = Math.min(score, 100);

	const category = scoreToCategory(score);

	return {
		callerId,
		requestCount: buf.totalCount,
		distinctPaths,
		avgIntervalMs: Math.round(avgInterval),
		stdDevIntervalMs: Math.round(stdDevInterval),
		perfectCadence: isPerfectCadence,
		sequentialCrawl: isSequential,
		noVariation: false, // Requires header tracking not stored in fingerprints
		burstPatterns: bursts,
		score,
		category,
	};
}

/**
 * Classify a requestor based on static request signals and optional behavioral profile.
 *
 * Scoring breakdown:
 *   - User-Agent analysis:      0-25 points
 *   - Header anomalies:         0-25 points
 *   - Behavioral profile:       0-50 points (when profile data exists)
 *
 * @param signals  Static signals extracted from the current request
 * @returns        Classification verdict with score, category, confidence, and recommended action
 */
export function classifyRequestor(signals: RequestSignals): CrawlerVerdict {
	const fired: string[] = [];
	let score = 0;

	// ── Benign Bot Whitelist ─────────────────────────────────────────────
	if (matchesAny(signals.userAgent, BENIGN_BOT_PATTERNS)) {
		// TODO: Validate via reverse DNS lookup before trusting the UA claim.
		// Without rDNS verification, an attacker can spoof Googlebot/GPTBot UA strings.
		// Implement: resolve IP -> hostname -> re-resolve hostname -> compare IP.
		return {
			category: "benign-bot",
			confidence: 0.7, // Lower confidence without rDNS validation
			score: 5,
			signals: ["benign-bot-ua-match (unverified)"],
			action: "allow",
		};
	}

	// ── User-Agent Analysis (0-25 points) ────────────────────────────────

	if (signals.userAgent.length === 0) {
		score += 15;
		fired.push("missing-user-agent (+15)");
	} else if (matchesAny(signals.userAgent, HEADLESS_UA_PATTERNS)) {
		score += 25;
		fired.push("headless-browser-ua (+25)");
	} else if (matchesAny(signals.userAgent, KNOWN_BOT_UA_PATTERNS)) {
		score += 20;
		fired.push("known-bot-ua (+20)");
	} else if (signals.userAgent.length < 15) {
		score += 10;
		fired.push("short-user-agent (+10)");
	}

	const claimsBrowser = matchesAny(signals.userAgent, BROWSER_UA_PATTERNS);

	if (claimsBrowser && signals.acceptLanguage.length === 0) {
		score += 10;
		fired.push("browser-ua-missing-accept-language (+10)");
	}

	// Cap UA section at 25
	const uaScore = Math.min(score, 25);
	score = uaScore;

	// ── Header Anomalies (0-25 points) ───────────────────────────────────

	let headerScore = 0;

	if (signals.acceptHeader.length === 0) {
		headerScore += 8;
		fired.push("missing-accept-header (+8)");
	}

	if (claimsBrowser && signals.acceptLanguage.length === 0) {
		// Already scored above in UA section; only add to header section if
		// the UA section didn't fire this signal (i.e., UA was not a browser claim).
		// Since we already handled it, skip double-counting.
	} else if (!claimsBrowser && signals.acceptLanguage.length === 0) {
		// Non-browser UA missing Accept-Language is mildly suspicious but less so
		// Intentionally not scored here — it is expected for API clients.
	}

	if (signals.acceptEncoding.length === 0) {
		headerScore += 5;
		fired.push("missing-accept-encoding (+5)");
	}

	if (signals.connectionHeader.toLowerCase() === "close") {
		headerScore += 5;
		fired.push("connection-close (+5)");
	}

	if (
		signals.headerOrder.length > 0 &&
		!hasConsistentOrder(signals.headerOrder, BROWSER_HEADER_ORDER_PREFIX)
	) {
		if (claimsBrowser) {
			headerScore += 8;
			fired.push("header-order-anomaly (+8)");
		}
	}

	// Cap header section at 25
	headerScore = Math.min(headerScore, 25);
	score += headerScore;

	// ── Behavioral Profile Signals (0-50 points) ─────────────────────────

	const profile = getCrawlerScore(signals.ip);
	if (profile !== null && profile.requestCount >= 3) {
		let behaviorScore = 0;

		if (profile.perfectCadence) {
			behaviorScore += 20;
			fired.push("perfect-cadence (+20)");
		}

		if (profile.sequentialCrawl) {
			behaviorScore += 15;
			fired.push("sequential-crawl (+15)");
		}

		if (profile.burstPatterns > 0) {
			const burstPoints = Math.min(profile.burstPatterns * 10, 30);
			behaviorScore += burstPoints;
			fired.push(`burst-patterns x${profile.burstPatterns} (+${burstPoints})`);
		}

		if (
			profile.requestCount > 1 &&
			profile.distinctPaths / profile.requestCount > 0.9
		) {
			behaviorScore += 10;
			fired.push("high-path-coverage (+10)");
		}

		if (profile.avgIntervalMs > 0 && profile.avgIntervalMs < 200) {
			behaviorScore += 15;
			fired.push("sub-200ms-interval (+15)");
		}

		// Cap behavioral section at 50
		behaviorScore = Math.min(behaviorScore, 50);
		score += behaviorScore;
	}

	// ── Final Scoring ────────────────────────────────────────────────────

	score = Math.min(score, 100);

	const category = scoreToCategory(score);
	const action = scoreToAction(score);
	const confidence = scoreToConfidence(score, fired.length);

	return { category, confidence, score, signals: fired, action };
}

// ─── Scoring Helpers ─────────────────────────────────────────────────────────

/**
 * Map a composite score to a bot category.
 *
 *   0-20  human
 *  21-40  unknown
 *  41-80  suspicious-bot
 *  81-100 malicious-bot
 */
function scoreToCategory(score: number): BotCategory {
	if (score <= 20) return "human";
	if (score <= 40) return "unknown";
	if (score <= 80) return "suspicious-bot";
	return "malicious-bot";
}

/**
 * Map a composite score to an enforcement action.
 *
 *   0-20  allow
 *  21-40  allow
 *  41-60  challenge
 *  61-80  throttle
 *  81-100 block
 */
function scoreToAction(score: number): CrawlerVerdict["action"] {
	if (score <= 40) return "allow";
	if (score <= 60) return "challenge";
	if (score <= 80) return "throttle";
	return "block";
}

/**
 * Derive a confidence value from score magnitude and signal count.
 * More signals and more extreme scores yield higher confidence.
 */
function scoreToConfidence(score: number, signalCount: number): number {
	// Base confidence from how far from the decision boundary (50) the score is
	const distanceFromCenter = Math.abs(score - 50) / 50;
	// Signal count bonus: each signal adds marginal confidence
	const signalBonus = Math.min(signalCount * 0.05, 0.25);
	return Math.min(distanceFromCenter + signalBonus + 0.3, 1.0);
}

// ─── Testing / Diagnostics ───────────────────────────────────────────────────

/** Reset the in-memory caller store. Intended for tests and hot-reload scenarios. */
export function _resetStore(): void {
	callerStore.clear();
}

/** Current number of tracked callers. Useful for diagnostics dashboards. */
export function _storeSize(): number {
	return callerStore.size;
}
