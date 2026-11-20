/**
 * api-access-abuse.ts — API access pattern abuse detection.
 *
 * Detects misuse patterns in how API keys/tokens are consumed, distinct from
 * rate limiting.  Signals include token sharing (same key from many IPs),
 * credential rotation (many keys from one IP), geographic anomalies, scope
 * violations, enumeration attempts, replay attacks, and privilege escalation.
 *
 * Storage:
 *   - Fully in-memory — no Redis, no file I/O.
 *   - LRU eviction at 2 000 tracked API keys.
 *   - Ring buffers capped at 200 events per key, 500 request IDs.
 *   - Separate reverse map (IP → key set) for credential-rotation detection.
 *
 * Overhead: < 1 ms per event recording + analysis.
 */

// ─── Types ────────────────────────────────────────────────────────────────────

export type AccessAbuseSignal =
	| "token-sharing"
	| "credential-rotation"
	| "geographic-anomaly"
	| "scope-violation"
	| "off-hours-spike"
	| "enumeration-attempt"
	| "replay-attack"
	| "privilege-escalation";

export type AccessEvent = {
	apiKey: string;
	ip: string;
	endpoint: string;
	method: string;
	timestamp: number;
	requestId?: string;
	responseStatus?: number;
	countryCode?: string;
};

export type AccessProfile = {
	apiKeyHash: string;
	firstSeen: number;
	lastSeen: number;
	totalRequests: number;
	distinctIps: number;
	distinctEndpoints: number;
	distinctCountries: number;
	ipSet: Set<string>;
	endpointHits: Map<string, number>;
	hourlyDistribution: number[];
	recentRequestIds: Set<string>;
	signals: AccessAbuseSignal[];
	riskScore: number;
};

export type AccessAbuseResult = {
	signals: Array<{
		type: AccessAbuseSignal;
		confidence: number;
		detail: string;
	}>;
	riskScore: number;
	action: "allow" | "flag" | "challenge" | "revoke-recommend";
};

// ─── Constants ────────────────────────────────────────────────────────────────

const MAX_TRACKED_KEYS = 2_000;
const MAX_EVENTS_PER_KEY = 200;
const MAX_REQUEST_IDS = 500;
const MAX_IPS_PER_KEY = 100;
const ONE_HOUR_MS = 60 * 60 * 1_000;
const TWENTY_FOUR_HOURS_MS = 24 * ONE_HOUR_MS;

const ADMIN_ENDPOINTS = [
	"/admin/",
	"/internal/",
	"/federation/leave",
	"/federation/join",
];
const ADMIN_KEY_PREFIX = "admin";

// ─── Internal storage ─────────────────────────────────────────────────────────

type TimestampedEvent = {
	ip: string;
	endpoint: string;
	method: string;
	ts: number;
	requestId?: string;
	responseStatus?: number;
	countryCode?: string;
};

type InternalProfile = {
	apiKeyHash: string;
	firstSeen: number;
	lastSeen: number;
	totalRequests: number;
	countrySet: Set<string>;
	ipSet: Set<string>;
	endpointHits: Map<string, number>;
	hourlyDistribution: number[];
	recentRequestIds: string[];
	requestIdSet: Set<string>;
	events: TimestampedEvent[];
	recentStatuses: number[];
	signals: AccessAbuseSignal[];
	riskScore: number;
};

/** Main key → profile map; insertion order approximates LRU. */
const profiles = new Map<string, InternalProfile>();

/** Reverse map: IP → set of API key hashes seen from that IP (sliding 1h). */
const ipToKeys = new Map<string, { keys: Set<string>; lastTs: number }>();

// ─── LRU helpers ──────────────────────────────────────────────────────────────

function touchProfile(key: string): void {
	const p = profiles.get(key);
	if (p) {
		profiles.delete(key);
		profiles.set(key, p);
	}
}

function evictIfNeeded(): void {
	while (profiles.size > MAX_TRACKED_KEYS) {
		const oldest = profiles.keys().next().value;
		if (oldest !== undefined) {
			profiles.delete(oldest);
		} else {
			break;
		}
	}
}

// ─── Ring-buffer push helpers ─────────────────────────────────────────────────

function pushEvent(
	events: TimestampedEvent[],
	event: TimestampedEvent,
): TimestampedEvent[] {
	events.push(event);
	if (events.length > MAX_EVENTS_PER_KEY) {
		return events.slice(events.length - MAX_EVENTS_PER_KEY);
	}
	return events;
}

function pushRequestId(profile: InternalProfile, id: string): void {
	if (profile.requestIdSet.has(id)) return; // duplicate tracked separately
	profile.recentRequestIds.push(id);
	profile.requestIdSet.add(id);
	if (profile.recentRequestIds.length > MAX_REQUEST_IDS) {
		const evicted = profile.recentRequestIds.shift();
		if (evicted !== undefined) {
			profile.requestIdSet.delete(evicted);
		}
	}
}

function pushStatus(statuses: number[], status: number): number[] {
	statuses.push(status);
	if (statuses.length > 20) {
		return statuses.slice(statuses.length - 20);
	}
	return statuses;
}

// ─── IP set capping ───────────────────────────────────────────────────────────

function addIp(ipSet: Set<string>, ip: string): void {
	if (ipSet.size >= MAX_IPS_PER_KEY && !ipSet.has(ip)) {
		const first = ipSet.values().next().value;
		if (first !== undefined) ipSet.delete(first);
	}
	ipSet.add(ip);
}

// ─── Exported functions ───────────────────────────────────────────────────────

/**
 * Record an API access event and update the in-memory profile for the key.
 *
 * Manages LRU eviction when the number of tracked keys exceeds 2 000.
 * The `apiKey` field is treated as already-hashed; no hashing is performed here.
 */
export function recordAccessEvent(event: AccessEvent): void {
	const {
		apiKey: apiKeyHash,
		ip,
		endpoint,
		method,
		timestamp,
		requestId,
		responseStatus,
		countryCode,
	} = event;
	if (!apiKeyHash || !ip || !endpoint) return;

	let profile = profiles.get(apiKeyHash);
	if (!profile) {
		profile = {
			apiKeyHash,
			firstSeen: timestamp,
			lastSeen: timestamp,
			totalRequests: 0,
			countrySet: new Set(),
			ipSet: new Set(),
			endpointHits: new Map(),
			hourlyDistribution: new Array(24).fill(0) as number[],
			recentRequestIds: [],
			requestIdSet: new Set(),
			events: [],
			recentStatuses: [],
			signals: [],
			riskScore: 0,
		};
		profiles.set(apiKeyHash, profile);
		evictIfNeeded();
	}

	profile.lastSeen = timestamp;
	profile.totalRequests++;

	// IP tracking
	addIp(profile.ipSet, ip);

	// Endpoint hits
	profile.endpointHits.set(
		endpoint,
		(profile.endpointHits.get(endpoint) ?? 0) + 1,
	);

	// Hourly distribution
	const hour = new Date(timestamp).getUTCHours();
	profile.hourlyDistribution[hour]++;

	// Country tracking
	if (countryCode) {
		profile.countrySet.add(countryCode);
	}

	// Request ID tracking (also detects duplicates)
	if (requestId) {
		if (profile.requestIdSet.has(requestId)) {
			// Duplicate — still record it in the event ring for analysis
		} else {
			pushRequestId(profile, requestId);
		}
	}

	// Response status tracking
	if (responseStatus !== undefined) {
		profile.recentStatuses = pushStatus(profile.recentStatuses, responseStatus);
	}

	// Event ring buffer
	profile.events = pushEvent(profile.events, {
		ip,
		endpoint,
		method,
		ts: timestamp,
		requestId,
		responseStatus,
		countryCode,
	});

	// Reverse map: IP → keys (for credential-rotation detection)
	let ipEntry = ipToKeys.get(ip);
	if (!ipEntry) {
		ipEntry = { keys: new Set(), lastTs: timestamp };
		ipToKeys.set(ip, ipEntry);
	}
	ipEntry.keys.add(apiKeyHash);
	ipEntry.lastTs = timestamp;

	// Lazy cleanup of stale IP entries (only if map is large)
	if (ipToKeys.size > 5_000) {
		pruneIpToKeys(timestamp);
	}

	touchProfile(apiKeyHash);
}

/**
 * Analyze accumulated access patterns for a given API key hash and return
 * detected abuse signals with a composite risk score.
 *
 * Returns `{ signals: [], riskScore: 0, action: "allow" }` if no profile exists.
 */
export function analyzeAccessPattern(apiKeyHash: string): AccessAbuseResult {
	const profile = profiles.get(apiKeyHash);
	if (!profile) {
		return { signals: [], riskScore: 0, action: "allow" };
	}

	const detected: AccessAbuseResult["signals"] = [];
	let totalScore = 0;

	// ── Token sharing ─────────────────────────────────────────────────────────
	const sharingScore = detectTokenSharing(profile);
	if (sharingScore.score > 0) {
		totalScore += sharingScore.score;
		detected.push({
			type: "token-sharing",
			confidence: clampConfidence(sharingScore.score / 30),
			detail: sharingScore.detail,
		});
	}

	// ── Credential rotation ───────────────────────────────────────────────────
	const rotationScore = detectCredentialRotation(profile);
	if (rotationScore.score > 0) {
		totalScore += rotationScore.score;
		detected.push({
			type: "credential-rotation",
			confidence: clampConfidence(rotationScore.score / 20),
			detail: rotationScore.detail,
		});
	}

	// ── Geographic anomaly ────────────────────────────────────────────────────
	const geoScore = detectGeographicAnomaly(profile);
	if (geoScore.score > 0) {
		totalScore += geoScore.score;
		detected.push({
			type: "geographic-anomaly",
			confidence: clampConfidence(geoScore.score / 15),
			detail: geoScore.detail,
		});
	}

	// ── Scope violation ───────────────────────────────────────────────────────
	const scopeScore = detectScopeViolation(profile);
	if (scopeScore.score > 0) {
		totalScore += scopeScore.score;
		detected.push({
			type: "scope-violation",
			confidence: clampConfidence(scopeScore.score / 15),
			detail: scopeScore.detail,
		});
	}

	// ── Enumeration attempt ───────────────────────────────────────────────────
	const enumScore = detectEnumeration(profile);
	if (enumScore.score > 0) {
		totalScore += enumScore.score;
		detected.push({
			type: "enumeration-attempt",
			confidence: clampConfidence(enumScore.score / 10),
			detail: enumScore.detail,
		});
	}

	// ── Replay attack ─────────────────────────────────────────────────────────
	const replayScore = detectReplayAttack(profile);
	if (replayScore.score > 0) {
		totalScore += replayScore.score;
		detected.push({
			type: "replay-attack",
			confidence: clampConfidence(replayScore.score / 10),
			detail: replayScore.detail,
		});
	}

	// ── Off-hours spike ───────────────────────────────────────────────────────
	// TODO: Implement off-hours spike detection once tenant timezone
	// configuration is available. Requires mapping API keys to tenant
	// profiles with timezone and business-hours metadata.

	// ── Privilege escalation ──────────────────────────────────────────────────
	const privEscScore = detectPrivilegeEscalation(profile);
	if (privEscScore.score > 0) {
		totalScore += privEscScore.score;
		detected.push({
			type: "privilege-escalation",
			confidence: clampConfidence(privEscScore.score / 15),
			detail: privEscScore.detail,
		});
	}

	const riskScore = Math.min(100, totalScore);
	const action = scoreToAction(riskScore);

	// Cache signals on profile for admin inspection
	profile.signals = detected.map((s) => s.type);
	profile.riskScore = riskScore;

	return { signals: detected, riskScore, action };
}

/**
 * Return the raw access profile for a given API key hash, or `null` if the
 * key is not currently tracked.
 *
 * Intended for admin inspection dashboards.
 */
export function getAccessProfile(apiKeyHash: string): AccessProfile | null {
	const p = profiles.get(apiKeyHash);
	if (!p) return null;

	return {
		apiKeyHash: p.apiKeyHash,
		firstSeen: p.firstSeen,
		lastSeen: p.lastSeen,
		totalRequests: p.totalRequests,
		distinctIps: p.ipSet.size,
		distinctEndpoints: p.endpointHits.size,
		distinctCountries: p.countrySet.size,
		ipSet: new Set(p.ipSet),
		endpointHits: new Map(p.endpointHits),
		hourlyDistribution: [...p.hourlyDistribution],
		recentRequestIds: new Set(p.requestIdSet),
		signals: [...(p.signals ?? [])],
		riskScore: p.riskScore ?? 0,
	};
}

// ─── Detection functions ──────────────────────────────────────────────────────

type DetectionResult = { score: number; detail: string };

/** Token sharing: same key from many distinct IPs within a sliding 1h window. */
function detectTokenSharing(profile: InternalProfile): DetectionResult {
	if (profile.events.length === 0) return { score: 0, detail: "" };

	const now = profile.lastSeen;
	const windowStart = now - ONE_HOUR_MS;
	const recentIps = new Set<string>();

	for (let i = profile.events.length - 1; i >= 0; i--) {
		const ev = profile.events[i];
		if (ev.ts < windowStart) break;
		recentIps.add(ev.ip);
	}

	const count = recentIps.size;
	if (count >= 11) {
		return {
			score: 30,
			detail: `${count} distinct IPs in last hour — definite token sharing`,
		};
	}
	if (count >= 6) {
		return {
			score: 20,
			detail: `${count} distinct IPs in last hour — suspicious sharing pattern`,
		};
	}
	if (count >= 3) {
		return {
			score: 10,
			detail: `${count} distinct IPs in last hour — possible mobile/VPN usage`,
		};
	}
	return { score: 0, detail: "" };
}

/** Credential rotation: many distinct API keys from the same IP within 1h. */
function detectCredentialRotation(profile: InternalProfile): DetectionResult {
	// Check all IPs seen in this profile's recent events
	const now = profile.lastSeen;
	const windowStart = now - ONE_HOUR_MS;

	let maxKeysFromOneIp = 0;
	let worstIp = "";

	const recentIps = new Set<string>();
	for (let i = profile.events.length - 1; i >= 0; i--) {
		const ev = profile.events[i];
		if (ev.ts < windowStart) break;
		recentIps.add(ev.ip);
	}

	for (const ip of recentIps) {
		const entry = ipToKeys.get(ip);
		if (entry && entry.keys.size > maxKeysFromOneIp) {
			maxKeysFromOneIp = entry.keys.size;
			worstIp = ip;
		}
	}

	if (maxKeysFromOneIp >= 5) {
		return {
			score: 20,
			detail: `${maxKeysFromOneIp} distinct keys from IP ${maskIp(worstIp)} — rapid credential rotation`,
		};
	}
	if (maxKeysFromOneIp >= 3) {
		return {
			score: 15,
			detail: `${maxKeysFromOneIp} distinct keys from IP ${maskIp(worstIp)} — possible credential rotation`,
		};
	}
	return { score: 0, detail: "" };
}

/** Geographic anomaly: many distinct countries in a 24h window. */
function detectGeographicAnomaly(profile: InternalProfile): DetectionResult {
	const now = profile.lastSeen;
	const windowStart = now - TWENTY_FOUR_HOURS_MS;

	const recentCountries = new Set<string>();
	for (let i = profile.events.length - 1; i >= 0; i--) {
		const ev = profile.events[i];
		if (ev.ts < windowStart) break;
		if (ev.countryCode) recentCountries.add(ev.countryCode);
	}

	if (recentCountries.size === 0) return { score: 0, detail: "" };

	const countries = [...recentCountries];
	if (countries.length >= 3) {
		const hasCrossContinent = detectCrossContinent(countries);
		if (hasCrossContinent) {
			return {
				score: 15,
				detail: `${countries.length} countries across continents in 24h: ${countries.join(", ")}`,
			};
		}
		return {
			score: 10,
			detail: `${countries.length} distinct countries in 24h: ${countries.join(", ")}`,
		};
	}
	return { score: 0, detail: "" };
}

/** Scope violation: non-admin key accessing admin endpoints. */
function detectScopeViolation(profile: InternalProfile): DetectionResult {
	const isAdminKey = profile.apiKeyHash.startsWith(ADMIN_KEY_PREFIX);
	if (isAdminKey) return { score: 0, detail: "" };

	let adminHits = 0;
	const hitEndpoints: string[] = [];

	for (const [endpoint] of profile.endpointHits) {
		if (isAdminEndpoint(endpoint)) {
			adminHits++;
			hitEndpoints.push(endpoint);
		}
	}

	if (adminHits >= 3) {
		return {
			score: 15,
			detail: `Non-admin key accessed ${adminHits} admin endpoints: ${hitEndpoints.slice(0, 5).join(", ")}`,
		};
	}
	if (adminHits >= 1) {
		return {
			score: 10,
			detail: `Non-admin key accessed admin endpoint: ${hitEndpoints[0]}`,
		};
	}
	return { score: 0, detail: "" };
}

/** Enumeration attempt: high endpoint diversity relative to total requests. */
function detectEnumeration(profile: InternalProfile): DetectionResult {
	if (profile.totalRequests <= 10) return { score: 0, detail: "" };

	const ratio = profile.endpointHits.size / profile.totalRequests;
	if (ratio > 0.8) {
		return {
			score: 10,
			detail: `${profile.endpointHits.size} distinct endpoints across ${profile.totalRequests} requests (ratio ${ratio.toFixed(2)}) — systematic endpoint discovery`,
		};
	}
	return { score: 0, detail: "" };
}

/** Replay attack: duplicate request IDs. */
function detectReplayAttack(profile: InternalProfile): DetectionResult {
	// Count duplicate requestIds by comparing events against the tracked set.
	// A request ID that appears in events but was already in the set at insert
	// time indicates a replay.
	const seen = new Set<string>();
	let duplicates = 0;

	for (const ev of profile.events) {
		if (!ev.requestId) continue;
		if (seen.has(ev.requestId)) {
			duplicates++;
		} else {
			seen.add(ev.requestId);
		}
	}

	if (duplicates > 0) {
		return {
			score: 10,
			detail: `${duplicates} duplicate request ID(s) detected — possible replay attack`,
		};
	}
	return { score: 0, detail: "" };
}

/** Privilege escalation: 401/403 errors followed by admin endpoint access. */
function detectPrivilegeEscalation(profile: InternalProfile): DetectionResult {
	const statuses = profile.recentStatuses;
	if (statuses.length < 3) return { score: 0, detail: "" };

	// Look for a pattern: sequence of 401/403 followed by a request to an
	// admin endpoint (inferred from recent events matching the time range).
	let authFailureCount = 0;
	let sawAdminAfterFailures = false;

	// Walk the events in order looking for auth-failure → admin-access pattern
	for (const ev of profile.events) {
		if (ev.responseStatus === 401 || ev.responseStatus === 403) {
			authFailureCount++;
		} else if (authFailureCount >= 2 && isAdminEndpoint(ev.endpoint)) {
			sawAdminAfterFailures = true;
			break;
		} else {
			// Reset on successful non-admin request
			authFailureCount = 0;
		}
	}

	if (sawAdminAfterFailures) {
		return {
			score: 15,
			detail: `${authFailureCount} auth failures followed by admin endpoint access — privilege escalation attempt`,
		};
	}
	return { score: 0, detail: "" };
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

function isAdminEndpoint(endpoint: string): boolean {
	return ADMIN_ENDPOINTS.some(
		(prefix) => endpoint.startsWith(prefix) || endpoint.includes(prefix),
	);
}

function scoreToAction(score: number): AccessAbuseResult["action"] {
	if (score <= 20) return "allow";
	if (score <= 50) return "flag";
	if (score <= 75) return "challenge";
	return "revoke-recommend";
}

function clampConfidence(v: number): number {
	return Math.min(1, Math.max(0, v));
}

/** Mask an IP for safe inclusion in detail strings. */
function maskIp(ip: string): string {
	if (ip.includes(":")) {
		// IPv6 — show first segment only
		const seg = ip.split(":");
		return `${seg[0]}:***`;
	}
	const parts = ip.split(".");
	if (parts.length === 4) {
		return `${parts[0]}.${parts[1]}.*.*`;
	}
	return "***";
}

/**
 * Rough continent mapping by ISO 3166-1 alpha-2 country code.
 * Returns true if the set of countries spans more than one continent.
 */
const CONTINENT_MAP: Record<string, string> = {
	// North America
	US: "NA",
	CA: "NA",
	MX: "NA",
	// South America
	BR: "SA",
	AR: "SA",
	CL: "SA",
	CO: "SA",
	PE: "SA",
	// Europe
	GB: "EU",
	DE: "EU",
	FR: "EU",
	IT: "EU",
	ES: "EU",
	NL: "EU",
	PL: "EU",
	SE: "EU",
	NO: "EU",
	DK: "EU",
	FI: "EU",
	CH: "EU",
	AT: "EU",
	BE: "EU",
	PT: "EU",
	IE: "EU",
	CZ: "EU",
	RO: "EU",
	UA: "EU",
	RU: "EU",
	// Asia
	CN: "AS",
	JP: "AS",
	KR: "AS",
	IN: "AS",
	SG: "AS",
	TW: "AS",
	HK: "AS",
	TH: "AS",
	VN: "AS",
	ID: "AS",
	MY: "AS",
	PH: "AS",
	IL: "AS",
	AE: "AS",
	SA: "AS",
	TR: "AS",
	// Africa
	ZA: "AF",
	NG: "AF",
	KE: "AF",
	EG: "AF",
	MA: "AF",
	GH: "AF",
	// Oceania
	AU: "OC",
	NZ: "OC",
};

function detectCrossContinent(countries: string[]): boolean {
	const continents = new Set<string>();
	for (const cc of countries) {
		const continent = CONTINENT_MAP[cc.toUpperCase()];
		if (continent) continents.add(continent);
	}
	return continents.size >= 2;
}

/** Remove stale entries from the IP → keys reverse map. */
function pruneIpToKeys(now: number): void {
	const cutoff = now - ONE_HOUR_MS;
	for (const [ip, entry] of ipToKeys) {
		if (entry.lastTs < cutoff) {
			ipToKeys.delete(ip);
		}
	}
}

// ─── Testing / reset ──────────────────────────────────────────────────────────

/** Clear all tracked state. Intended for tests only. */
export function _resetForTesting(): void {
	profiles.clear();
	ipToKeys.clear();
}
