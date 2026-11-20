/**
 * threat-intel.ts — IOC blocklist and threat signature matching
 *
 * Maintains a file-backed IOC list that can be updated via the admin API
 * without restarting the server.  Checks incoming requests against:
 *   - Known-malicious API key prefixes
 *   - Prompt hash signatures (SHA-256 of normalized prompt)
 *   - Prompt content patterns (regex signatures from PROMPTSPY, OpenClaw, etc.)
 *   - Known threat actor caller IDs
 *
 * Feed sources (manual import for now, auto-ingest hook available):
 *   - Google / Mandiant threat intel
 *   - PROMPTSPY prompt signature corpus
 *   - OpenClaw jailbreak template signatures
 *   - Internal red-team corpus
 */

import { createHash } from "node:crypto";
import {
	fileMtimeMs,
	readJsonFile,
	withFileLock,
	writeJsonFileAtomic,
} from "./file-store.js";
import { normalizeHomoglyphs } from "./homoglyph.js";
import { logger } from "./logger.js";

// ─── Types ────────────────────────────────────────────────────────────────────

export type IocKind =
	| "prompt-hash" // SHA-256 of normalised prompt text
	| "prompt-pattern" // Regex pattern string
	| "api-key-prefix" // First N chars of a known-malicious API key
	| "caller-id"; // Known-bad agent fingerprint

export interface Ioc {
	id: string;
	kind: IocKind;
	value: string;
	source: string; // e.g. "mandiant", "promptspy", "internal"
	severity: "critical" | "high" | "medium";
	addedAt: string;
	description: string;
}

export interface ThreatIntelDb {
	iocs: Ioc[];
	updatedAt: string;
}

export interface ThreatMatchResult {
	matched: boolean;
	ioc?: Ioc;
	reason?: string;
}

// ─── Storage ──────────────────────────────────────────────────────────────────

const IOC_FILE =
	process.env.THREAT_INTEL_FILE ?? "./data/threat-intel-iocs.json";

let db: ThreatIntelDb = { iocs: [], updatedAt: new Date().toISOString() };
let lastMtime = 0;

// Compiled pattern cache — rebuilt on each db refresh
let compiledPatterns: Array<{ ioc: Ioc; re: RegExp }> = [];

const MAX_PROMPT_PATTERN_CHARS = 512;
const MAX_COMPILED_PROMPT_PATTERNS = 500;

function compilePatterns(iocs: Ioc[]): Array<{ ioc: Ioc; re: RegExp }> {
	const out: Array<{ ioc: Ioc; re: RegExp }> = [];
	for (const ioc of iocs) {
		if (ioc.kind !== "prompt-pattern") continue;
		if (out.length >= MAX_COMPILED_PROMPT_PATTERNS) {
			logger.warn(
				{ maxPatterns: MAX_COMPILED_PROMPT_PATTERNS },
				"Threat intel prompt pattern compile limit reached",
			);
			break;
		}
		if (isUnsafePromptPattern(ioc.value)) {
			logger.warn({ iocId: ioc.id }, "Unsafe prompt pattern IOC skipped");
			continue;
		}
		try {
			out.push({ ioc, re: new RegExp(ioc.value, "i") });
		} catch {
			logger.warn({ iocId: ioc.id, pattern: ioc.value }, "Invalid pattern IOC");
		}
	}
	return out;
}

function isUnsafePromptPattern(pattern: string): boolean {
	if (pattern.length > MAX_PROMPT_PATTERN_CHARS) return true;
	if (/\([^)]*([+*]|\{\d+,?\d*\})[^)]*\)([+*]|\{\d+,?\d*\})/.test(pattern)) {
		return true;
	}
	if (/\.\*.*\.\*/.test(pattern)) return true;
	return false;
}

function refresh(force = false): void {
	const mtime = fileMtimeMs(IOC_FILE);
	if (!force && mtime <= lastMtime) return;
	db = readJsonFile<ThreatIntelDb>(IOC_FILE, {
		iocs: [],
		updatedAt: new Date().toISOString(),
	});
	lastMtime = mtime;
	compiledPatterns = compilePatterns(db.iocs);
	logger.info(
		{ count: db.iocs.length, file: IOC_FILE },
		"Threat intel IOCs loaded",
	);
}

refresh(true);

// ─── Prompt normalisation ─────────────────────────────────────────────────────

function normalisePrompt(text: string): string {
	return normalizeHomoglyphs(text).toLowerCase().replace(/\s+/g, " ").trim();
}

function promptHash(text: string): string {
	return createHash("sha256").update(normalisePrompt(text)).digest("hex");
}

// ─── Match functions ──────────────────────────────────────────────────────────

export function checkPromptAgainstThreatIntel(
	promptText: string,
	callerApiKeyPrefix?: string,
	callerId?: string,
): ThreatMatchResult {
	refresh(); // cheap mtime check

	const hash = promptHash(promptText);
	const normalised = normalisePrompt(promptText);

	// 1. Prompt hash match (exact known-bad prompt)
	for (const ioc of db.iocs) {
		if (ioc.kind === "prompt-hash" && ioc.value === hash) {
			return {
				matched: true,
				ioc,
				reason: `Prompt hash matches IOC ${ioc.id} (${ioc.source})`,
			};
		}
	}

	// 2. Prompt pattern match (regex signatures)
	for (const { ioc, re } of compiledPatterns) {
		if (re.test(normalised)) {
			return {
				matched: true,
				ioc,
				reason: `Prompt matches pattern IOC ${ioc.id} (${ioc.source}: ${ioc.description})`,
			};
		}
	}

	// 3. API key prefix match
	if (callerApiKeyPrefix) {
		for (const ioc of db.iocs) {
			if (
				ioc.kind === "api-key-prefix" &&
				callerApiKeyPrefix.startsWith(ioc.value)
			) {
				return {
					matched: true,
					ioc,
					reason: `API key prefix matches IOC ${ioc.id} (${ioc.source})`,
				};
			}
		}
	}

	// 4. Caller ID match
	if (callerId) {
		for (const ioc of db.iocs) {
			if (ioc.kind === "caller-id" && ioc.value === callerId) {
				return {
					matched: true,
					ioc,
					reason: `Caller ID matches IOC ${ioc.id} (${ioc.source})`,
				};
			}
		}
	}

	return { matched: false };
}

// ─── Admin CRUD ───────────────────────────────────────────────────────────────

export async function addIoc(ioc: Omit<Ioc, "id" | "addedAt">): Promise<Ioc> {
	// Capture the generated ID inside the lock so we can look it up by ID after the
	// lock releases — avoids the race where db.iocs[last] may not be our IOC if a
	// concurrent bulk import ran between our write and the re-fetch.
	let capturedId: string | undefined;
	await withFileLock(IOC_FILE, () => {
		const current = readJsonFile<ThreatIntelDb>(IOC_FILE, {
			iocs: [],
			updatedAt: "",
		});
		const newIoc: Ioc = {
			...ioc,
			id: `ioc_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 7)}`,
			addedAt: new Date().toISOString(),
		};
		capturedId = newIoc.id;
		current.iocs.push(newIoc);
		current.updatedAt = new Date().toISOString();
		writeJsonFileAtomic(IOC_FILE, current);
		db = current;
		lastMtime = fileMtimeMs(IOC_FILE);
		compiledPatterns = compilePatterns(db.iocs);
	});
	// db is already up-to-date (updated inside the lock); find by captured ID.
	const added = db.iocs.find((i) => i.id === capturedId);
	if (!added)
		throw new Error(
			`IOC ${capturedId} not found after write — storage may be corrupt`,
		);
	return added;
}

export async function removeIoc(iocId: string): Promise<boolean> {
	let removed = false;
	await withFileLock(IOC_FILE, () => {
		const current = readJsonFile<ThreatIntelDb>(IOC_FILE, {
			iocs: [],
			updatedAt: "",
		});
		const before = current.iocs.length;
		current.iocs = current.iocs.filter((i) => i.id !== iocId);
		removed = current.iocs.length < before;
		if (removed) {
			current.updatedAt = new Date().toISOString();
			writeJsonFileAtomic(IOC_FILE, current);
			db = current;
			lastMtime = fileMtimeMs(IOC_FILE);
			compiledPatterns = compilePatterns(db.iocs);
		}
	});
	return removed;
}

export function listIocs(kind?: IocKind): Ioc[] {
	refresh();
	return kind ? db.iocs.filter((i) => i.kind === kind) : db.iocs;
}

export function threatIntelStats(): {
	total: number;
	byKind: Record<IocKind, number>;
	updatedAt: string;
} {
	refresh();
	const byKind: Record<IocKind, number> = {
		"prompt-hash": 0,
		"prompt-pattern": 0,
		"api-key-prefix": 0,
		"caller-id": 0,
	};
	for (const ioc of db.iocs) byKind[ioc.kind]++;
	return { total: db.iocs.length, byKind, updatedAt: db.updatedAt };
}

/**
 * Bulk import — for feeding in external IOC dumps (Mandiant, PROMPTSPY, etc.)
 * Deduplicates on value+kind before writing.
 */
export async function bulkImportIocs(
	newIocs: Array<Omit<Ioc, "id" | "addedAt">>,
): Promise<{ added: number; skipped: number }> {
	let added = 0;
	let skipped = 0;
	await withFileLock(IOC_FILE, () => {
		const current = readJsonFile<ThreatIntelDb>(IOC_FILE, {
			iocs: [],
			updatedAt: "",
		});
		const existingKeys = new Set(
			current.iocs.map((i) => `${i.kind}:${i.value}`),
		);
		for (const ioc of newIocs) {
			const key = `${ioc.kind}:${ioc.value}`;
			if (existingKeys.has(key)) {
				skipped++;
				continue;
			}
			current.iocs.push({
				...ioc,
				id: `ioc_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 7)}`,
				addedAt: new Date().toISOString(),
			});
			existingKeys.add(key);
			added++;
		}
		current.updatedAt = new Date().toISOString();
		writeJsonFileAtomic(IOC_FILE, current);
		db = current;
		lastMtime = fileMtimeMs(IOC_FILE);
		compiledPatterns = compilePatterns(db.iocs);
	});
	return { added, skipped };
}
