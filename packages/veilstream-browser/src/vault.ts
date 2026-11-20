import type { BrowserPiiSpan, LocalVaultKind, ReplacementSpan } from "./types.js";

export interface LocalVault {
	readonly kind: LocalVaultKind;
	replacementFor(label: string, rawValue: string): string;
}

type VaultState = {
	map: Record<string, string>;
	counts: Record<string, number>;
};

export class NoVault implements LocalVault {
	readonly kind = "none" as const;

	replacementFor(label: string): string {
		return `[${label}]`;
	}
}

export class MemoryVault implements LocalVault {
	readonly kind = "memory" as const;
	private readonly state: VaultState;

	constructor(state?: VaultState) {
		this.state = state ?? { map: {}, counts: {} };
	}

	replacementFor(label: string, rawValue: string): string {
		const key = normalizeKey(label, rawValue);
		const existing = this.state.map[key];
		if (existing) return existing;

		const next = (this.state.counts[label] ?? 0) + 1;
		this.state.counts[label] = next;
		const replacement = `[${label}_${next}]`;
		this.state.map[key] = replacement;
		return replacement;
	}
}

export class SessionStorageVault implements LocalVault {
	readonly kind = "sessionStorage" as const;
	private readonly fallback = new MemoryVault();

	constructor(private readonly storageKey = "sentinel.veilstream.vault.v1") {}

	replacementFor(label: string, rawValue: string): string {
		const storage = safeSessionStorage();
		if (!storage) return this.fallback.replacementFor(label, rawValue);

		const state = readState(storage, this.storageKey);
		const vault = new MemoryVault(state);
		const replacement = vault.replacementFor(label, rawValue);
		storage.setItem(this.storageKey, JSON.stringify(state));
		return replacement;
	}
}

export function createVault(kind: LocalVaultKind): LocalVault {
	if (kind === "memory") return new MemoryVault();
	if (kind === "sessionStorage") return new SessionStorageVault();
	return new NoVault();
}

export function applyReplacements(
	text: string,
	spans: BrowserPiiSpan[],
	vault: LocalVault,
): { text: string; spans: ReplacementSpan[] } {
	let cursor = 0;
	let sanitized = "";
	const replacements: ReplacementSpan[] = [];

	for (const span of spans) {
		if (span.start < cursor) continue;
		const rawValue = text.slice(span.start, span.end);
		const replacement = vault.replacementFor(span.label, rawValue);
		sanitized += text.slice(cursor, span.start);
		sanitized += replacement;
		replacements.push({ ...span, replacement });
		cursor = span.end;
	}

	sanitized += text.slice(cursor);
	return { text: sanitized, spans: replacements };
}

function normalizeKey(label: string, rawValue: string): string {
	return `${label}\u001f${rawValue.trim().replace(/\s+/g, " ").toLowerCase()}`;
}

function readState(storage: Storage, key: string): VaultState {
	const raw = storage.getItem(key);
	if (!raw) return { map: {}, counts: {} };

	try {
		const parsed = JSON.parse(raw) as Partial<VaultState>;
		if (!parsed || typeof parsed !== "object") return { map: {}, counts: {} };
		return {
			map: isRecord(parsed.map) ? parsed.map : {},
			counts: isRecord(parsed.counts) ? numberRecord(parsed.counts) : {},
		};
	} catch {
		return { map: {}, counts: {} };
	}
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function numberRecord(value: Record<string, unknown>): Record<string, number> {
	const result: Record<string, number> = {};
	for (const [key, item] of Object.entries(value)) {
		if (typeof item === "number" && Number.isFinite(item)) result[key] = item;
	}
	return result;
}

function safeSessionStorage(): Storage | null {
	try {
		return globalThis.sessionStorage ?? null;
	} catch {
		return null;
	}
}
