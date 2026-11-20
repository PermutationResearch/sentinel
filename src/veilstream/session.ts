/**
 * Session: the main entry point for pseudonymization / deanonymization.
 *
 * Wraps VaultState + Detector + Policy into a cohesive object.
 * Mirrors the Python Session class from veilstream.
 */

import { randomBytes } from "node:crypto";
import type { Detector } from "./detector.js";
import { RegexDetector } from "./detector.js";
import type { CombinedDetector } from "./nlp-detector.js";
import { Policy } from "./policy.js";
import type { SessionStore } from "./stores/base.js";
import { buildTrie, type PseudonymTrie, StreamDeanonymizer } from "./stream.js";
import { PASP_DEFAULT_ANCHOR_LEN, VaultState } from "./vault.js";

// ─── Session options ──────────────────────────────────────────────────────────

export interface SessionOptions {
	sessionId?: string;
	detector?: Detector;
	policy?: Policy;
	anchorLength?: number;
	store?: SessionStore;
	storeTtlSeconds?: number;
	/** Use PASP-anchored reversal (default true). Set false for plain map reversal. */
	usePasp?: boolean;
}

// ─── Session ──────────────────────────────────────────────────────────────────

export class Session {
	readonly sessionId: string;
	readonly vault: VaultState;
	private readonly detector: Detector;
	private readonly policy: Policy;
	private readonly anchorLength: number;
	private readonly store: SessionStore | null;
	private readonly storeTtl: number | undefined;
	private readonly usePasp: boolean;

	constructor(opts: SessionOptions = {}) {
		this.sessionId = opts.sessionId ?? randomBytes(16).toString("hex");
		this.vault = new VaultState(this.sessionId);
		this.detector = opts.detector ?? new RegexDetector();
		this.policy = opts.policy ?? Policy.default();
		this.anchorLength = opts.anchorLength ?? PASP_DEFAULT_ANCHOR_LEN;
		this.store = opts.store ?? null;
		this.storeTtl = opts.storeTtlSeconds;
		this.usePasp = opts.usePasp ?? true;
	}

	// ─── Load / save ─────────────────────────────────────────────────────────────

	static async load(
		sessionId: string,
		store: SessionStore,
		opts: Omit<SessionOptions, "sessionId" | "store"> = {},
	): Promise<Session> {
		const loaded = await store.load(sessionId);
		const session = new Session({ ...opts, sessionId, store });
		if (loaded) {
			for (const [k, e] of loaded.realToEntry)
				session.vault.realToEntry.set(k, e);
			for (const [k, v] of loaded.pseudoToReal)
				session.vault.pseudoToReal.set(k, v);
			for (const [k, v] of loaded.operatorState)
				session.vault.operatorState.set(k, v);
			session.vault.sessionKey = loaded.sessionKey;
		}
		return session;
	}

	async persist(): Promise<void> {
		if (this.store) await this.store.save(this.vault, this.storeTtl);
	}

	// ─── Pseudonymize ─────────────────────────────────────────────────────────────

	/**
	 * Detect PII spans and replace each with a pseudonym (optionally PASP-wrapped).
	 * Sync path — uses RegexDetector only.  Prefer pseudonymizeAsync when possible.
	 */
	pseudonymize(text: string): string {
		const spans = this.detector.detect(text);
		return this._applySpans(text, spans);
	}

	/**
	 * Async path — uses CombinedDetector (NLP + regex) when available, otherwise
	 * falls back to the synchronous regex-only path.
	 */
	async pseudonymizeAsync(text: string, language = "en"): Promise<string> {
		const combined = this.detector as unknown as CombinedDetector;
		if (typeof combined.detectAsync === "function") {
			const spans = await combined.detectAsync(text, language);
			return this._applySpans(text, spans);
		}
		return this.pseudonymize(text);
	}

	private _applySpans(
		text: string,
		spans: ReturnType<Detector["detect"]>,
	): string {
		if (spans.length === 0) return text;
		const parts: string[] = [];
		let cursor = 0;
		for (const span of spans) {
			parts.push(text.slice(cursor, span.start));
			const op = this.policy.operatorFor(span.label);
			const pseudo = op.apply(span, this.vault);
			if (this.usePasp) {
				const anchor = this.vault.anchorFor(pseudo, this.anchorLength);
				parts.push(`\u27E6${anchor}:${pseudo}\u27E7`);
			} else {
				parts.push(pseudo);
			}
			cursor = span.end;
		}
		parts.push(text.slice(cursor));
		return parts.join("");
	}

	// ─── Reverse map ──────────────────────────────────────────────────────────────

	/** Combined reverse map: both anchored and plain forms. */
	reverseMap(): Record<string, string> {
		const plain = this.vault.reverseMap();
		if (!this.usePasp) return plain;
		return { ...this.vault.anchoredReverseMap(this.anchorLength), ...plain };
	}

	// ─── Deanonymize (batch) ──────────────────────────────────────────────────────

	deanonymize(text: string): string {
		return substituteAll(text, buildTrie(this.reverseMap()));
	}

	// ─── Deanonymize stream ───────────────────────────────────────────────────────

	deanonymizerStream(opts: { maxBuffer?: number } = {}): StreamDeanonymizer {
		return new StreamDeanonymizer(this.reverseMap(), opts);
	}

	/**
	 * Wrap an upstream Response body with streaming deanonymization.
	 */
	wrapResponse(upstream: Response): Response {
		if (!upstream.body) return upstream;
		const transformed = upstream.body.pipeThrough(
			this.deanonymizerStream().toTransformStream(),
		);
		return new Response(transformed, {
			status: upstream.status,
			statusText: upstream.statusText,
			headers: upstream.headers,
		});
	}
}

// ─── Inline substitute (avoids circular import) ───────────────────────────────

function substituteAll(text: string, trie: PseudonymTrie): string {
	if (trie.size === 0 || !text) return text;
	const out: string[] = [];
	let i = 0;
	while (i < text.length) {
		const [len, val] = trie.longestMatch(text, i);
		if (len > 0 && val !== null) {
			out.push(val);
			i += len;
		} else {
			out.push(text[i]);
			i++;
		}
	}
	return out.join("");
}
