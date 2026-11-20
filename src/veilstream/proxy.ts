/**
 * PrivacyProxy: high-level facade for the proxy integration.
 *
 * When PII_DETECTOR_URL is set (or passed as nlpDetectorUrl), the proxy uses
 * CombinedDetector (Presidio NLP + regex) for the async path, which catches
 * arbitrary person names, addresses, and org names that regex misses.
 * Falls back to regex-only when the sidecar is unavailable.
 *
 * Usage:
 *   const proxy = new PrivacyProxy({ store });
 *   const { sanitized, session } = await proxy.sanitizeRequest(sessionId, promptText);
 *   // forward sanitized to upstream...
 *   const wrappedResponse = session.wrapResponse(upstreamResponse);   // streaming
 *   await proxy.saveSession(session);
 */

import { CombinedDetector } from "./nlp-detector.js";
import { Session, type SessionOptions } from "./session.js";
import type { SessionStore } from "./stores/base.js";

export interface PrivacyProxyOptions
	extends Omit<SessionOptions, "sessionId" | "store"> {
	store?: SessionStore;
	/** URL of the pii_detector.py sidecar. Defaults to PII_DETECTOR_URL env var. */
	nlpDetectorUrl?: string;
	/** Timeout (ms) for the NLP sidecar call. Default 800ms. */
	nlpTimeoutMs?: number;
}

export interface SanitizeResult {
	sanitized: string;
	session: Session;
	/** True when at least one PII span was replaced. */
	hasPii: boolean;
}

export class PrivacyProxy {
	private readonly store: SessionStore | null;
	private readonly opts: Omit<SessionOptions, "sessionId" | "store">;
	private readonly combined: CombinedDetector | null;

	constructor(opts: PrivacyProxyOptions = {}) {
		const { store, nlpDetectorUrl, nlpTimeoutMs, ...rest } = opts;
		this.store = store ?? null;

		const detectorUrl = nlpDetectorUrl ?? process.env.PII_DETECTOR_URL;
		this.combined = detectorUrl
			? new CombinedDetector(detectorUrl, nlpTimeoutMs)
			: null;

		// If NLP is available, inject it as the detector for all sessions
		this.opts = this.combined ? { ...rest, detector: this.combined } : rest;
	}

	async getSession(sessionId: string): Promise<Session> {
		if (this.store) {
			return Session.load(sessionId, this.store, this.opts);
		}
		return new Session({ ...this.opts, sessionId });
	}

	/**
	 * Async-aware sanitization — uses NLP + regex when sidecar is available,
	 * regex-only otherwise.  Always prefer this over sanitizeRequest.
	 */
	async sanitizeRequest(
		sessionId: string,
		text: string,
		language = "en",
	): Promise<SanitizeResult> {
		const session = await this.getSession(sessionId);
		const sanitized = await session.pseudonymizeAsync(text, language);
		const hasPii = sanitized !== text;
		return { sanitized, session, hasPii };
	}

	async saveSession(session: Session): Promise<void> {
		await session.persist();
	}
}
