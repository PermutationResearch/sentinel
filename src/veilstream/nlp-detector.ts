/**
 * NlpDetector: HTTP client for the Presidio-backed pii_detector.py sidecar.
 *
 * Implements the same Detector interface as RegexDetector so it can be
 * swapped in transparently.  When the sidecar is unavailable (timeout, not
 * running) it returns an empty span list and lets RegexDetector fill the gap.
 *
 * Activate by setting PII_DETECTOR_URL=http://localhost:8002
 */

import type { Detector, Span } from "./detector.js";

interface RemoteSpan {
	start: number;
	end: number;
	label: string;
	text: string;
	score?: number;
}

interface DetectResponse {
	spans: RemoteSpan[];
	latencyMs: number;
}

export class NlpDetector implements Detector {
	private readonly url: string;
	private readonly timeoutMs: number;

	constructor(url: string, timeoutMs = 800) {
		this.url = url.replace(/\/$/, "");
		this.timeoutMs = timeoutMs;
	}

	detect(text: string): Span[] {
		void text;
		// NlpDetector.detect is intentionally synchronous to match the Detector
		// interface.  Use detectAsync in contexts where async is acceptable.
		// In Session.pseudonymize we override to use async via CombinedDetector.
		return [];
	}

	async detectAsync(text: string, language = "en"): Promise<Span[]> {
		const controller = new AbortController();
		const timer = setTimeout(() => controller.abort(), this.timeoutMs);
		try {
			const res = await fetch(`${this.url}/detect`, {
				method: "POST",
				headers: { "Content-Type": "application/json" },
				body: JSON.stringify({ text, language, score_threshold: 0.6 }),
				signal: controller.signal,
			});
			if (!res.ok) return [];
			const data = (await res.json()) as DetectResponse;
			return data.spans.map((s) => ({
				start: s.start,
				end: s.end,
				label: s.label,
				text: s.text,
			}));
		} catch {
			return [];
		} finally {
			clearTimeout(timer);
		}
	}

	async isHealthy(): Promise<boolean> {
		try {
			const res = await fetch(`${this.url}/health`, {
				signal: AbortSignal.timeout(500),
			});
			return res.ok;
		} catch {
			return false;
		}
	}
}

/**
 * CombinedDetector merges spans from both NlpDetector (async, contextual) and
 * RegexDetector (sync, structural).  NLP results take priority for overlapping
 * spans since they carry confidence scores from a trained model.
 *
 * Use this as the detector in Session when PII_DETECTOR_URL is set.
 */
import { RegexDetector } from "./detector.js";

export class CombinedDetector implements Detector {
	private readonly nlp: NlpDetector;
	private readonly regex: RegexDetector;

	constructor(nlpUrl: string, timeoutMs?: number) {
		this.nlp = new NlpDetector(nlpUrl, timeoutMs);
		this.regex = new RegexDetector();
	}

	/** Synchronous path — regex only (used when async context unavailable). */
	detect(text: string): Span[] {
		return this.regex.detect(text);
	}

	/** Full async path — NLP + regex merged, deduplicated. */
	async detectAsync(text: string, language = "en"): Promise<Span[]> {
		const [nlpSpans, regexSpans] = await Promise.all([
			this.nlp.detectAsync(text, language),
			Promise.resolve(this.regex.detect(text)),
		]);
		return mergeSpans(nlpSpans, regexSpans);
	}
}

/**
 * Merge two span lists, preferring NLP spans for overlapping regions.
 * Both lists must already be sorted by start position.
 */
function mergeSpans(primary: Span[], secondary: Span[]): Span[] {
	const prioritized = [
		...primary.map((span) => ({ span, priority: 0 })),
		...secondary.map((span) => ({ span, priority: 1 })),
	];
	prioritized.sort((a, b) => {
		const priority = a.priority - b.priority;
		if (priority !== 0 && overlaps(a.span, b.span)) return priority;
		return (
			a.span.start - b.span.start ||
			spanLength(b.span) - spanLength(a.span) ||
			priority
		);
	});

	const result: Span[] = [];
	for (const { span } of prioritized) {
		if (!result.some((existing) => overlaps(existing, span))) {
			result.push(span);
		}
	}
	return result.sort((a, b) => a.start - b.start || a.end - b.end);
}

function overlaps(a: Span, b: Span): boolean {
	return a.start < b.end && b.start < a.end;
}

function spanLength(span: Span): number {
	return span.end - span.start;
}
