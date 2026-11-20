/**
 * Minimal operational alerting.
 *
 * Fires a JSON POST to ALERT_WEBHOOK_URL (Slack-compatible: `{ text }` plus
 * structured fields) when the service degrades in ways an operator must hear
 * about without watching logs:
 *
 *   - error-rate: a counted error kind (unhandled exception, upstream error)
 *     crosses ALERT_ERROR_THRESHOLD occurrences within ALERT_ERROR_WINDOW_MS
 *   - direct alerts: component health transitions (e.g. inspector sidecar
 *     unreachable → heuristic fallback active)
 *
 * Disabled unless ALERT_WEBHOOK_URL is set. Delivery is fire-and-forget over
 * the DNS-pinned webhook path (WEBHOOK_HOST_ALLOWLIST + private-IP blocking
 * apply). Per-kind cooldown prevents alert storms.
 */

import {
	assertSafeWebhookTarget,
	fetchPinnedUrl,
} from "./helpers/dns-safety.js";
import { logger } from "./logger.js";

const ALERT_WEBHOOK_URL = (process.env.ALERT_WEBHOOK_URL ?? "").trim();
const ERROR_WINDOW_MS = Math.max(
	10_000,
	Number(process.env.ALERT_ERROR_WINDOW_MS ?? 5 * 60_000),
);
const ERROR_THRESHOLD = Math.max(
	1,
	Number(process.env.ALERT_ERROR_THRESHOLD ?? 10),
);
const COOLDOWN_MS = Math.max(
	60_000,
	Number(process.env.ALERT_COOLDOWN_MS ?? 15 * 60_000),
);

const errorTimestamps = new Map<string, number[]>();
const lastSentByKind = new Map<string, number>();

export function alertingEnabled(): boolean {
	return ALERT_WEBHOOK_URL.length > 0;
}

/**
 * Count an error occurrence toward the sliding-window threshold for `kind`.
 * Sends one alert (subject to cooldown) when the window crosses the threshold.
 */
export function recordAlertableError(kind: string, detail?: string): void {
	if (!alertingEnabled()) return;
	const now = Date.now();
	let stamps = errorTimestamps.get(kind);
	if (!stamps) {
		stamps = [];
		errorTimestamps.set(kind, stamps);
	}
	stamps.push(now);
	while (stamps.length > 0 && stamps[0] < now - ERROR_WINDOW_MS) stamps.shift();
	if (stamps.length >= ERROR_THRESHOLD) {
		const count = stamps.length;
		stamps.length = 0; // reset window so the next alert needs a fresh burst
		sendAlert(
			kind,
			`${count} \`${kind}\` errors in the last ${Math.round(ERROR_WINDOW_MS / 60_000)} min` +
				(detail ? ` — latest: ${detail}` : ""),
		);
	}
}

/** Fire-and-forget alert delivery with per-kind cooldown. */
export function sendAlert(kind: string, text: string): void {
	if (!alertingEnabled()) return;
	const now = Date.now();
	const lastSent = lastSentByKind.get(kind) ?? 0;
	if (now - lastSent < COOLDOWN_MS) return;
	lastSentByKind.set(kind, now);

	void (async () => {
		const target = await assertSafeWebhookTarget(ALERT_WEBHOOK_URL);
		await fetchPinnedUrl(target, {
			kind: "webhook",
			method: "POST",
			headers: { "content-type": "application/json" },
			body: JSON.stringify({
				text: `:rotating_light: [sentinel] ${text}`,
				alert_kind: kind,
				at: new Date().toISOString(),
			}),
			timeoutMs: 5_000,
			maxBytes: 64 * 1024,
		});
		logger.warn({ kind, text }, "Operational alert sent");
	})().catch((err: unknown) => {
		logger.warn(
			{ kind, err: err instanceof Error ? err.message : String(err) },
			"Operational alert delivery failed",
		);
	});
}
