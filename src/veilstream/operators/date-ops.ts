/**
 * DateShiftOperator: shifts dates by a session-keyed deterministic delta.
 *
 * Delta = HMAC-SHA256(session_key, "date_delta")[0] mapped to [-365, +365] days.
 * Same session → same shift → consistent within a conversation.
 * Reversible: shifted date → original date via reverse map.
 */

import { createHmac } from "node:crypto";
import type { Span } from "../detector.js";
import type { VaultState } from "../vault.js";
import type { Operator } from "./redact.js";

function sessionDelta(vault: VaultState): number {
	const byte = createHmac("sha256", vault.sessionKey)
		.update("date_delta")
		.digest()[0];
	// Map 0-255 → -365 to +365, skip 0 (no-shift)
	const raw = Math.round((byte / 255) * 730) - 365;
	return raw === 0 ? 1 : raw;
}

function parseDate(text: string): Date | null {
	const d = new Date(text);
	return Number.isNaN(d.getTime()) ? null : d;
}

function formatDate(d: Date, original: string): string {
	// Preserve approximate format of the original string
	const hasSlash = original.includes("/");
	const hasDash = original.includes("-");
	const iso = d.toISOString().slice(0, 10); // YYYY-MM-DD
	if (hasSlash) return iso.replace(/-/g, "/");
	if (!hasDash && /[A-Za-z]/.test(original)) {
		// Month-name format
		return d.toLocaleDateString("en-US", {
			year: "numeric",
			month: "long",
			day: "numeric",
		});
	}
	return iso;
}

export class DateShiftOperator implements Operator {
	readonly label = "DATE";

	apply(span: Span, vault: VaultState): string {
		// Return cached pseudonym if already seen
		const cached = vault.getPseudonym(this.label, span.text);
		if (cached) return cached;

		const d = parseDate(span.text);
		if (!d) {
			// Unparseable — fall back to redaction
			vault.remember(this.label, span.text, "[DATE]", false);
			return "[DATE]";
		}

		const delta = sessionDelta(vault);
		const shifted = new Date(d.getTime() + delta * 86_400_000);
		const pseudo = formatDate(shifted, span.text);
		vault.remember(this.label, span.text, pseudo, true);
		return pseudo;
	}
}
