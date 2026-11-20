/**
 * Optional Cloudflare Turnstile verification for abuse-prone unauthenticated routes.
 * Enable with TURNSTILE_SECRET_KEY; clients send the token as `captchaToken` (e.g. on POST /auth/register).
 */

import { getErrorMessage } from "./utils/errors.js";

type SiteverifyResponse = { success?: boolean; "error-codes"?: string[] };

export async function verifyTurnstileIfConfigured(
	token: string | undefined,
): Promise<{ ok: true } | { ok: false; error: string }> {
	const secret = process.env.TURNSTILE_SECRET_KEY?.trim();
	if (!secret) return { ok: true };

	if (!token?.trim()) {
		return {
			ok: false,
			error: "captchaToken required (Turnstile is enabled for this deployment)",
		};
	}

	try {
		const body = new URLSearchParams();
		body.set("secret", secret);
		body.set("response", token.trim());
		const r = await fetch(
			"https://challenges.cloudflare.com/turnstile/v0/siteverify",
			{
				method: "POST",
				headers: { "Content-Type": "application/x-www-form-urlencoded" },
				body,
				signal: AbortSignal.timeout(10_000),
			},
		);
		const j = (await r.json()) as SiteverifyResponse;
		if (j.success) return { ok: true };
		const codes = j["error-codes"]?.join(", ") ?? "unknown";
		return { ok: false, error: `Turnstile verification failed (${codes})` };
	} catch (e: unknown) {
		return { ok: false, error: getErrorMessage(e) };
	}
}
