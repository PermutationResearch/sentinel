/**
 * The chat page: one HTML document with a root element for the React app
 * (src/chat-app/ui), its stylesheet and its script, all served from this
 * origin. The page loads nothing from anywhere else, and its content-security
 * policy (see middleware/security-headers.ts) forbids it; the one exception is
 * Cloudflare's Turnstile script when a site key is configured.
 *
 * The app and its styles are built into ui-bundle.generated.ts by
 * scripts/build-chat-ui.ts.
 */

import { CHAT_UI_CSS, CHAT_UI_JS } from "./ui-bundle.generated.js";

function escapeHtml(text: string): string {
	return text.replace(
		/[&<>"']/g,
		(char) =>
			({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
				char
			] as string,
	);
}

/** The window as people say it: "24 hours", "90 minutes". */
function windowLabel(windowMs: number): string {
	const minutes = Math.round(windowMs / 60_000);
	if (minutes % 60 === 0) {
		const hours = minutes / 60;
		return hours === 1 ? "hour" : `${hours} hours`;
	}
	return minutes === 1 ? "minute" : `${minutes} minutes`;
}

export function chatAppHtml(options: {
	name: string;
	prompts: number;
	windowMs: number;
	/** Set when chats are encrypted in the browser for a verified enclave. */
	encrypted?: { model: string };
	/** Cloudflare Turnstile site key; the bot check shows only when set. */
	turnstileSiteKey?: string;
	/** The host name passkeys are tied to; the page offers them only there. */
	passkeyHost?: string;
	/** Whether this server can search the web for the chat. */
	search?: boolean;
	/** Monthly price of the cheapest paid plan, in dollars; the offer names it. */
	plansFrom?: number;
}): string {
	const { encrypted, turnstileSiteKey, plansFrom } = options;
	const name = escapeHtml(options.name);
	const offer = `${options.prompts} free prompts every ${windowLabel(options.windowMs)}. No card.${plansFrom ? ` Plans from $${plansFrom} a month.` : ""}`;
	const data = {
		name,
		offer: escapeHtml(offer),
		encrypted: encrypted ? "true" : "false",
		model: escapeHtml(encrypted?.model ?? ""),
		"passkey-host": escapeHtml(options.passkeyHost ?? ""),
		search: options.search ? "true" : "false",
		"turnstile-site-key": escapeHtml(turnstileSiteKey ?? ""),
	};
	const attributes = Object.entries(data)
		.map(([key, value]) => `data-${key}="${value}"`)
		.join(" ");
	return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>${name}</title>
<link rel="stylesheet" href="/chat/app.css">
</head>
<body>
<div id="app" ${attributes}><noscript>${name} needs JavaScript.</noscript></div>
${turnstileSiteKey ? '<script src="https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit" async defer></script>\n' : ""}${encrypted ? '<script src="/chat/secure.js" defer></script>\n' : ""}<script src="/chat/app.js" defer></script>
</body>
</html>
`;
}

export function chatAppScript(): string {
	return CHAT_UI_JS;
}

export const CHAT_APP_CSS = CHAT_UI_CSS;
