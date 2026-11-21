/**
 * The chat page: one HTML document, one stylesheet, one script, all served
 * from this origin. The page loads nothing from anywhere else, and its
 * content-security policy (see middleware/security-headers.ts) forbids it.
 */

import { chatClient } from "./client.js";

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
}): string {
	const name = escapeHtml(options.name);
	const { encrypted, turnstileSiteKey } = options;
	const turnstile = turnstileSiteKey
		? `<div class="cf-turnstile" data-sitekey="${escapeHtml(turnstileSiteKey)}" data-theme="auto"></div>`
		: "";
	// Stated only for what this server does itself. The enclave's status is
	// shown beside it, live, from the browser's own check.
	const storage = encrypted
		? "Chats are saved in this browser only. Prompts and replies are encrypted here; our server relays them without a key to read them."
		: "Chats are saved in this browser only. Our server keeps no prompts or replies.";
	const offer = `${options.prompts} free prompts every ${windowLabel(options.windowMs)}. No card.`;
	const instructionsNote = encrypted
		? "Sent at the start of every chat, so you do not have to repeat yourself. Saved in this browser only, and encrypted with your prompts."
		: "Sent at the start of every chat, so you do not have to repeat yourself. Saved in this browser only; our server passes it to the model and keeps none of it.";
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
<div class="app" id="app" data-state="loading" data-name="${name}" data-encrypted="${encrypted ? "true" : "false"}" data-model="${escapeHtml(encrypted?.model ?? "")}" data-passkey-host="${escapeHtml(options.passkeyHost ?? "")}" data-search="${options.search ? "true" : "false"}">
	<aside class="side" id="side" aria-label="Chats">
		<div class="side-resize" id="side-resize" role="separator" aria-orientation="vertical" aria-label="Resize sidebar" aria-valuemin="220" aria-valuemax="400" tabindex="0" title="Drag to resize. Drag left to hide."></div>
		<div class="side-head">
			<div class="brand">${name}</div>
			<button class="icon-btn" id="hide-side" type="button" aria-label="Hide sidebar" title="Hide sidebar"><svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="4" width="18" height="16" rx="2"></rect><path d="M9 4v16m7-11-3 3 3 3"></path></svg></button>
		</div>
		<button class="new-chat" id="new-chat" type="button"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 20h8"></path><path d="M16.4 3.6a2 2 0 0 1 2.9 2.9L7.5 18.3 4 19.2l.9-3.5Z"></path></svg><span>New chat</span></button>
		<div class="side-label">Recent</div>
		<nav class="chats" id="chats" aria-label="Recent chats"></nav>
		<div class="side-foot">
			<div class="meter" id="allowance" aria-live="polite"></div>
			<div class="plan-line">
				<span id="plan-name"></span>
				<button class="link" id="open-plans" type="button">Plans</button>
			</div>
			<div class="privacy-status" id="privacy-status" aria-live="polite"${encrypted ? "" : " hidden"}></div>
			<div class="account-row">
				<span class="avatar" data-avatar aria-hidden="true"></span>
				<span class="account-email" id="account"></span>
				<button class="icon-btn" id="open-settings" type="button" aria-label="Settings" title="Settings"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="3"></circle><path d="M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.39a2 2 0 0 0-.73-2.73l-.15-.08a2 2 0 0 1-1-1.74v-.5a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.38a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2z"></path></svg></button>
			</div>
		</div>
	</aside>
	<div class="scrim" id="scrim" hidden></div>
	<main class="main">
		<button class="icon-btn show-side" id="show-side" type="button" aria-label="Show sidebar" title="Show sidebar"><svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="4" width="18" height="16" rx="2"></rect><path d="M9 4v16m4-11 3 3-3 3"></path></svg></button>
		<section class="auth" id="auth" hidden>
			<div class="card">
				<div class="label">Account</div>
				<h1>Sign in to chat</h1>
				<p class="muted">${escapeHtml(offer)}</p>
				<div id="auth-forms">
					<div class="passkey-signin" id="passkey-signin" hidden>
						<button class="btn btn-block btn-icon" id="passkey-login" type="button"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M2.586 17.414A2 2 0 0 0 2 18.828V21a1 1 0 0 0 1 1h3a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h1a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h.172a2 2 0 0 0 1.414-.586l.814-.814a6.5 6.5 0 1 0-4-4z"></path><path d="M16.5 7.5h.01"></path></svg><span>Sign in with a passkey</span></button>
						<div class="or"><span>or</span></div>
					</div>
					<form id="email-form" class="form">
						<label for="email">Email</label>
						<div class="row">
							<input id="email" type="email" autocomplete="email" required placeholder="you@example.com">
							<button class="btn btn-primary" type="submit">Email me a link</button>
						</div>
						${turnstile}
						<p class="fine">No password. New here? The link creates your account.</p>
					</form>
					<details class="key-signin">
						<summary>Use an account key instead</summary>
						<form id="key-form" class="form">
							<label for="key">Account key</label>
							<div class="row">
								<input id="key" type="password" autocomplete="current-password" required placeholder="Paste your key">
								<button class="btn" type="submit">Sign in</button>
							</div>
						</form>
					</details>
				</div>
				<div class="link-sent" id="link-sent" hidden>
					<div class="label">Check your email</div>
					<p class="muted" id="link-sent-text"></p>
					<a class="btn btn-primary" id="dev-link" hidden>Open the sign-in link (development mode)</a>
					<button class="link" id="link-again" type="button">Use another address</button>
				</div>
				<div class="error" id="auth-error" role="alert"></div>
			</div>
		</section>
		<section class="chat" id="chat" hidden>
			<div class="offer" id="passkey-offer" role="region" aria-label="Passkey" hidden>
				<div class="offer-text">
					<strong>Sign in faster next time</strong>
					<span>Save a passkey in your password manager (Google Password Manager, iCloud Keychain, 1Password…). It stays with you; we keep only its public key.</span>
				</div>
				<div class="offer-actions">
					<button class="btn btn-primary" id="offer-accept" type="button">Save a passkey</button>
					<button class="btn" id="offer-dismiss" type="button">Not now</button>
				</div>
			</div>
			<div class="thread" id="thread"></div>
			<div class="dock">
				<div class="composer-card">
					<div class="composer-strip">
						<button class="strip-upsell" id="strip-upsell" type="button" hidden><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 14a1 1 0 0 1-.78-1.63l9.9-10.2a.5.5 0 0 1 .86.46l-1.92 6.02A1 1 0 0 0 13 10h7a1 1 0 0 1 .78 1.63l-9.9 10.2a.5.5 0 0 1-.86-.46l1.92-6.02A1 1 0 0 0 11 14z"></path></svg><span id="strip-upsell-text"></span></button>
						<span class="strip-plan" id="strip-plan"></span>
						<span class="strip-mode" id="strip-mode" hidden><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="10"></circle><path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20"></path><path d="M2 12h20"></path></svg><span>Answers with links you can check</span></span>
						<button class="strip-status" id="strip-status" type="button" title="What was checked"${encrypted ? "" : " hidden"}><span class="dot" aria-hidden="true"></span><span id="strip-status-text">Checking</span></button>
					</div>
					<form class="composer" id="composer">
						<textarea id="prompt" rows="1" placeholder="Ask anything…" aria-label="Message"></textarea>
						<div class="composer-tools">
							<button class="mode-chip" id="search-mode" type="button" aria-pressed="false" title="Search the web (/)" hidden><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="10"></circle><path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20"></path><path d="M2 12h20"></path></svg><span>Search the web</span><span class="mode-off" aria-hidden="true"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M18 6 6 18"></path><path d="m6 6 12 12"></path></svg></span></button>
							<button class="send-btn" id="send" type="submit" aria-label="Send" data-state="send"><svg class="send-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="m5 12 7-7 7 7"></path><path d="M12 19V5"></path></svg><svg class="stop-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="7" y="7" width="10" height="10" rx="2"></rect></svg></button>
						</div>
					</form>
				</div>
				<div class="suggestions" id="suggestions" aria-label="Suggested prompts"></div>
				<div class="notice" id="notice" role="status"></div>
			</div>
		</section>
		<section class="plans" id="plans" hidden>
			<div class="plans-inner">
				<div class="plans-head">
					<div>
						<div class="label">Plans</div>
						<h1>More prompts every day</h1>
					</div>
					<button class="btn" id="close-plans" type="button">Back to chat</button>
				</div>
				<div class="plan-grid" id="plan-grid"></div>
				<p class="fine" id="plans-note"></p>
				<div class="error" id="plans-error" role="alert"></div>
			</div>
		</section>
	</main>
</div>
<dialog class="settings" id="settings" aria-labelledby="settings-title">
	<div class="settings-shell">
		<nav class="settings-nav" aria-label="Settings sections">
			<h2 class="settings-title" id="settings-title">Settings</h2>
			<button class="settings-tab" type="button" data-section="account"><span class="avatar" data-avatar aria-hidden="true"></span><span>Account</span></button>
			<button class="settings-tab" type="button" data-section="general"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M21 4h-7"></path><path d="M10 4H3"></path><path d="M21 12h-9"></path><path d="M8 12H3"></path><path d="M21 20h-5"></path><path d="M12 20H3"></path><path d="M14 2v4"></path><path d="M8 10v4"></path><path d="M16 18v4"></path></svg><span>General</span></button>
			<button class="settings-tab" type="button" data-section="personalization"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="7" r="4"></circle><path d="M19 21v-2a4 4 0 0 0-4-4H9a4 4 0 0 0-4 4v2"></path></svg><span>Personalization</span></button>
			<button class="settings-tab" type="button" data-section="safeguards"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"></path><path d="M12 8v4"></path><path d="M12 16h.01"></path></svg><span>Safeguards</span></button>
			<button class="settings-tab" type="button" data-section="data"><svg viewBox="0 0 24 24" aria-hidden="true"><ellipse cx="12" cy="5" rx="9" ry="3"></ellipse><path d="M3 5v14a9 3 0 0 0 18 0V5"></path><path d="M3 12a9 3 0 0 0 18 0"></path></svg><span>Data</span></button>
		</nav>
		<div class="settings-body">
			<div class="settings-top">
				<h3 id="settings-section-title">Account</h3>
				<button class="icon-btn" id="close-settings" type="button" aria-label="Close settings" title="Close"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M18 6 6 18"></path><path d="m6 6 12 12"></path></svg></button>
			</div>
			<section class="settings-panel" data-panel="account">
				<div class="setting-row">
					<div><div class="setting-name">Email</div><div class="setting-value" id="settings-email"></div></div>
				</div>
				<div class="setting-row">
					<div><div class="setting-name">Plan</div><div class="setting-value" id="settings-plan"></div></div>
					<button class="btn" id="settings-plans" type="button">See plans</button>
				</div>
				<div class="setting-block">
					<div class="setting-name">Passkeys</div>
					<p class="fine">Sign in without an emailed link. Your password manager or device keeps the passkey: Google Password Manager, iCloud Keychain, 1Password or a security key. We keep only its public key, which cannot be used to sign in.</p>
					<ul class="passkey-list" id="passkey-list"></ul>
					<p class="fine" id="passkey-unsupported" hidden>This browser cannot use passkeys on this page.</p>
					<div><button class="btn btn-icon" id="add-passkey" type="button"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M2.586 17.414A2 2 0 0 0 2 18.828V21a1 1 0 0 0 1 1h3a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h1a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h.172a2 2 0 0 0 1.414-.586l.814-.814a6.5 6.5 0 1 0-4-4z"></path><path d="M16.5 7.5h.01"></path></svg><span>Add a passkey</span></button></div>
					<div class="error" id="passkey-error" role="alert"></div>
				</div>
				<div class="setting-row">
					<div class="setting-name">Sign out of this browser</div>
					<button class="btn" id="sign-out" type="button">Sign out</button>
				</div>
			</section>
			<section class="settings-panel" data-panel="general" hidden>
				<div class="setting-row">
					<div class="setting-name" id="theme-label">Theme</div>
					<div class="segmented" role="radiogroup" aria-labelledby="theme-label">
						<label><input type="radio" name="theme" value="system"><span>System</span></label>
						<label><input type="radio" name="theme" value="light"><span>Light</span></label>
						<label><input type="radio" name="theme" value="dark"><span>Dark</span></label>
					</div>
				</div>
				<div class="setting-row">
					<div>
						<label class="setting-name" for="enter-sends">Send with Enter</label>
						<div class="fine">When off, Enter starts a new line and Cmd or Ctrl+Enter sends.</div>
					</div>
					<input class="check" id="enter-sends" type="checkbox">
				</div>
			</section>
			<section class="settings-panel" data-panel="personalization" hidden>
				<div class="setting-block">
					<label class="setting-name" for="instructions">Custom instructions</label>
					<p class="fine">${instructionsNote}</p>
					<textarea id="instructions" rows="7" maxlength="1500" placeholder="For example: I am a nurse in Montréal. Keep answers short and use metric units."></textarea>
					<div class="setting-actions">
						<span class="fine" id="instructions-count"></span>
						<button class="btn btn-primary" id="save-instructions" type="button">Save</button>
					</div>
					<div class="fine" id="instructions-status" role="status"></div>
				</div>
			</section>
			<section class="settings-panel" data-panel="safeguards" hidden>
				<div class="setting-block"${encrypted ? "" : " hidden"}>
					<div class="setting-name">Hardware check</div>
					<div class="privacy-status" id="privacy-detail-status" aria-live="polite"></div>
					<dl class="facts" id="privacy-facts"></dl>
					<p class="fine" id="privacy-checked"></p>
					<p class="fine" id="privacy-limits"></p>
				</div>
				<div class="setting-block">
					<div class="setting-name">Where your chats are kept</div>
					<p class="fine">${storage}</p>
				</div>
			</section>
			<section class="settings-panel" data-panel="data" hidden>
				<div class="setting-row">
					<div><div class="setting-name">Download your chats</div><div class="fine">A JSON file of every chat saved in this browser.</div></div>
					<button class="btn" id="export-chats" type="button">Download</button>
				</div>
				<div class="setting-row">
					<div><div class="setting-name">Delete chats from this browser</div><div class="fine">They are not kept anywhere else, so this cannot be undone.</div></div>
					<button class="btn btn-danger" id="clear-chats" type="button">Delete all</button>
				</div>
			</section>
		</div>
	</div>
</dialog>
<div class="toasts" id="toasts" aria-live="polite" aria-label="Notifications"></div>
${turnstileSiteKey ? '<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>\n' : ""}${encrypted ? '<script src="/chat/secure.js" defer></script>\n' : ""}<script src="/chat/app.js" defer></script>
</body>
</html>
`;
}

/**
 * The browser script. A development runner (tsx) wraps named functions in a
 * `__name` helper that only exists on the server, so one is declared here.
 */
export function chatAppScript(): string {
	return `"use strict";
var __name = function (target) { return target; };
(${chatClient.toString()})();
`;
}

export const CHAT_APP_CSS = `
:root {
	color-scheme: light dark;
	--bg: #ffffff;
	--panel: #fafafa;
	--fg: #0a0a0a;
	--muted: #6b6b6b;
	--line: #e5e5e5;
	--line-strong: #c9c9c9;
	--field: #ffffff;
	--invert-bg: #0a0a0a;
	--invert-fg: #ffffff;
	--warn: #b42318;
	/* Sidebar and its chat menu, matched to Research Chat. */
	--side-w: 272px;
	--side-bg: #efefee;
	--side-line: #d7d7d5;
	--side-fg: #1f1f1f;
	--side-item: #2e2e2e;
	--side-icon: #777777;
	--side-muted: #666666;
	--side-hover: rgba(0, 0, 0, 0.043);
	--side-active: rgba(0, 0, 0, 0.075);
	--menu-bg: #ffffff;
	--menu-line: rgba(0, 0, 0, 0.12);
	--menu-hover: rgba(0, 0, 0, 0.055);
	--menu-shadow: 0 10px 30px rgba(0, 0, 0, 0.14);
	--danger: #b3261e;
	--danger-hover: rgba(179, 38, 30, 0.08);
	--sans: "Geist", "Inter", ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif;
	--mono: "Geist Mono", ui-monospace, "SF Mono", SFMono-Regular, Menlo, Consolas, monospace;
}
:root[data-theme="light"] { color-scheme: light; }
:root[data-theme="dark"] {
	color-scheme: dark;
	--bg: #0a0a0a;
	--panel: #111111;
	--fg: #ededed;
	--muted: #8f8f8f;
	--line: #242424;
	--line-strong: #3a3a3a;
	--field: #0f0f0f;
	--invert-bg: #ededed;
	--invert-fg: #0a0a0a;
	--warn: #ff6b5e;
	--side-bg: #121315;
	--side-line: #303237;
	--side-fg: #e8e9eb;
	--side-item: #cfcad0;
	--side-icon: #827d84;
	--side-muted: #a1a5ad;
	--side-hover: rgba(255, 255, 255, 0.05);
	--side-active: rgba(255, 255, 255, 0.086);
	--menu-bg: #232124;
	--menu-line: rgba(255, 255, 255, 0.1);
	--menu-hover: rgba(255, 255, 255, 0.075);
	--menu-shadow: 0 10px 30px rgba(0, 0, 0, 0.45);
	--danger: #f2958e;
	--danger-hover: rgba(240, 110, 100, 0.14);
}
@media (prefers-color-scheme: dark) {
	:root:not([data-theme="light"]) {
		--bg: #0a0a0a;
		--panel: #111111;
		--fg: #ededed;
		--muted: #8f8f8f;
		--line: #242424;
		--line-strong: #3a3a3a;
		--field: #0f0f0f;
		--invert-bg: #ededed;
		--invert-fg: #0a0a0a;
		--warn: #ff6b5e;
		--side-bg: #121315;
		--side-line: #303237;
		--side-fg: #e8e9eb;
		--side-item: #cfcad0;
		--side-icon: #827d84;
		--side-muted: #a1a5ad;
		--side-hover: rgba(255, 255, 255, 0.05);
		--side-active: rgba(255, 255, 255, 0.086);
		--menu-bg: #232124;
		--menu-line: rgba(255, 255, 255, 0.1);
		--menu-hover: rgba(255, 255, 255, 0.075);
		--menu-shadow: 0 10px 30px rgba(0, 0, 0, 0.45);
		--danger: #f2958e;
		--danger-hover: rgba(240, 110, 100, 0.14);
	}
}
* { box-sizing: border-box; }
[hidden] { display: none !important; }
html, body { height: 100%; margin: 0; }
body {
	background: var(--bg);
	color: var(--fg);
	font: 14px/1.55 var(--sans);
	-webkit-font-smoothing: antialiased;
}
button, input, textarea { font: inherit; color: inherit; }
.app { display: flex; height: 100%; overflow: hidden; --side-ease: cubic-bezier(0.2, 0.8, 0.2, 1); }
.app[data-state="loading"] .main { visibility: hidden; }
.app[data-state="auth"] .side > :not(.side-head) { visibility: hidden; }
.label {
	font: 500 11px/1 var(--mono);
	letter-spacing: 0.06em;
	text-transform: uppercase;
	color: var(--muted);
}

/* Sidebar, laid out like Research Chat's: name and hide button, New chat,
   Recent, then one row per chat with a menu for rename, pin and delete. */
.side {
	flex: none;
	width: var(--side-w);
	display: flex;
	flex-direction: column;
	min-height: 0;
	padding: 17px 8px 10px;
	background: var(--side-bg);
	color: var(--side-fg);
	border-right: 1px solid var(--side-line);
	transition: margin-left 0.2s var(--side-ease), visibility 0s linear 0s;
}
.app.side-collapsed .side { margin-left: calc(-1 * var(--side-w)); visibility: hidden; transition: margin-left 0.2s var(--side-ease), visibility 0s linear 0.2s; }
.app:not(.side-ready) .side { transition: none; }
/* The edge: drag to resize, drag left past half the minimum to hide.
   While dragging, the edge follows the pointer with no animation; hiding or
   showing during the drag slides. */
.side { position: relative; }
.side-resize { position: absolute; z-index: 5; top: 0; right: -5px; bottom: 0; width: 10px; cursor: col-resize; touch-action: none; }
.side-resize::after { content: ""; position: absolute; top: 0; bottom: 0; left: 4px; width: 1px; background: transparent; transition: background 0.12s; }
.side-resize:hover::after, .side-resize:focus-visible::after, .app.is-resizing .side-resize::after { background: var(--side-muted); }
.side-resize:focus-visible { outline: none; }
.app.side-collapsed:not(.is-resizing) .side-resize { display: none; }
.app.side-collapsed.is-resizing .side-resize { visibility: visible; right: -10px; }
.app.is-resizing { cursor: col-resize; user-select: none; -webkit-user-select: none; }
.app.is-resizing .side { transition: none; }
.app.is-resizing.side-animating .side { transition: margin-left 0.2s var(--side-ease), visibility 0s linear 0s; }
.app.is-resizing.side-animating.side-collapsed .side { transition: margin-left 0.2s var(--side-ease), visibility 0s linear 0.2s; }
.side-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 0 0 8px; }
.brand { min-width: 0; padding: 0 6px; font-size: 14px; font-weight: 600; letter-spacing: -0.025em; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.icon-btn {
	flex: none;
	display: grid;
	place-items: center;
	width: 26px;
	height: 26px;
	padding: 5px;
	border: 0;
	border-radius: 6px;
	background: none;
	color: var(--side-muted);
	cursor: pointer;
}
.icon-btn:hover { background: var(--side-hover); color: var(--side-fg); }
.icon-btn svg, .new-chat svg, .chat-open svg, .chat-more svg, .chat-menu-item svg {
	flex: none;
	fill: none;
	stroke: currentColor;
	stroke-width: 1.6;
	stroke-linecap: round;
	stroke-linejoin: round;
}
.icon-btn svg { width: 16px; height: 16px; }
.new-chat {
	display: flex;
	align-items: center;
	gap: 9px;
	width: 100%;
	min-height: 38px;
	margin: 4px 0 12px;
	padding: 9px 12px;
	border: 1px solid var(--side-line);
	border-radius: 6px;
	background: none;
	color: var(--side-fg);
	font: 500 12px/1.3 var(--sans);
	text-align: left;
	cursor: pointer;
}
.new-chat svg { width: 16px; height: 16px; color: var(--side-icon); }
.new-chat:hover { background: var(--side-hover); }
.side-label { padding: 6px 8px 4px; color: var(--side-muted); font-size: 11px; font-weight: 500; letter-spacing: 0.03em; }
.chats { flex: 1; min-height: 0; overflow-y: auto; display: flex; flex-direction: column; }
.chat-row { position: relative; }
.chat-open, .chat-rename {
	display: flex;
	align-items: center;
	gap: 8px;
	width: 100%;
	height: 28px;
	padding: 0 30px 0 12px;
	border: 0;
	border-radius: 5px;
	background: none;
	color: var(--side-item);
	font-size: 12px;
	text-align: left;
	cursor: pointer;
}
.chat-open svg { width: 14px; height: 14px; color: var(--side-icon); }
.chat-open span { min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.chat-open:hover { background: var(--side-hover); color: var(--side-fg); }
.chat-row[data-active="true"] .chat-open { background: var(--side-active); color: var(--side-fg); }
.chat-row[data-pinned="true"] .chat-open svg { color: var(--side-muted); }
.chat-rename { padding: 0 12px; background: var(--side-active); color: var(--side-fg); cursor: text; outline: 1px solid var(--side-line); }
.chat-more {
	position: absolute;
	top: 50%;
	right: 4px;
	transform: translateY(-50%);
	display: grid;
	place-items: center;
	width: 22px;
	height: 22px;
	padding: 0;
	border: 0;
	border-radius: 5px;
	background: none;
	color: var(--side-icon);
	cursor: pointer;
	opacity: 0;
	transition: opacity 0.12s, background 0.12s;
}
.chat-more svg { width: 16px; height: 16px; stroke-width: 2.6; }
.chat-row:hover .chat-more, .chat-row:focus-within .chat-more, .chat-more[aria-expanded="true"] { opacity: 1; }
.chat-more:hover, .chat-more[aria-expanded="true"] { background: var(--side-hover); color: var(--side-fg); }
.chat-menu {
	position: fixed;
	z-index: 40;
	min-width: 184px;
	padding: 4px;
	border: 1px solid var(--menu-line);
	border-radius: 8px;
	background: var(--menu-bg);
	color: var(--side-fg);
	box-shadow: var(--menu-shadow);
	font-size: 13px;
}
.chat-menu-item {
	display: flex;
	align-items: center;
	gap: 9px;
	width: 100%;
	height: 28px;
	padding: 0 9px;
	border: 0;
	border-radius: 5px;
	background: none;
	color: inherit;
	text-align: left;
	cursor: pointer;
}
.chat-menu-item svg { width: 14px; height: 14px; stroke-width: 1.7; color: var(--side-icon); }
.chat-menu-item:hover, .chat-menu-item:focus-visible { background: var(--menu-hover); outline: none; }
.chat-menu-item:hover svg, .chat-menu-item:focus-visible svg { color: inherit; }
.chat-menu-item.danger { color: var(--danger); }
.chat-menu-item.danger svg { color: currentColor; }
.chat-menu-item.danger:hover, .chat-menu-item.danger:focus-visible { background: var(--danger-hover); }
.chat-menu-item:disabled { opacity: 0.45; cursor: default; background: none; }
.chat-menu-sep { height: 1px; margin: 4px 6px; background: var(--menu-line); }
.show-side { display: none; position: absolute; top: 10px; left: 12px; z-index: 5; color: var(--muted); }
.show-side:hover { background: var(--line); color: var(--fg); }
.app.side-collapsed .show-side { display: grid; }
.app.side-collapsed .plans { padding-top: 52px; }
.scrim { position: fixed; inset: 0; z-index: 30; background: rgba(0, 0, 0, 0.4); }
.side-foot { display: flex; flex-direction: column; gap: 8px; margin-top: 8px; padding: 12px 8px 2px; border-top: 1px solid var(--side-line); }
.side-foot .link, .side-foot .fine { color: var(--side-muted); }
.account-row { display: flex; align-items: center; gap: 8px; margin: 2px -4px 0; }
.account-email { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; color: var(--side-muted); font-size: 12px; }
.avatar {
	flex: none;
	display: grid;
	place-items: center;
	width: 20px;
	height: 20px;
	border-radius: 50%;
	background: var(--invert-bg);
	color: var(--invert-fg);
	font-size: 11px;
	font-weight: 600;
	line-height: 1;
	text-transform: uppercase;
}
.side-foot .link:hover { color: var(--side-fg); }
.meter { font-size: 12px; line-height: 1.4; }
.meter[data-empty="true"] { color: var(--warn); }
.plan-line { display: flex; justify-content: space-between; gap: 8px; font-size: 12px; }
.plans { flex: 1; overflow-y: auto; padding: 32px 24px; }
.plans-inner { width: min(760px, 100%); margin: 0 auto; display: flex; flex-direction: column; gap: 16px; }
.plans-head { display: flex; justify-content: space-between; align-items: flex-end; gap: 12px; flex-wrap: wrap; }
.plans-head h1 { margin: 6px 0 0; font-size: 24px; line-height: 1.2; letter-spacing: -0.02em; font-weight: 600; }
.plan-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 12px; }
.plan-card { display: flex; flex-direction: column; gap: 10px; padding: 16px; border: 1px solid var(--line-strong); border-radius: 6px; }
.plan-card[data-current="true"] { border-color: var(--fg); }
.plan-card .plan-title { font-weight: 600; }
.plan-card .plan-price { font: 500 20px/1.2 var(--mono); }
.plan-card .plan-detail { color: var(--muted); font-size: 13px; flex: 1; }
.fine { margin: 0; color: var(--muted); font-size: 12px; line-height: 1.45; }
.privacy-status { font-size: 12px; line-height: 1.4; overflow-wrap: anywhere; }
.privacy-status[data-state="verified"]::before { content: "● "; }
.privacy-status[data-state="checking"] { color: var(--muted); }
.privacy-status[data-state="failed"] { color: var(--warn); }
.facts { display: grid; grid-template-columns: auto minmax(0, 1fr); gap: 4px 12px; margin: 4px 0; font-size: 12px; }
.facts dt { color: var(--muted); }
.facts dd { margin: 0; font-family: var(--mono); overflow-wrap: anywhere; }

/* Settings: a window with a section menu on the left (224px, 40px rows,
   20px icons, 12px padding) and the chosen section on the right. */
.settings {
	width: min(820px, calc(100vw - 32px));
	height: min(600px, calc(100dvh - 32px));
	padding: 0;
	border: 1px solid var(--line-strong);
	border-radius: 12px;
	background: var(--bg);
	color: var(--fg);
	box-shadow: var(--menu-shadow);
}
.settings::backdrop { background: rgba(0, 0, 0, 0.5); }
.settings-shell { display: flex; height: 100%; }
.settings-nav {
	flex: none;
	width: 224px;
	display: flex;
	flex-direction: column;
	gap: 2px;
	padding: 16px 8px;
	background: var(--side-bg);
	border-right: 1px solid var(--side-line);
	overflow-y: auto;
}
.settings-title { margin: 0 0 10px; padding: 0 12px; font-size: 14px; font-weight: 600; letter-spacing: -0.01em; color: var(--side-fg); }
.settings-tab {
	display: flex;
	align-items: center;
	gap: 10px;
	width: 100%;
	height: 40px;
	padding: 0 12px;
	border: 0;
	border-radius: 10px;
	background: none;
	color: var(--side-item);
	font-size: 14px;
	text-align: left;
	cursor: pointer;
}
.settings-tab svg { flex: none; width: 20px; height: 20px; fill: none; stroke: currentColor; stroke-width: 1.6; stroke-linecap: round; stroke-linejoin: round; color: var(--side-icon); }
.settings-tab .avatar { width: 20px; height: 20px; }
.settings-tab:hover { background: var(--side-hover); color: var(--side-fg); }
.settings-tab[aria-current="page"] { background: var(--side-active); color: var(--side-fg); font-weight: 500; }
.settings-tab[aria-current="page"] svg { color: var(--side-fg); }
.settings-body { flex: 1; min-width: 0; overflow-y: auto; padding: 18px 28px 28px; }
.settings-top { display: flex; align-items: center; justify-content: space-between; gap: 12px; padding-bottom: 8px; }
.settings-top h3 { margin: 0; font-size: 18px; font-weight: 600; letter-spacing: -0.015em; }
.settings-top .icon-btn { color: var(--muted); }
.settings-top .icon-btn:hover { background: var(--line); color: var(--fg); }
.settings-panel { display: flex; flex-direction: column; }
.setting-row { display: flex; align-items: center; justify-content: space-between; gap: 16px; padding: 14px 0; border-bottom: 1px solid var(--line); }
.setting-block { display: flex; flex-direction: column; gap: 8px; padding: 14px 0; border-bottom: 1px solid var(--line); }
.setting-name { font-weight: 500; }
.setting-value { color: var(--muted); font-size: 13px; overflow-wrap: anywhere; }
.setting-actions { display: flex; align-items: center; justify-content: space-between; gap: 12px; }
#instructions { min-height: 140px; }
.segmented { display: inline-flex; padding: 2px; border: 1px solid var(--line-strong); border-radius: 8px; }
.segmented label { position: relative; padding: 5px 12px; border-radius: 6px; font-size: 13px; cursor: pointer; }
.segmented input { position: absolute; opacity: 0; pointer-events: none; }
.segmented label:has(input:checked) { background: var(--invert-bg); color: var(--invert-fg); }
.segmented label:has(input:focus-visible) { outline: 2px solid var(--fg); outline-offset: 1px; }
.check { width: 18px; height: 18px; accent-color: var(--fg); cursor: pointer; }
.passkey-list { display: flex; flex-direction: column; margin: 0; padding: 0; list-style: none; }
.passkey-list:empty { display: none; }
.passkey-item { display: flex; align-items: center; justify-content: space-between; gap: 12px; padding: 10px 12px; border: 1px solid var(--line); border-radius: 8px; }
.passkey-item + .passkey-item { margin-top: 6px; }
.passkey-item .fine { margin-top: 2px; }
.btn-icon { display: inline-flex; align-items: center; justify-content: center; gap: 8px; }
.btn-icon svg { width: 16px; height: 16px; fill: none; stroke: currentColor; stroke-width: 1.7; stroke-linecap: round; stroke-linejoin: round; }
.btn-danger { color: var(--danger); }
.btn-danger:hover { border-color: var(--danger); }
.passkey-signin { display: flex; flex-direction: column; gap: 14px; }
.passkey-signin .or { display: flex; align-items: center; gap: 10px; }
.passkey-signin .or::before, .passkey-signin .or::after { content: ""; flex: 1; height: 1px; background: var(--line); }
.offer {
	flex: none;
	display: flex;
	flex-wrap: wrap;
	align-items: center;
	justify-content: space-between;
	gap: 12px;
	width: min(760px, calc(100% - 48px));
	margin: 16px auto 0;
	padding: 12px 14px;
	border: 1px solid var(--line-strong);
	border-radius: 8px;
}
.offer-text { display: flex; flex-direction: column; gap: 2px; min-width: 0; flex: 1 1 320px; font-size: 13px; }
.offer-text span { color: var(--muted); }
.offer-actions { display: flex; gap: 8px; }

.btn {
	height: 34px;
	padding: 0 12px;
	border: 1px solid var(--line-strong);
	border-radius: 6px;
	background: var(--field);
	font-weight: 500;
	white-space: nowrap;
	cursor: pointer;
}
.btn:hover { border-color: var(--fg); }
.btn-primary { background: var(--invert-bg); border-color: var(--invert-bg); color: var(--invert-fg); }
.btn-primary:hover { opacity: 0.88; }
.btn-block { width: 100%; }
.link { padding: 0; border: 0; background: none; color: var(--muted); font-size: 12px; text-align: left; text-decoration: underline; text-underline-offset: 2px; cursor: pointer; }
.link:hover { color: var(--fg); }
:focus-visible { outline: 2px solid var(--fg); outline-offset: 2px; }

.main { position: relative; flex: 1; min-width: 0; min-height: 0; display: flex; }
.auth { flex: 1; display: grid; place-items: center; padding: 24px; }
.card { width: min(440px, 100%); display: flex; flex-direction: column; gap: 14px; }
.card h1 { margin: 0; font-size: 24px; line-height: 1.2; letter-spacing: -0.02em; font-weight: 600; }
.muted { margin: 0; color: var(--muted); }
#auth-forms { display: flex; flex-direction: column; gap: 14px; }
.form { display: flex; flex-direction: column; gap: 6px; }
.form label { font-size: 12px; color: var(--muted); }
.row { display: flex; gap: 8px; }
input, textarea {
	width: 100%;
	border: 1px solid var(--line-strong);
	border-radius: 6px;
	background: var(--field);
}
input { height: 34px; padding: 0 10px; }
input:focus, textarea:focus { outline: none; border-color: var(--fg); }
.or { font: 11px/1 var(--mono); color: var(--muted); text-transform: uppercase; letter-spacing: 0.06em; }
.link-sent { display: flex; flex-direction: column; gap: 10px; padding: 14px; border: 1px solid var(--line-strong); border-radius: 6px; }
.link-sent .btn { align-self: flex-start; display: inline-flex; align-items: center; text-decoration: none; }
.key-signin summary { color: var(--muted); font-size: 12px; cursor: pointer; }
.key-signin .form { margin-top: 10px; }
.error { min-height: 20px; color: var(--warn); font-size: 13px; }

.chat { flex: 1; min-width: 0; display: flex; flex-direction: column; }
.thread { flex: 1; min-height: 0; overflow-y: auto; padding: 28px 24px 12px; }
.msg, .empty, .composer-card, .suggestions, .notice { width: min(760px, 100%); margin: 0 auto; }
.msg { padding: 14px 0; border-top: 1px solid var(--line); }
.msg:first-child { border-top: 0; }
.who { margin-bottom: 6px; font: 500 11px/1 var(--mono); letter-spacing: 0.06em; text-transform: uppercase; color: var(--muted); }
.prose { white-space: pre-wrap; overflow-wrap: anywhere; }
.prose + .prose, .prose + .code, .code + .prose { margin-top: 10px; }
.code {
	margin: 0;
	padding: 12px 14px;
	overflow-x: auto;
	border: 1px solid var(--line);
	border-radius: 6px;
	background: var(--panel);
	font: 12.5px/1.6 var(--mono);
}
.typing { color: var(--muted); font: 12px/1 var(--mono); }
.empty { height: 100%; display: flex; flex-direction: column; justify-content: center; gap: 6px; }
.empty-title { font-size: 24px; letter-spacing: -0.02em; font-weight: 600; }
.empty-note { color: var(--muted); }
.dock { padding: 12px 24px 20px; }
textarea { min-height: 54px; max-height: 240px; padding: 9px 12px; resize: vertical; line-height: 1.5; }

/* The composer: a card with a status strip on top and the message box below,
   then starter prompts under a new chat. */
.composer-card { padding: 4px; border: 1px solid var(--line); border-radius: 16px; background: var(--panel); }
.composer-strip { display: flex; align-items: center; gap: 12px; min-height: 30px; padding: 4px 10px 6px; font-size: 12px; color: var(--muted); }
.strip-upsell, .strip-status { display: inline-flex; align-items: center; gap: 8px; padding: 0; border: 0; background: none; color: inherit; font-size: 12px; cursor: pointer; }
.strip-upsell svg { width: 14px; height: 14px; fill: none; stroke: currentColor; stroke-width: 1.7; stroke-linejoin: round; }
.strip-upsell:hover, .strip-status:hover { color: var(--fg); }
.strip-upsell { min-width: 0; text-align: left; }
.strip-upsell span { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.strip-upsell svg { flex: none; }
.strip-plan { min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.strip-status { margin-left: auto; flex: none; }
.dot { width: 7px; height: 7px; border-radius: 50%; background: var(--muted); }
.strip-status[data-state="verified"] .dot { background: #3fb950; box-shadow: 0 0 0 3px rgba(63, 185, 80, 0.16); }
.strip-status[data-state="failed"] { color: var(--warn); }
.strip-status[data-state="failed"] .dot { background: var(--warn); }
.composer {
	display: flex;
	flex-direction: column;
	gap: 4px;
	padding: 6px 6px 6px 14px;
	border: 1px solid var(--line-strong);
	border-radius: 12px;
	background: var(--field);
}
.composer:focus-within { border-color: var(--muted); }
.composer textarea {
	min-height: 32px;
	max-height: 200px;
	padding: 6px 0;
	border: 0;
	border-radius: 0;
	background: none;
	resize: none;
	line-height: 1.45;
}
.composer textarea:focus { outline: none; }
.composer-tools { display: flex; align-items: center; gap: 8px; margin-left: -8px; }
.composer-tools .send-btn { margin-left: auto; }
/* Search mode: a chip in the toolbar; on, it says what answers will carry. */
.mode-chip {
	display: inline-flex;
	align-items: center;
	gap: 6px;
	height: 30px;
	padding: 0 10px;
	border: 1px solid var(--line);
	border-radius: 999px;
	background: none;
	color: var(--muted);
	font-size: 12px;
	cursor: pointer;
}
.mode-chip svg { width: 14px; height: 14px; flex: none; fill: none; stroke: currentColor; stroke-width: 1.7; stroke-linecap: round; stroke-linejoin: round; }
.mode-chip:hover { color: var(--fg); border-color: var(--line-strong); }
.mode-chip[aria-pressed="true"] { border-color: #3b82f6; color: var(--fg); background: rgba(59, 130, 246, 0.1); }
.mode-chip[aria-pressed="true"] > svg { color: #3b82f6; }
.mode-off { display: none; margin-right: -4px; color: var(--muted); }
.mode-chip[aria-pressed="true"] .mode-off { display: inline-flex; }
.strip-mode { display: inline-flex; align-items: center; gap: 8px; min-width: 0; }
.strip-mode svg { width: 14px; height: 14px; flex: none; fill: none; stroke: #3b82f6; stroke-width: 1.7; }
.composer-card[data-mode="search"] :is(.strip-upsell, .strip-plan) { display: none; }

/* A search answer: its steps while it works, then one folded tool-call row,
   the answer with numbered citations, and the sources it used. */
.steps { display: flex; flex-direction: column; gap: 6px; margin: 0 0 10px; padding: 0; list-style: none; }
.step { display: flex; align-items: flex-start; gap: 10px; font-size: 13px; color: var(--muted); }
.step-icon { flex: none; display: grid; place-items: center; width: 16px; height: 16px; margin-top: 2px; }
.step-icon svg { width: 14px; height: 14px; fill: none; stroke: currentColor; stroke-width: 2.4; stroke-linecap: round; stroke-linejoin: round; }
.step[data-status="pending"] .step-icon::before { content: ""; width: 6px; height: 6px; border-radius: 50%; background: var(--line-strong); }
.step[data-status="running"] .step-icon::before { content: ""; width: 12px; height: 12px; border: 2px solid var(--line-strong); border-top-color: var(--fg); border-radius: 50%; animation: spin 0.8s linear infinite; }
.step[data-status="running"] { color: var(--fg); }
.step[data-status="done"] .step-icon { color: #3fb950; }
.step-detail { display: block; margin-top: 2px; font: 12px/1.4 var(--mono); color: var(--muted); overflow-wrap: anywhere; }
@keyframes spin { to { transform: rotate(360deg); } }
.tool-call {
	display: inline-flex;
	align-items: center;
	gap: 8px;
	max-width: 100%;
	height: 30px;
	margin-bottom: 10px;
	padding: 0 10px;
	border: 1px solid var(--line);
	border-radius: 8px;
	background: var(--panel);
	color: var(--muted);
	font-size: 12px;
	cursor: pointer;
}
.tool-call svg { width: 14px; height: 14px; flex: none; fill: none; stroke: currentColor; stroke-width: 1.7; stroke-linecap: round; stroke-linejoin: round; }
.tool-call > svg:first-child { color: #3b82f6; }
.tool-call strong { color: var(--fg); font-weight: 500; white-space: nowrap; }
.tool-call .tool-detail { min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-family: var(--mono); }
.tool-call .tool-result { white-space: nowrap; }
.tool-call .chevron { transition: transform 0.15s; }
.tool-call[aria-expanded="true"] .chevron { transform: rotate(90deg); }
.tool-call:hover { border-color: var(--line-strong); color: var(--fg); }
.cite {
	display: inline-block;
	margin: 0 1px;
	padding: 0 4px;
	border-radius: 4px;
	background: var(--line);
	color: var(--fg);
	font: 500 10px/1.6 var(--mono);
	vertical-align: 2px;
	text-decoration: none;
}
.cite:hover { background: var(--line-strong); }
.sources { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 12px; }
.source {
	display: inline-flex;
	align-items: center;
	gap: 6px;
	max-width: 260px;
	padding: 4px 8px;
	border: 1px solid var(--line);
	border-radius: 6px;
	color: var(--fg);
	font-size: 12px;
	text-decoration: none;
}
.source:hover { border-color: var(--line-strong); }
.source-n { flex: none; font: 500 11px var(--mono); color: var(--muted); }
.source-title { min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.source-host { flex: none; color: var(--muted); }

/* Toasts: what an action did, with Undo or Retry where it makes sense. */
.toasts { position: fixed; top: 16px; right: 16px; z-index: 60; display: flex; flex-direction: column; gap: 8px; width: min(340px, calc(100vw - 32px)); pointer-events: none; }
.toast {
	display: flex;
	align-items: center;
	gap: 10px;
	min-height: 52px;
	padding: 8px 8px 8px 12px;
	border: 1px solid var(--menu-line);
	border-radius: 12px;
	background: var(--menu-bg);
	color: var(--side-fg);
	box-shadow: var(--menu-shadow);
	pointer-events: auto;
	animation: toast-in 0.2s ease-out;
}
.toast-icon { flex: none; display: grid; place-items: center; width: 20px; height: 20px; }
.toast-icon svg { width: 18px; height: 18px; fill: none; stroke: currentColor; stroke-width: 2.2; stroke-linecap: round; stroke-linejoin: round; }
.toast[data-status="loading"] .toast-icon::before { content: ""; width: 14px; height: 14px; border: 2px solid var(--line-strong); border-top-color: var(--fg); border-radius: 50%; animation: spin 0.8s linear infinite; }
.toast[data-status="success"] .toast-icon { color: #3fb950; }
.toast[data-status="error"] .toast-icon { color: var(--danger); }
.toast-text { flex: 1; min-width: 0; display: flex; flex-direction: column; }
.toast-text strong { font-size: 13px; font-weight: 500; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.toast-text span { font-size: 12px; color: var(--side-muted); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.toast-action { flex: none; height: 28px; padding: 0 12px; border: 1px solid var(--menu-line); border-radius: 999px; background: none; color: inherit; font-size: 12px; font-weight: 500; cursor: pointer; }
.toast-action:hover { background: var(--menu-hover); }
.toast-close { flex: none; display: grid; place-items: center; width: 24px; height: 24px; padding: 0; border: 0; border-radius: 6px; background: none; color: var(--side-muted); cursor: pointer; }
.toast-close svg { width: 14px; height: 14px; fill: none; stroke: currentColor; stroke-width: 2; stroke-linecap: round; }
.toast-close:hover { background: var(--menu-hover); color: var(--side-fg); }
@keyframes toast-in { from { opacity: 0; transform: translateY(-6px); } }
@media (prefers-reduced-motion: reduce) {
	.toast { animation: none; }
	.step[data-status="running"] .step-icon::before, .toast[data-status="loading"] .toast-icon::before { animation-duration: 2.4s; }
}
.send-btn {
	flex: none;
	display: grid;
	place-items: center;
	width: 32px;
	height: 32px;
	padding: 0;
	border: 0;
	border-radius: 8px;
	background: var(--invert-bg);
	color: var(--invert-fg);
	cursor: pointer;
}
.send-btn svg { width: 16px; height: 16px; fill: none; stroke: currentColor; stroke-width: 2; stroke-linecap: round; stroke-linejoin: round; }
.send-btn .stop-icon { fill: currentColor; stroke: none; }
.send-btn[data-state="send"] .stop-icon, .send-btn[data-state="stop"] .send-icon { display: none; }
.send-btn:disabled { opacity: 0.35; cursor: default; }
.suggestions { display: flex; flex-wrap: wrap; gap: 8px; padding-top: 12px; }
.suggestions:empty { display: none; }
.chip {
	display: inline-flex;
	align-items: center;
	gap: 8px;
	height: 34px;
	padding: 0 12px;
	border: 1px solid var(--line);
	border-radius: 8px;
	background: var(--panel);
	color: var(--fg);
	font-size: 13px;
	cursor: pointer;
	white-space: nowrap;
}
.chip svg { width: 15px; height: 15px; flex: none; fill: none; stroke: var(--muted); stroke-width: 1.7; stroke-linecap: round; stroke-linejoin: round; }
.chip:hover { border-color: var(--line-strong); }
.chip:hover svg { stroke: var(--fg); }
.chip-more { width: 34px; padding: 0; justify-content: center; }
.notice { min-height: 20px; padding-top: 8px; color: var(--warn); font-size: 13px; }

@media (max-width: 720px) {
	/* Settings fill the screen; the section menu becomes a row of tabs. */
	.settings { width: 100vw; max-width: 100vw; height: 100dvh; max-height: 100dvh; margin: 0; border: 0; border-radius: 0; }
	.settings-shell { flex-direction: column; }
	.settings-nav { width: auto; flex-direction: row; gap: 4px; padding: 10px 8px; border-right: 0; border-bottom: 1px solid var(--side-line); overflow-x: auto; overflow-y: hidden; }
	.settings-title { display: none; }
	.settings-tab { width: auto; flex: none; height: 36px; }
	.settings-body { padding: 14px 16px 24px; }
	.setting-row { flex-wrap: wrap; }
	.offer { width: calc(100% - 32px); margin-top: 52px; }
	/* On a phone the sidebar is a drawer over the page, opened from the top-left button. */
	.side {
		position: fixed;
		inset: 0 auto 0 0;
		z-index: 31;
		width: min(var(--side-w), 85vw);
		margin-left: 0;
		visibility: hidden;
		transform: translateX(-100%);
		transition: transform 0.2s var(--side-ease), visibility 0s linear 0.2s;
	}
	.app.side-collapsed .side { margin-left: 0; }
	.app.side-open .side { visibility: visible; transform: none; transition: transform 0.2s var(--side-ease), visibility 0s; }
	.app.side-open.is-resizing .side { transition: none; }
	/* On the open drawer the edge sits just outside it, wide enough for a thumb. */
	.side-resize { right: -24px; width: 24px; }
	.side-resize::after { left: 0; }
	.app:not(.side-open) .side-resize { display: none; }
	.show-side { display: grid; }
	.app[data-state="auth"] .show-side { display: none; }
	.thread { padding: 48px 16px 8px; }
	.plans { padding-top: 52px; }
	.dock { padding: 8px 16px 14px; }
	.suggestions { flex-wrap: nowrap; overflow-x: auto; scrollbar-width: none; }
	.row { flex-direction: column; }
}
`;
