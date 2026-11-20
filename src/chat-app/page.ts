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
<div class="app" id="app" data-state="loading" data-name="${name}" data-encrypted="${encrypted ? "true" : "false"}" data-model="${escapeHtml(encrypted?.model ?? "")}">
	<aside class="side">
		<div class="brand">${name}</div>
		<button class="btn btn-block" id="new-chat" type="button">New chat</button>
		<div class="label">Chats</div>
		<nav class="chats" id="chats" aria-label="Chats"></nav>
		<div class="side-foot">
			<div class="meter" id="allowance" aria-live="polite"></div>
			<div class="plan-line">
				<span id="plan-name"></span>
				<button class="link" id="open-plans" type="button">Plans</button>
			</div>
			<div class="account">
				<span id="account"></span>
				<button class="link" id="sign-out" type="button">Sign out</button>
			</div>
			<div class="privacy"${encrypted ? "" : " hidden"}>
				<div class="privacy-status" id="privacy-status" aria-live="polite"></div>
				<details>
					<summary>What was checked</summary>
					<dl id="privacy-facts"></dl>
					<p class="fine" id="privacy-checked"></p>
					<p class="fine" id="privacy-limits"></p>
				</details>
			</div>
			<p class="fine">${storage}</p>
			<button class="link" id="clear-chats" type="button">Delete chats from this browser</button>
		</div>
	</aside>
	<main class="main">
		<section class="auth" id="auth" hidden>
			<div class="card">
				<div class="label">Account</div>
				<h1>Sign in to chat</h1>
				<p class="muted">${escapeHtml(offer)}</p>
				<div id="auth-forms">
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
			<div class="thread" id="thread"></div>
			<div class="dock">
				<form class="composer" id="composer">
					<textarea id="prompt" rows="2" placeholder="Ask anything" aria-label="Message"></textarea>
					<button class="btn btn-primary" id="send" type="submit">Send</button>
				</form>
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
	--sans: "Geist", "Inter", ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif;
	--mono: "Geist Mono", ui-monospace, "SF Mono", SFMono-Regular, Menlo, Consolas, monospace;
}
@media (prefers-color-scheme: dark) {
	:root {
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
.app { display: grid; grid-template-columns: 264px minmax(0, 1fr); height: 100%; }
.app[data-state="loading"] .main { visibility: hidden; }
.app[data-state="auth"] .side > :not(.brand) { visibility: hidden; }

.side {
	display: flex;
	flex-direction: column;
	gap: 12px;
	min-height: 0;
	padding: 16px;
	background: var(--panel);
	border-right: 1px solid var(--line);
}
.brand { font-weight: 600; letter-spacing: -0.01em; padding: 2px 2px 6px; }
.label {
	font: 500 11px/1 var(--mono);
	letter-spacing: 0.06em;
	text-transform: uppercase;
	color: var(--muted);
}
.side > .label { margin-top: 6px; padding: 0 2px; }
.chats { flex: 1; min-height: 0; overflow-y: auto; display: flex; flex-direction: column; gap: 1px; }
.chat-row { display: flex; align-items: center; border-radius: 6px; }
.chat-row[data-active="true"] { background: var(--line); }
.chat-row:hover { background: var(--line); }
.chat-open {
	flex: 1;
	min-width: 0;
	padding: 7px 8px;
	border: 0;
	background: none;
	text-align: left;
	white-space: nowrap;
	overflow: hidden;
	text-overflow: ellipsis;
	cursor: pointer;
}
.chat-remove {
	width: 26px;
	height: 26px;
	margin-right: 2px;
	border: 0;
	border-radius: 4px;
	background: none;
	color: var(--muted);
	cursor: pointer;
	opacity: 0;
}
.chat-row:hover .chat-remove, .chat-remove:focus-visible { opacity: 1; }
.chat-remove:hover { color: var(--fg); }
.side-foot { display: flex; flex-direction: column; gap: 8px; padding-top: 12px; border-top: 1px solid var(--line); }
.meter { font: 12px/1.4 var(--mono); }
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
.account { display: flex; justify-content: space-between; gap: 8px; color: var(--muted); font-size: 12px; }
.account span { min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.fine { margin: 0; color: var(--muted); font-size: 12px; line-height: 1.45; }
.privacy { display: flex; flex-direction: column; gap: 6px; }
.privacy-status { font: 12px/1.4 var(--mono); overflow-wrap: anywhere; }
.privacy-status[data-state="verified"]::before { content: "● "; }
.privacy-status[data-state="checking"] { color: var(--muted); }
.privacy-status[data-state="failed"] { color: var(--warn); }
.privacy summary { color: var(--muted); font-size: 12px; cursor: pointer; }
.privacy dl { display: grid; grid-template-columns: auto minmax(0, 1fr); gap: 2px 10px; margin: 8px 0; font-size: 12px; }
.privacy dt { color: var(--muted); }
.privacy dd { margin: 0; font-family: var(--mono); overflow-wrap: anywhere; }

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

.main { min-width: 0; min-height: 0; display: flex; }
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
.msg, .empty, .composer, .notice { width: min(760px, 100%); margin: 0 auto; }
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
.composer { display: flex; align-items: flex-end; gap: 8px; }
textarea { min-height: 54px; max-height: 240px; padding: 9px 12px; resize: vertical; line-height: 1.5; }
.notice { min-height: 20px; padding-top: 8px; color: var(--warn); font-size: 13px; }

@media (max-width: 720px) {
	.app { grid-template-columns: 1fr; grid-template-rows: auto minmax(0, 1fr); }
	.side { border-right: 0; border-bottom: 1px solid var(--line); gap: 8px; padding: 12px 16px; }
	.chats { flex: none; max-height: 96px; }
	.fine, .side > .label { display: none; }
	.app[data-state="auth"] .side > :not(.brand) { display: none; }
	.thread { padding: 16px 16px 8px; }
	.dock { padding: 8px 16px 14px; }
	.row { flex-direction: column; }
}
`;
