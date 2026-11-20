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
	<div class="scrim" id="scrim" hidden></div>
	<main class="main">
		<button class="icon-btn show-side" id="show-side" type="button" aria-label="Show sidebar" title="Show sidebar"><svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="4" width="18" height="16" rx="2"></rect><path d="M9 4v16m4-11 3 3-3 3"></path></svg></button>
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
.side-foot .link, .side-foot .fine, .side-foot .account { color: var(--side-muted); }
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
.account { display: flex; justify-content: space-between; gap: 8px; color: var(--muted); font-size: 12px; }
.account span { min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.fine { margin: 0; color: var(--muted); font-size: 12px; line-height: 1.45; }
.privacy { display: flex; flex-direction: column; gap: 6px; }
.privacy-status { font-size: 12px; line-height: 1.4; overflow-wrap: anywhere; }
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
	.row { flex-direction: column; }
}
`;
