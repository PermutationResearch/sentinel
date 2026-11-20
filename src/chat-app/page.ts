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
}): string {
	const name = escapeHtml(options.name);
	const { encrypted } = options;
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
			<div class="account">
				<span id="account"></span>
				<button class="link" id="sign-out" type="button">Sign out</button>
			</div>
			<div class="privacy"${encrypted ? "" : " hidden"}>
				<div class="privacy-status" id="privacy-status" aria-live="polite"></div>
				<details>
					<summary>What was checked</summary>
					<dl id="privacy-facts"></dl>
					<p class="fine">Checked in this browser: the hardware's signed report, the public signature on the released code, that the two match, and that the encryption key belongs to that hardware. Not checked: how recent the report is, or whether it has been revoked.</p>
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
					<form id="signup-form" class="form">
						<label for="email">Email</label>
						<div class="row">
							<input id="email" type="email" autocomplete="email" required placeholder="you@example.com">
							<button class="btn btn-primary" type="submit">Create account</button>
						</div>
					</form>
					<div class="or">or</div>
					<form id="key-form" class="form">
						<label for="key">Account key</label>
						<div class="row">
							<input id="key" type="password" autocomplete="current-password" required placeholder="Paste your key">
							<button class="btn" type="submit">Sign in</button>
						</div>
					</form>
				</div>
				<div class="reveal" id="reveal" hidden>
					<div class="label">Your account key</div>
					<code id="reveal-key"></code>
					<p class="muted">This key is the only way back into your account. Save it now. It is not shown again.</p>
					<button class="btn btn-primary" id="reveal-continue" type="button">I saved it</button>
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
	</main>
</div>
${encrypted ? '<script src="/chat/secure.js" defer></script>\n' : ""}<script src="/chat/app.js" defer></script>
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
.reveal { display: flex; flex-direction: column; gap: 10px; padding: 14px; border: 1px solid var(--line-strong); border-radius: 6px; }
.reveal code { font: 13px/1.5 var(--mono); word-break: break-all; }
.reveal .btn { align-self: flex-start; }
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
