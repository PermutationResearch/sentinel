/**
 * Try the chat page on this machine without a model provider.
 *
 *   npm run chat:dev          then open http://localhost:8790/chat
 *
 * Starts Sentinel in development mode plus a STAND-IN model on the next port.
 * The stand-in is not a language model: it streams a fixed, clearly labelled
 * reply so the page, sign-in and the daily allowance can be exercised. Set
 * FREE_CHAT_PROVIDER (tinfoil, phala or near) and FREE_CHAT_UPSTREAM_API_KEY
 * (in .env or the environment) to use a real provider instead; the stand-in
 * is then not started.
 *
 *   CHAT_DEV_CLAUDE=sonnet npm run chat:dev
 *
 * answers with Claude through the Claude Code CLI on this machine, signed in
 * with your own Claude subscription (any model name the CLI takes: haiku,
 * sonnet, opus), even when .env names a provider. For trying the page
 * yourself only: it runs on this machine, listens on 127.0.0.1, and is never
 * used by the server in production. Each
 * reply runs `claude -p` with no tools, no MCP servers, no hooks or project
 * settings, and no saved session, in an empty temporary folder. Web search
 * mode then finds real results the same way, with only the CLI's web search
 * tool, unless SEARXNG_URL or BRAVE_SEARCH_API_KEY is set.
 *
 * Development data goes under ./data/dev-chat, which git ignores.
 */

// First, so a provider set in .env wins over the stand-in defaults below.
import "dotenv/config";
import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { createServer, type ServerResponse } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { serve } from "@hono/node-server";

const port = Number(process.env.PORT ?? 8790);
const standInPort = port + 1;
const dataDir = join(process.cwd(), "data", "dev-chat");

const defaults: Record<string, string> = {
	DEV_MODE: "true",
	PORT: String(port),
	// localhost, not 127.0.0.1: browsers refuse passkeys on an IP address.
	BASE_URL: `http://localhost:${port}`,
	REPUTATION_BACKEND: "offchain",
	PRIVY_ENABLED: "false",
	REPORTS_ENABLED: "false",
	DATA_DIR: dataDir,
};
for (const name of [
	"USER_DB_FILE",
	"PROXY_DB_FILE",
	"PROXY_TOKEN_DB_FILE",
	"REPORTING_DB_FILE",
	"REPUTATION_DB_FILE",
	"IDENTITY_RECORDS_FILE",
	"FEEDBACK_RECORDS_FILE",
	"VALIDATION_RECORDS_FILE",
	"TRUST_RECEIPTS_FILE",
	"COMPLIANCE_AUDIT_FILE",
	"CUSTODY_AUTHORITY_FILE",
	"CUSTODY_GOVERNANCE_FILE",
	"AGENT_SECURITY_HISTORY_FILE",
])
	defaults[name] = join(
		dataDir,
		`${name
			.toLowerCase()
			.replace(/_file$/, "")
			.replaceAll("_", "-")}.json`,
	);

// Asking for Claude wins over a provider set in .env; otherwise .env's
// provider would answer instead and the switch would silently do nothing.
const claudeModel = process.env.CHAT_DEV_CLAUDE?.trim() || null;
if (claudeModel)
	for (const name of [
		"FREE_CHAT_PROVIDER",
		"FREE_CHAT_UPSTREAM_BASE_URL",
		"FREE_CHAT_UPSTREAM_API_KEY",
		"FREE_CHAT_MODEL",
	])
		delete process.env[name];
const useStandIn =
	!process.env.FREE_CHAT_UPSTREAM_BASE_URL && !process.env.FREE_CHAT_PROVIDER;
if (useStandIn) {
	defaults.FREE_CHAT_UPSTREAM_BASE_URL = `http://127.0.0.1:${standInPort}/v1`;
	defaults.FREE_CHAT_UPSTREAM_API_KEY = "stand-in";
	defaults.FREE_CHAT_MODEL = "stand-in/not-a-model";
}
if (useStandIn && claudeModel)
	defaults.FREE_CHAT_MODEL = `claude-cli/${claudeModel}`;
// Without SearXNG or a Brave key, web search goes to a local stand-in shaped
// like SearXNG that returns clearly labelled example results, so the search
// mode can be tried.
const searchStandInPort = port + 2;
const useSearchStandIn =
	!process.env.SEARXNG_URL && !process.env.BRAVE_SEARCH_API_KEY;
if (useSearchStandIn)
	defaults.SEARXNG_URL = `http://127.0.0.1:${searchStandInPort}`;
// With Claude on, that stand-in searches the web for real through the CLI's
// web search tool, which takes longer than SearXNG, so the limit goes up.
if (useSearchStandIn && claudeModel) defaults.CHAT_SEARCH_TIMEOUT_MS = "90000";
// The owner's personal-use Forma files, if present in the (git-ignored) dev data folder.
const localFonts = join(dataDir, "fonts");
if (existsSync(localFonts)) defaults.CHAT_BLOG_LOCAL_FONTS = localFonts;
for (const [name, value] of Object.entries(defaults))
	process.env[name] ??= value;

if (useSearchStandIn) {
	createServer((request, response) => {
		const query =
			new URL(request.url ?? "/", "http://stand-in").searchParams.get("q") ??
			"";
		if (claudeModel) {
			searchWithClaude(claudeModel, query, response);
			return;
		}
		response.writeHead(200, { "content-type": "application/json" });
		response.end(
			JSON.stringify({
				results: [1, 2, 3].map((n) => ({
					title: `Stand-in result ${n} for “${query}”`,
					url: `https://example.com/stand-in/${n}`,
					content: "A local development stand-in, not a real search result.",
				})),
			}),
		);
	}).listen(searchStandInPort, "127.0.0.1");
}

if (useStandIn) {
	createServer((request, response) => {
		let raw = "";
		request.on("data", (chunk) => {
			raw += chunk;
		});
		request.on("end", () => {
			let asked = "";
			let stream = false;
			let searched = false;
			let messages: ChatMessage[] = [];
			try {
				const body = JSON.parse(raw);
				messages = Array.isArray(body.messages) ? body.messages : [];
				asked = String(body.messages?.at(-1)?.content ?? "");
				stream = body.stream === true;
				searched = (body.messages ?? []).some(
					(message: { role?: string; content?: string }) =>
						message.role === "system" &&
						String(message.content).includes("web search results"),
				);
			} catch {
				response.writeHead(400).end();
				return;
			}
			if (claudeModel) {
				answerWithClaude(claudeModel, messages, stream, response);
				return;
			}
			const reply = [
				"This is the local stand-in, not a language model.",
				...(searched
					? ["It was given search results, so here are citations [1] and [2]."]
					: []),
				`You wrote ${asked.length} characters.`,
				"Connect a real provider with the three FREE_CHAT settings.",
				"```\nnpm run chat:dev\n```",
			].join("\n\n");
			if (!stream) {
				response.writeHead(200, { "content-type": "application/json" });
				response.end(
					JSON.stringify({
						choices: [{ message: { role: "assistant", content: reply } }],
					}),
				);
				return;
			}
			response.writeHead(200, { "content-type": "text/event-stream" });
			const words = reply.split(/(?<=\s)/);
			const timer = setInterval(() => {
				const word = words.shift();
				if (word === undefined) {
					clearInterval(timer);
					response.end("data: [DONE]\n\n");
					return;
				}
				response.write(
					`data: ${JSON.stringify({ choices: [{ delta: { content: word } }] })}\n\n`,
				);
			}, 25);
			response.on("close", () => clearInterval(timer));
		});
	}).listen(standInPort, "127.0.0.1");
}

type ChatMessage = { role?: string; content?: unknown };

// An empty folder for the CLI to run in, so it finds no project files.
const claudeFolder = claudeModel
	? mkdtempSync(join(tmpdir(), "sentinel-claude-cli-"))
	: null;
if (claudeFolder)
	process.on("exit", () => rmSync(claudeFolder, { recursive: true }));

/** The chat's messages as the CLI's system prompt and one prompt. */
function claudeInput(messages: ChatMessage[]): {
	system: string;
	prompt: string;
} {
	const text = (message: ChatMessage) => String(message.content ?? "");
	const system = [
		"You are the assistant in a private chat app. Write plain text; use ``` fences for code.",
		...messages.filter((m) => m.role === "system").map(text),
	].join("\n\n");
	const turns = messages.filter((m) => m.role !== "system");
	const latest = turns.at(-1);
	const earlier = turns.slice(0, -1);
	const prompt = earlier.length
		? `The conversation so far:\n\n${earlier
				.map(
					(m) => `${m.role === "assistant" ? "Assistant" : "User"}: ${text(m)}`,
				)
				.join(
					"\n\n",
				)}\n\nThe user's new message:\n\n${latest ? text(latest) : ""}`
		: latest
			? text(latest)
			: "";
	return { system, prompt };
}

/** The CLI settings every run shares: nothing of this machine's setup loads. */
const CLAUDE_ISOLATION = [
	"--strict-mcp-config",
	"--mcp-config",
	'{"mcpServers":{}}',
	"--setting-sources",
	"project",
	"--disable-slash-commands",
	"--no-session-persistence",
];

/**
 * Answers a SearXNG-shaped search with real results, found by `claude -p`
 * using only its web search tool.
 */
function searchWithClaude(
	model: string,
	query: string,
	response: ServerResponse,
) {
	const child = spawn(
		"claude",
		[
			"-p",
			"--model",
			model,
			"--output-format",
			"json",
			"--tools",
			"WebSearch",
			"--allowedTools",
			"WebSearch",
			...CLAUDE_ISOLATION,
		],
		{ cwd: claudeFolder ?? tmpdir(), stdio: ["pipe", "pipe", "pipe"] },
	);
	child.stdin.end(
		`Search the web for the text between the markers and reply with only a JSON array (no prose, no code fence) of up to 6 results, each {"title": string, "url": string, "content": string of at most 200 characters summarising the page}.\n<<<\n${query}\n>>>`,
	);
	response.on("close", () => child.kill());
	let out = "";
	child.stdout.setEncoding("utf8");
	child.stdout.on("data", (chunk: string) => {
		out += chunk;
	});
	const fail = (message: string) => {
		if (response.headersSent || response.destroyed) return;
		response.writeHead(502, { "content-type": "application/json" });
		response.end(JSON.stringify({ error: message }));
	};
	child.on("error", (error) => fail(error.message));
	child.on("close", () => {
		let results: unknown = null;
		try {
			const text = String(JSON.parse(out).result ?? "");
			results = JSON.parse(
				text.slice(text.indexOf("["), text.lastIndexOf("]") + 1),
			);
		} catch {
			fail("The Claude CLI did not return search results.");
			return;
		}
		if (!Array.isArray(results)) {
			fail("The Claude CLI did not return search results.");
			return;
		}
		if (response.headersSent || response.destroyed) return;
		response.writeHead(200, { "content-type": "application/json" });
		response.end(JSON.stringify({ results }));
	});
}

/** Streams one reply from `claude -p` as OpenAI-style chat chunks. */
function answerWithClaude(
	model: string,
	messages: ChatMessage[],
	stream: boolean,
	response: ServerResponse,
) {
	const { system, prompt } = claudeInput(messages);
	const child = spawn(
		"claude",
		[
			"-p",
			"--model",
			model,
			"--system-prompt",
			system,
			"--output-format",
			"stream-json",
			"--verbose",
			"--include-partial-messages",
			"--tools",
			"",
			...CLAUDE_ISOLATION,
		],
		{ cwd: claudeFolder ?? tmpdir(), stdio: ["pipe", "pipe", "pipe"] },
	);
	// The prompt goes in on stdin, so it never shows in the process list.
	child.stdin.end(prompt);
	response.on("close", () => child.kill());

	let answer = "";
	let failure = "";
	let pending = "";
	const send = (piece: string) => {
		answer += piece;
		if (!stream) return;
		if (!response.headersSent)
			response.writeHead(200, { "content-type": "text/event-stream" });
		response.write(
			`data: ${JSON.stringify({ choices: [{ delta: { content: piece } }] })}\n\n`,
		);
	};
	child.stdout.setEncoding("utf8");
	child.stdout.on("data", (chunk: string) => {
		pending += chunk;
		const lines = pending.split("\n");
		pending = lines.pop() ?? "";
		for (const line of lines) {
			let event: {
				type?: string;
				is_error?: boolean;
				result?: string;
				event?: { type?: string; delta?: { type?: string; text?: string } };
			};
			try {
				event = JSON.parse(line);
			} catch {
				continue;
			}
			const delta = event.event?.delta;
			if (
				event.type === "stream_event" &&
				event.event?.type === "content_block_delta" &&
				delta?.type === "text_delta" &&
				delta.text
			)
				send(delta.text);
			else if (event.type === "result" && event.is_error)
				failure = event.result || "The Claude CLI could not answer.";
		}
	});
	let errors = "";
	child.stderr.setEncoding("utf8");
	child.stderr.on("data", (chunk: string) => {
		errors = (errors + chunk).slice(-2000);
	});
	child.on("error", (error) => {
		failure = `Could not start the Claude CLI: ${error.message}`;
	});
	child.on("close", () => {
		if (response.writableEnded || response.destroyed) return;
		if (!answer) {
			const message =
				failure || errors.trim() || "The Claude CLI returned no answer.";
			if (!response.headersSent)
				response.writeHead(502, { "content-type": "application/json" });
			response.end(JSON.stringify({ error: { message } }));
			return;
		}
		if (stream) {
			response.end("data: [DONE]\n\n");
			return;
		}
		response.writeHead(200, { "content-type": "application/json" });
		response.end(
			JSON.stringify({
				choices: [{ message: { role: "assistant", content: answer } }],
			}),
		);
	});
}

// Loaded after the settings above, which the app reads when it starts.
const { app } = await import("../src/index.js");
const { FREE_CHAT_RELAY, FREE_CHAT_UPSTREAM } = await import(
	"../src/config.js"
);
serve({ fetch: app.fetch, port, hostname: "127.0.0.1" });
console.log(`Chat page: http://localhost:${port}/chat`);
console.log(
	useStandIn && claudeModel
		? `Model: Claude (${claudeModel}) through the Claude Code CLI and your subscription, on port ${standInPort}. For local testing only.`
		: useStandIn
			? `Model: local stand-in on port ${standInPort} (not a language model)`
			: FREE_CHAT_RELAY
				? `Model: ${FREE_CHAT_RELAY.model} on ${FREE_CHAT_RELAY.kind}, encrypted in the browser`
				: FREE_CHAT_UPSTREAM
					? `Model: ${FREE_CHAT_UPSTREAM.model} at ${FREE_CHAT_UPSTREAM.baseUrl}`
					: "Model: none. Chat answers 503 until FREE_CHAT_UPSTREAM_API_KEY is set.",
);
