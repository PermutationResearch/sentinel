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
 * Development data goes under ./data/dev-chat, which git ignores.
 */

// First, so a provider set in .env wins over the stand-in defaults below.
import "dotenv/config";
import { createServer } from "node:http";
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

const useStandIn =
	!process.env.FREE_CHAT_UPSTREAM_BASE_URL && !process.env.FREE_CHAT_PROVIDER;
if (useStandIn) {
	defaults.FREE_CHAT_UPSTREAM_BASE_URL = `http://127.0.0.1:${standInPort}/v1`;
	defaults.FREE_CHAT_UPSTREAM_API_KEY = "stand-in";
	defaults.FREE_CHAT_MODEL = "stand-in/not-a-model";
}
// Without SearXNG or a Brave key, web search goes to a local stand-in shaped
// like SearXNG that returns clearly labelled example results, so the search
// mode can be tried.
const searchStandInPort = port + 2;
const useSearchStandIn =
	!process.env.SEARXNG_URL && !process.env.BRAVE_SEARCH_API_KEY;
if (useSearchStandIn)
	defaults.SEARXNG_URL = `http://127.0.0.1:${searchStandInPort}`;
for (const [name, value] of Object.entries(defaults))
	process.env[name] ??= value;

if (useSearchStandIn) {
	createServer((request, response) => {
		const query =
			new URL(request.url ?? "/", "http://stand-in").searchParams.get("q") ??
			"";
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
			try {
				const body = JSON.parse(raw);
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

// Loaded after the settings above, which the app reads when it starts.
const { app } = await import("../src/index.js");
const { FREE_CHAT_RELAY, FREE_CHAT_UPSTREAM } = await import(
	"../src/config.js"
);
serve({ fetch: app.fetch, port, hostname: "127.0.0.1" });
console.log(`Chat page: http://localhost:${port}/chat`);
console.log(
	useStandIn
		? `Model: local stand-in on port ${standInPort} (not a language model)`
		: FREE_CHAT_RELAY
			? `Model: ${FREE_CHAT_RELAY.model} on ${FREE_CHAT_RELAY.kind}, encrypted in the browser`
			: FREE_CHAT_UPSTREAM
				? `Model: ${FREE_CHAT_UPSTREAM.model} at ${FREE_CHAT_UPSTREAM.baseUrl}`
				: "Model: none. Chat answers 503 until FREE_CHAT_UPSTREAM_API_KEY is set.",
);
