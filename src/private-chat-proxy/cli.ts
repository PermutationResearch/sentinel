/**
 * The `private-chat` command, shared by the npm package (packages/private-chat)
 * and the repository's npm scripts:
 *   private-chat mcp     MCP server on stdio with the ask_privately tool
 *   private-chat proxy   local OpenAI-compatible API and Claude Code endpoint
 *   private-chat check   run the hardware check once and print what it proved
 *
 * In `mcp` mode stdout carries only JSON-RPC; everything else goes to stderr.
 */

import { randomBytes } from "node:crypto";
import { createInterface } from "node:readline";
import { createMcpHandler } from "./mcp.js";
import { createRelayClient, type RelayClient } from "./relay-client.js";
import { createProxyServer } from "./server.js";
import { type HelperSettings, helperSettings } from "./settings.js";
import { VERSION } from "./version.js";

export const USAGE = `private-chat ${VERSION}: Private Chat's confidential model from your own machine.

  private-chat mcp     MCP server (stdio) with the ask_privately tool, for Claude Code, Codex and other MCP clients
  private-chat proxy   local OpenAI-compatible API (/v1/chat/completions) and Claude Code endpoint on 127.0.0.1
  private-chat check   check the gateway's hardware once and print what was proved

Settings (environment):
  PRIVATE_CHAT_URL      your Private Chat server, https
  PRIVATE_CHAT_API_KEY  your API key; it never leaves this process
  PRIVATE_CHAT_ROOT     mcp: the only folder files may be read from (default: the current folder)
  PRIVATE_CHAT_PORT     proxy: local port (default 8788)
  PRIVATE_CHAT_MODEL    optional: the model your server serves

Every check and every encryption step runs on this machine. Tool-call names and arguments
(proxy only) are not encrypted: Phala's encryption has no sealed form for them.`;

type Env = Record<string, string | undefined>;

async function check(relay: RelayClient): Promise<number> {
	console.log("Checking the gateway's hardware on this machine…");
	try {
		for (const [label, value] of await relay.facts())
			console.log(`  ${label}: ${value}`);
		return 0;
	} catch (error) {
		console.error((error as Error).message);
		return 1;
	}
}

async function proxy(
	settings: HelperSettings,
	relay: RelayClient,
	env: Env,
): Promise<number | null> {
	if ((await check(relay)) !== 0) return 1;
	const port = Number(env.PRIVATE_CHAT_PORT ?? 8788);
	const localToken = randomBytes(24).toString("hex");
	createProxyServer({ relay, model: settings.model, localToken }).listen(
		port,
		"127.0.0.1",
		() => {
			console.log(`
Listening on http://127.0.0.1:${port}. This launch's token: ${localToken}

Any OpenAI-compatible app or SDK:
  base URL  http://127.0.0.1:${port}/v1
  API key   ${localToken}
  model     any name; the helper always uses ${settings.model}

Claude Code with this model:
  ANTHROPIC_BASE_URL=http://127.0.0.1:${port} \\
  ANTHROPIC_AUTH_TOKEN=${localToken} \\
  ANTHROPIC_MODEL=private-chat \\
  ANTHROPIC_DEFAULT_HAIKU_MODEL=private-chat \\
  CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 \\
  claude

What stays private: messages, tool results and replies are sealed to the
verified hardware. What does not: the names and arguments of tool calls travel
readable to the Private Chat server and Phala's gateway. Images are refused.
Every request counts against your Private Chat allowance.`);
		},
	);
	return null; // keeps serving until stopped
}

async function mcp(
	settings: HelperSettings,
	relay: RelayClient,
	env: Env,
): Promise<number> {
	// The hardware is checked on the first question, so a slow check never holds
	// up the client starting its servers.
	const handle = createMcpHandler({
		relay,
		model: settings.model,
		root: env.PRIVATE_CHAT_ROOT?.trim() || process.cwd(),
	});
	const write = (message: object) =>
		process.stdout.write(`${JSON.stringify(message)}\n`);
	for await (const line of createInterface({ input: process.stdin })) {
		if (!line.trim()) continue;
		let message: unknown;
		try {
			message = JSON.parse(line);
		} catch {
			write({
				jsonrpc: "2.0",
				id: null,
				error: { code: -32700, message: "Parse error" },
			});
			continue;
		}
		const reply = await handle(message as Parameters<typeof handle>[0]);
		if (reply) write(reply);
	}
	return 0;
}

/**
 * Runs one command. Resolves to an exit code, or null while a server keeps
 * running; callers set process.exitCode rather than exiting, so a running
 * server is never cut short.
 */
export async function main(args: string[], env: Env): Promise<number | null> {
	const [command] = args;
	if (
		!command ||
		command === "help" ||
		command === "--help" ||
		command === "-h"
	) {
		console.log(USAGE);
		return command ? 0 : 1;
	}
	if (command === "--version" || command === "-v") {
		console.log(VERSION);
		return 0;
	}
	if (!["mcp", "proxy", "check"].includes(command)) {
		console.error(`Unknown command: ${command}\n\n${USAGE}`);
		return 1;
	}
	let settings: HelperSettings;
	try {
		settings = helperSettings(env);
	} catch (error) {
		console.error((error as Error).message);
		return 1;
	}
	const relay = createRelayClient({ connect: settings.connect });
	if (command === "check") return check(relay);
	if (command === "proxy") return proxy(settings, relay, env);
	return mcp(settings, relay, env);
}
