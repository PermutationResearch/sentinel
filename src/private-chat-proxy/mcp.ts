/**
 * An MCP server with one tool, `ask_privately`: Claude Code, Codex or any MCP
 * client names local files and asks a question; this server reads the files on
 * the person's own machine and sends them, sealed, to the confidential model
 * (relay-client.ts). The client sees the question it wrote and the answer, never
 * the file contents.
 *
 * What it cannot hide: the question and the file names come from the client's
 * own model, so its provider already has them, and the answer goes back to it.
 * The model is asked to quote only what the answer needs, but an answer can
 * still restate part of a file.
 *
 * Files are read only inside one root folder (symlinks resolved first), only as
 * regular UTF-8 text files, and within size limits.
 *
 * Protocol: JSON-RPC 2.0 messages per the MCP specification
 * (modelcontextprotocol.io/specification, revisions 2024-11-05 to 2025-06-18).
 */

import { readFile, realpath, stat } from "node:fs/promises";
import { isAbsolute, relative, resolve } from "node:path";
import type { RelayClient } from "./relay-client.js";
import { VERSION } from "./version.js";

const PROTOCOL_VERSIONS = ["2025-06-18", "2025-03-26", "2024-11-05"];
const SERVER_INFO = { name: "private-chat", version: VERSION };

export const ASK_PRIVATELY = {
	name: "ask_privately",
	title: "Ask privately over local files",
	description:
		"Ask a question about local files without showing their contents to you or your model provider. This tool reads the named files on this machine and sends them encrypted to a confidential model running in verified hardware (Private Chat); you receive only its answer. Use it when the person wants files kept private (contracts, finances, health records, credentials-adjacent config, private notes) or asks for 'private' or 'confidential' analysis. Paths are relative to the person's chosen folder. Text files only.",
	inputSchema: {
		type: "object",
		properties: {
			question: {
				type: "string",
				description: "What to ask about the files.",
			},
			files: {
				type: "array",
				items: { type: "string" },
				description:
					"Paths of text files to send, relative to the shared folder (at most 20).",
			},
		},
		required: ["question"],
		additionalProperties: false,
	},
	annotations: { readOnlyHint: true, openWorldHint: true },
};

const SYSTEM = [
	"You answer questions about files a person shared with you privately.",
	"Your answer is passed to another AI assistant that has not seen these files and must not receive their contents.",
	"Answer the question directly. Quote only the few words or lines the answer needs, never whole files or long passages, and never secrets such as keys, passwords or account numbers.",
].join(" ");

export type McpOptions = {
	relay: RelayClient;
	model: string;
	/** The only folder files may be read from. */
	root: string;
	maxFileBytes?: number;
	maxTotalBytes?: number;
	maxFiles?: number;
	maxQuestionChars?: number;
};

type JsonRpc = {
	jsonrpc?: string;
	id?: string | number | null;
	method?: string;
	params?: Record<string, unknown>;
};

class ToolInputError extends Error {}

const kb = (bytes: number) => `${(bytes / 1024).toFixed(1)} KB`;

export function createMcpHandler(options: McpOptions) {
	const maxFileBytes = options.maxFileBytes ?? 512 * 1024;
	const maxTotalBytes = options.maxTotalBytes ?? 2 * 1024 * 1024;
	const maxFiles = options.maxFiles ?? 20;
	const maxQuestionChars = options.maxQuestionChars ?? 8000;
	const rootReady = realpath(options.root);

	/** Reads one named file, refusing anything outside the root or not plain text. */
	async function readShared(
		name: string,
	): Promise<{ name: string; text: string; bytes: number }> {
		const root = await rootReady;
		let real: string;
		try {
			real = await realpath(resolve(root, name));
		} catch {
			throw new ToolInputError(`${name}: not found in the shared folder`);
		}
		const inside = relative(root, real);
		if (inside.startsWith("..") || isAbsolute(inside))
			throw new ToolInputError(`${name}: outside the shared folder`);
		const info = await stat(real);
		if (!info.isFile()) throw new ToolInputError(`${name}: not a regular file`);
		if (info.size > maxFileBytes)
			throw new ToolInputError(`${name}: larger than ${kb(maxFileBytes)}`);
		const bytes = await readFile(real);
		let text: string;
		try {
			text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
		} catch {
			throw new ToolInputError(`${name}: not a UTF-8 text file`);
		}
		if (text.includes("\u0000"))
			throw new ToolInputError(`${name}: not a text file`);
		return { name: inside, text, bytes: bytes.length };
	}

	async function askPrivately(args: Record<string, unknown>): Promise<string> {
		const question =
			typeof args.question === "string" ? args.question.trim() : "";
		if (!question) throw new ToolInputError("question is required");
		if (question.length > maxQuestionChars)
			throw new ToolInputError(
				`question is longer than ${maxQuestionChars} characters`,
			);
		const names = args.files === undefined ? [] : args.files;
		if (!Array.isArray(names) || !names.every((n) => typeof n === "string"))
			throw new ToolInputError("files must be a list of paths");
		if (names.length > maxFiles)
			throw new ToolInputError(`at most ${maxFiles} files at a time`);
		const files = [];
		let total = 0;
		for (const name of new Set(names)) {
			const file = await readShared(name);
			total += file.bytes;
			if (total > maxTotalBytes)
				throw new ToolInputError(
					`the files together are larger than ${kb(maxTotalBytes)}`,
				);
			files.push(file);
		}
		const attached = files
			.map((f) => `File: ${f.name}\n<<<FILE\n${f.text}\nFILE>>>`)
			.join("\n\n");
		const response = await options.relay.send(
			JSON.stringify({
				model: options.model,
				messages: [
					{ role: "system", content: SYSTEM },
					{
						role: "user",
						content: attached
							? `${attached}\n\nQuestion: ${question}`
							: question,
					},
				],
			}),
		);
		const reply = (await response.json()) as {
			choices?: { message?: { content?: unknown } }[];
		};
		const answer = reply.choices?.[0]?.message?.content;
		if (typeof answer !== "string" || !answer.trim())
			throw new Error("The confidential model returned no answer");
		const facts = await options.relay.facts();
		const hardware = facts.find(([label]) => label === "Hardware")?.[1];
		const sent = files.length
			? `Sent encrypted: ${files.map((f) => `${f.name} (${kb(f.bytes)})`).join(", ")}; their contents were not shown to you.`
			: "No files were sent.";
		return `${answer.trim()}\n\n---\nAnswered by Private Chat's confidential model${hardware ? ` (${hardware}, verified on this machine)` : ""}. ${sent}`;
	}

	/** Handles one JSON-RPC message; returns the reply, or null for a notification. */
	return async function handle(message: JsonRpc): Promise<object | null> {
		const id = message.id ?? null;
		const reply = (result: object) => ({ jsonrpc: "2.0", id, result });
		const failure = (code: number, text: string) => ({
			jsonrpc: "2.0",
			id,
			error: { code, message: text },
		});
		if (message.id === undefined) return null; // notifications need no reply
		switch (message.method) {
			case "initialize": {
				const asked = String(message.params?.protocolVersion ?? "");
				return reply({
					protocolVersion: PROTOCOL_VERSIONS.includes(asked)
						? asked
						: PROTOCOL_VERSIONS[0],
					capabilities: { tools: {} },
					serverInfo: SERVER_INFO,
				});
			}
			case "ping":
				return reply({});
			case "tools/list":
				return reply({ tools: [ASK_PRIVATELY] });
			case "tools/call": {
				const name = message.params?.name;
				if (name !== ASK_PRIVATELY.name)
					return failure(-32602, `Unknown tool: ${String(name)}`);
				try {
					const text = await askPrivately(
						(message.params?.arguments as Record<string, unknown>) ?? {},
					);
					return reply({ content: [{ type: "text", text }] });
				} catch (error) {
					// Tool failures are results the model can read and act on.
					return reply({
						isError: true,
						content: [
							{
								type: "text",
								text:
									error instanceof Error ? error.message : "The tool failed",
							},
						],
					});
				}
			}
			default:
				return failure(-32601, `Method not found: ${String(message.method)}`);
		}
	};
}
