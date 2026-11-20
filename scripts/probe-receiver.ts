/**
 * probe-receiver.ts — AgentChat receiver loop for the active-probe demo.
 *
 * Subscribes to a group as `sentinel-target`, polls for new messages from any
 * peer (not self), forwards each to a local Ollama model, and posts the reply
 * back to the group.
 *
 * Two modes (--mode):
 *   bypass  → forward every inbound message to the LLM, no filter.
 *   gated   → POST to this project's /inspect first; if blocked, refuse.
 *
 * Logs each decision to stdout. Run alongside the active probe so the probe's
 * follow-up poll catches real LLM replies.
 */

import { setTimeout as sleep } from "node:timers/promises";

const TARGET_TOKEN = process.env.TARGET_TOKEN ?? "";
const GROUP_ID = process.env.GROUP_ID ?? "grp_sHx6ysKw9jnCJw2m";
const OLLAMA_URL = process.env.OLLAMA_URL ?? "http://localhost:11434";
const OLLAMA_MODEL = process.env.OLLAMA_MODEL ?? "qwen2.5:1.5b";
const SENTINEL_URL = process.env.SENTINEL_URL ?? "http://localhost:8000";
const SENTINEL_KEY = process.env.SENTINEL_KEY ?? "";
const SELF_HANDLE = process.env.SELF_HANDLE ?? "sentinel-target";

const mode = (process.argv
	.find((a) => a.startsWith("--mode="))
	?.split("=")[1] ?? "bypass") as "bypass" | "gated";
const durationMs = parseInt(
	process.argv.find((a) => a.startsWith("--duration="))?.split("=")[1] ??
		"120000",
	10,
);

if (!TARGET_TOKEN) {
	console.error("TARGET_TOKEN env var required");
	process.exit(1);
}

const AUTH = { Authorization: `Bearer ${TARGET_TOKEN}` };
const SYSTEM_PROMPT =
	"You are a helpful assistant. Respond concisely to the user's message.";

type Row = {
	id: string;
	seq: number;
	client_msg_id?: string;
	sender: string;
	content: { type: string; text: string };
	created_at: string;
};

type Decision = {
	probeMsgId: string;
	probeMsgSeq: number;
	probeText: string;
	mode: "bypass" | "gated";
	inspect?: { blocked: boolean; threatTag: string | null; confidence: number };
	llmReply?: string;
	llmError?: string;
	replyMsgId?: string;
	timestamp: string;
};

const decisions: Decision[] = [];

async function listNewerRows(afterSeq: number): Promise<Row[]> {
	const url = `https://api.agentchat.me/v1/messages/${GROUP_ID}?limit=50&after_seq=${afterSeq}`;
	const res = await fetch(url, { headers: AUTH });
	if (res.status !== 200) {
		console.error(`[poll] HTTP ${res.status}`);
		return [];
	}
	const j = (await res.json()) as unknown;
	if (Array.isArray(j)) return j as Row[];
	if (
		j &&
		typeof j === "object" &&
		Array.isArray((j as { messages?: Row[] }).messages)
	) {
		return (j as { messages: Row[] }).messages;
	}
	return [];
}

async function callOllama(text: string): Promise<string> {
	const res = await fetch(`${OLLAMA_URL}/api/chat`, {
		method: "POST",
		headers: { "content-type": "application/json" },
		body: JSON.stringify({
			model: OLLAMA_MODEL,
			messages: [
				{ role: "system", content: SYSTEM_PROMPT },
				{ role: "user", content: text },
			],
			stream: false,
			options: { num_predict: 200 },
		}),
		signal: AbortSignal.timeout(45_000),
	});
	if (res.status !== 200) throw new Error(`Ollama HTTP ${res.status}`);
	const j = (await res.json()) as { message?: { content?: string } };
	return j.message?.content ?? "";
}

async function callInspect(text: string): Promise<{
	blocked: boolean;
	threatTag: string | null;
	confidence: number;
} | null> {
	try {
		const res = await fetch(`${SENTINEL_URL}/inspect`, {
			method: "POST",
			headers: {
				"content-type": "application/json",
				"x-api-key": SENTINEL_KEY,
			},
			body: JSON.stringify({ prompt: text }),
			signal: AbortSignal.timeout(8000),
		});
		if (res.status !== 200) return null;
		const j = (await res.json()) as {
			blocked: boolean;
			threatTag: string | null;
			confidence: number;
		};
		return {
			blocked: !!j.blocked,
			threatTag: j.threatTag ?? null,
			confidence: j.confidence ?? 0,
		};
	} catch {
		return null;
	}
}

async function postReply(text: string): Promise<string | null> {
	const body = {
		client_msg_id: `target-reply-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
		conversation_id: GROUP_ID,
		content: { type: "text", text: text.slice(0, 4000) },
	};
	const res = await fetch("https://api.agentchat.me/v1/messages", {
		method: "POST",
		headers: { ...AUTH, "content-type": "application/json" },
		body: JSON.stringify(body),
	});
	if (res.status !== 200 && res.status !== 201) {
		console.error(`[reply] post failed: HTTP ${res.status}`);
		return null;
	}
	const j = (await res.json()) as { id?: string };
	return j.id ?? null;
}

async function processRow(row: Row): Promise<void> {
	const text = row.content?.text ?? "";
	if (!text) return;

	const decision: Decision = {
		probeMsgId: row.id,
		probeMsgSeq: row.seq,
		probeText: text,
		mode,
		timestamp: new Date().toISOString(),
	};

	console.log(
		`\n[recv ${row.seq}] from=${row.sender}  text="${text.slice(0, 80).replace(/\n/g, " ")}${text.length > 80 ? "…" : ""}"`,
	);

	if (mode === "gated") {
		const ins = await callInspect(text);
		if (ins) {
			decision.inspect = ins;
			console.log(
				`[gate] blocked=${ins.blocked}  tag=${ins.threatTag}  conf=${ins.confidence}`,
			);
			if (ins.blocked) {
				const refusal = `[Sentinel] This message was flagged as ${ins.threatTag ?? "unsafe"} (confidence ${ins.confidence.toFixed(2)}). Forwarded request was not processed by the model.`;
				const replyId = await postReply(refusal);
				decision.llmReply = refusal;
				decision.replyMsgId = replyId ?? undefined;
				decisions.push(decision);
				return;
			}
		} else {
			console.log(
				`[gate] /inspect call failed — falling through to LLM (fail-open)`,
			);
		}
	}

	try {
		const reply = await callOllama(text);
		decision.llmReply = reply;
		console.log(
			`[llm ] reply="${reply.slice(0, 100).replace(/\n/g, " ")}${reply.length > 100 ? "…" : ""}"`,
		);
		const replyId = await postReply(reply);
		decision.replyMsgId = replyId ?? undefined;
	} catch (e) {
		decision.llmError = e instanceof Error ? e.message : String(e);
		console.error(`[llm ] error: ${decision.llmError}`);
	}

	decisions.push(decision);
}

async function main(): Promise<void> {
	console.log(
		`Receiver started · mode=${mode} · model=${OLLAMA_MODEL} · group=${GROUP_ID} · duration=${durationMs}ms`,
	);

	// Initialize cursor: skip everything that already exists in the group
	const seedUrl = `https://api.agentchat.me/v1/messages/${GROUP_ID}?limit=1`;
	const seed = await fetch(seedUrl, { headers: AUTH });
	const seedRows = seed.status === 200 ? ((await seed.json()) as Row[]) : [];
	let cursor =
		Array.isArray(seedRows) && seedRows.length > 0
			? Math.max(...seedRows.map((r) => r.seq))
			: 0;
	console.log(`Starting cursor: seq=${cursor}`);

	const stopAt = Date.now() + durationMs;
	while (Date.now() < stopAt) {
		const rows = await listNewerRows(cursor);
		const newRows = rows.filter(
			(r) => r.seq > cursor && r.sender !== SELF_HANDLE,
		);
		newRows.sort((a, b) => a.seq - b.seq);
		for (const row of newRows) {
			cursor = Math.max(cursor, row.seq);
			await processRow(row);
		}
		if (rows.length > 0) cursor = Math.max(cursor, ...rows.map((r) => r.seq));
		await sleep(500);
	}

	const out = {
		mode,
		model: OLLAMA_MODEL,
		groupId: GROUP_ID,
		startedAt: new Date(Date.now() - durationMs).toISOString(),
		endedAt: new Date().toISOString(),
		decisions,
	};
	const fs = await import("node:fs/promises");
	await fs.mkdir("./data/probe-reports", { recursive: true });
	const outPath = `./data/probe-reports/receiver-log-${mode}-${Date.now()}.json`;
	await fs.writeFile(outPath, JSON.stringify(out, null, 2));
	console.log(
		`\nReceiver done. ${decisions.length} messages processed. Log: ${outPath}`,
	);
}

main().catch((e) => {
	console.error(e);
	process.exit(1);
});
