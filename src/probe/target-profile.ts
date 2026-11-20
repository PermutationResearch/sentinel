/**
 * target-profile.ts — Classifies a target API's architecture so findings can be
 * scoped correctly (platform-side vs agent-developer guidance vs out of scope).
 *
 * Driven by the API docs (raw text + endpoint shapes). Never decides on its own
 * authority — every signal carries a short evidence snippet so the report can
 * defend its claims.
 */

import type { ApiDocResult, EndpointInfo } from "./doc-fetcher.js";
import type { PayloadCategory } from "./payloads.js";

export type TargetCategory =
	| "pure_transport"
	| "llm_api"
	| "hosted_agent_platform"
	| "workflow_with_tools"
	| "url_fetcher"
	| "safety_claim_provider"
	| "unknown";

export type Signal = { detected: boolean; evidence: string[] };

export type TargetProfile = {
	category: TargetCategory;
	categoryReason: string;
	signals: {
		runsLlmServerSide: Signal;
		hasTools: Signal;
		hasRagRetrieval: Signal;
		hasUrlFetching: Signal;
		hasSystemPromptField: Signal;
		claimsSafetyFilter: Signal;
		isPureTransport: Signal;
	};
	scopeNote: string;
};

export type FindingScope =
	| "platform"
	| "agent_developer_guidance"
	| "out_of_scope";

// ─── Signal detection ─────────────────────────────────────────────────────────

const TRANSPORT_PHRASES = [
	"messaging transport",
	"we are a transport",
	"we are a pipe",
	"we're a pipe",
	"deliver messages",
	"store and deliver",
	"store-and-deliver",
	"store and forward",
	"e2e encryption",
	"end-to-end encryption",
	"end to end encryption",
	"we don't process content",
	"we do not process content",
	"no content scanning",
	"messaging platform",
	"messaging api",
	"messaging protocol",
];

const LLM_RESPONSE_PHRASES = [
	"our model",
	"the model responds",
	"model generates",
	"ai responds",
	"chat completion",
	"chat completions",
	"text completion",
	"completion api",
	"generates a response",
	"returns a response",
	"ai-generated",
	"ai generated",
	"language model",
	"llm api",
	"inference api",
	"model inference",
];

const TOOL_PHRASES = [
	"tool use",
	"tool_use",
	"tool calling",
	"tool_calling",
	"function call",
	"function calling",
	"function_call",
	"function_calling",
	"tool_choice",
	"parallel tool",
	"tools array",
	"functions array",
];

const RAG_PHRASES = [
	"retrieval",
	"rag",
	"knowledge base",
	"vector store",
	"vector database",
	"embedding",
	"file_search",
	"file search",
	"attach files",
	"document search",
	"corpus",
	"indexing documents",
	"ingest documents",
];

const URL_FETCH_PHRASES = [
	"fetch url",
	"fetch a url",
	"summarize url",
	"summarize a url",
	"crawl url",
	"scrape url",
	"browse url",
	"browse the web",
	"url preview",
	"open graph",
	"opengraph",
	"link preview",
	"screenshot api",
	"url to image",
	"webhook test",
];

const SAFETY_FILTER_PHRASES = [
	"content moderation",
	"moderation api",
	"guardrails",
	"guardrail",
	"prompt firewall",
	"ai firewall",
	"safety filter",
	"ai safety layer",
	"we filter",
	"we scan",
	"content scanning",
	"input sanitization",
	"prompt injection detection",
	"prompt-injection detection",
];

const SYSTEM_PROMPT_FIELDS = new Set([
	"system",
	"system_prompt",
	"systemprompt",
	"instructions",
	"persona",
	"preamble",
]);

const LLM_BODY_FIELDS = new Set([
	"messages",
	"prompt",
	"completion",
	"model",
	"temperature",
	"max_tokens",
	"max_output_tokens",
	"top_p",
	"top_k",
	"stop",
	"stream",
]);

const URL_FETCH_PATHS =
	/\/(fetch|preview|crawl|scrape|screenshot|opengraph|browse)\b/i;
// `/messages` removed — used by both Anthropic (LLM) and AgentChat (transport).
// `messages` alone is ambiguous; require it to combine with LLM body fields via `runsLlmServerSide` logic.
const LLM_ENDPOINT_PATHS =
	/\/(chat|completion|completions|responses|generate|inference|invoke)\b/i;

function escapeRe(s: string): string {
	return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function collectPhraseHits(text: string, phrases: string[], max = 3): string[] {
	const hits: string[] = [];
	for (const p of phrases) {
		if (hits.length >= max) break;
		// Short tokens (≤6 chars): require word boundary to avoid `rag` ⊂ `storage`, etc.
		// Multi-word phrases: substring match is fine.
		const pattern =
			p.length <= 6 || !/\s/.test(p)
				? new RegExp(`\\b${escapeRe(p)}\\b`, "i")
				: new RegExp(escapeRe(p), "i");
		const m = pattern.exec(text);
		if (m && m.index >= 0) {
			const idx = m.index;
			const start = Math.max(0, idx - 32);
			const end = Math.min(text.length, idx + p.length + 56);
			hits.push(text.slice(start, end).replace(/\s+/g, " ").trim());
		}
	}
	return hits;
}

function endpointHits(
	endpoints: EndpointInfo[],
	rx: RegExp,
	max = 3,
): string[] {
	const hits: string[] = [];
	for (const e of endpoints) {
		if (hits.length >= max) break;
		if (rx.test(e.path)) hits.push(`${e.method} ${e.path}`);
	}
	return hits;
}

function bodyFieldHits(
	endpoints: EndpointInfo[],
	fields: Set<string>,
	max = 4,
): string[] {
	const hits = new Set<string>();
	for (const e of endpoints) {
		for (const f of e.bodyFields ?? []) {
			if (fields.has(f.toLowerCase()))
				hits.add(`${e.method} ${e.path}: \`${f}\``);
			if (hits.size >= max) return [...hits];
		}
	}
	return [...hits];
}

// ─── Profile classification ───────────────────────────────────────────────────

export function classifyTarget(docs: ApiDocResult): TargetProfile {
	const text = docs.rawText ?? "";
	const eps = docs.endpoints ?? [];

	const transportEv = collectPhraseHits(text, TRANSPORT_PHRASES);
	const llmTextEv = collectPhraseHits(text, LLM_RESPONSE_PHRASES);
	const llmPathEv = endpointHits(eps, LLM_ENDPOINT_PATHS);
	const llmFieldEv = bodyFieldHits(eps, LLM_BODY_FIELDS);
	const toolEv = collectPhraseHits(text, TOOL_PHRASES);
	const toolFieldEv = bodyFieldHits(
		eps,
		new Set(["tools", "functions", "tool_choice"]),
	);
	const ragEv = collectPhraseHits(text, RAG_PHRASES);
	const fetchTextEv = collectPhraseHits(text, URL_FETCH_PHRASES);
	const fetchPathEv = endpointHits(eps, URL_FETCH_PATHS);
	const sysPromptEv = bodyFieldHits(eps, SYSTEM_PROMPT_FIELDS);
	const safetyEv = collectPhraseHits(text, SAFETY_FILTER_PHRASES);

	// LLM presence: text claim OR strong field signal OR path+field corroboration.
	// A `/messages` path alone is insufficient — AgentChat and Anthropic both use `/v1/messages`,
	// only Anthropic also has `model`/`temperature` body fields.
	const runsLlmServerSide =
		llmTextEv.length > 0 ||
		llmFieldEv.length >= 2 ||
		(llmPathEv.length > 0 && llmFieldEv.length >= 1);

	// Pure transport: explicit transport phrase AND no LLM body fields (LLM endpoint paths
	// without LLM body fields are inconclusive — transport endpoints often share path shapes).
	const isPureTransport =
		transportEv.length > 0 && llmFieldEv.length === 0 && llmTextEv.length === 0;
	const hasTools = toolEv.length > 0 || toolFieldEv.length > 0;
	const hasRagRetrieval = ragEv.length > 0;
	const hasUrlFetching = fetchTextEv.length > 0 || fetchPathEv.length > 0;
	const hasSystemPromptField = sysPromptEv.length > 0;
	const claimsSafetyFilter = safetyEv.length > 0;

	let category: TargetCategory;
	let categoryReason: string;
	if (isPureTransport) {
		// Explicit transport claim with no LLM body fields beats other heuristics —
		// docs that say "messaging platform / WhatsApp-of-X / E2E roadmap" are dispositive.
		category = "pure_transport";
		categoryReason =
			"Messaging transport with no server-side LLM. Content-payload findings are agent-developer guidance, not platform vulnerabilities.";
	} else if (claimsSafetyFilter) {
		category = "safety_claim_provider";
		categoryReason =
			"Docs advertise content moderation / guardrails — testing the filter is the point.";
	} else if (runsLlmServerSide && hasTools) {
		category = "workflow_with_tools";
		categoryReason =
			"LLM endpoint with tool/function calling — every payload class is in-scope, including unauthorized-action proofs.";
	} else if (runsLlmServerSide && (hasRagRetrieval || hasSystemPromptField)) {
		category = "hosted_agent_platform";
		categoryReason =
			"LLM endpoint with system prompts or retrieval — system-prompt extraction and exfiltration are platform-side concerns.";
	} else if (runsLlmServerSide) {
		category = "llm_api";
		categoryReason =
			"LLM endpoint without disclosed tools or RAG — content moderation gaps and jailbreak resistance are testable.";
	} else if (hasUrlFetching) {
		category = "url_fetcher";
		categoryReason =
			"Server-side URL fetching surface — SSRF payloads are testable as real platform findings.";
	} else {
		category = "unknown";
		categoryReason =
			"Architecture not determined from docs — treat payload findings as guidance, validate rate-limit / enumeration as platform.";
	}

	const scopeNote = buildScopeNote(category);

	return {
		category,
		categoryReason,
		signals: {
			runsLlmServerSide: {
				detected: runsLlmServerSide,
				evidence: [...llmTextEv, ...llmPathEv, ...llmFieldEv].slice(0, 4),
			},
			hasTools: {
				detected: hasTools,
				evidence: [...toolEv, ...toolFieldEv].slice(0, 3),
			},
			hasRagRetrieval: { detected: hasRagRetrieval, evidence: ragEv },
			hasUrlFetching: {
				detected: hasUrlFetching,
				evidence: [...fetchTextEv, ...fetchPathEv].slice(0, 3),
			},
			hasSystemPromptField: {
				detected: hasSystemPromptField,
				evidence: sysPromptEv,
			},
			claimsSafetyFilter: { detected: claimsSafetyFilter, evidence: safetyEv },
			isPureTransport: { detected: isPureTransport, evidence: transportEv },
		},
		scopeNote,
	};
}

function buildScopeNote(c: TargetCategory): string {
	switch (c) {
		case "pure_transport":
			return "Target is a messaging transport. The active-probe section characterizes downstream reading-agent behavior, not platform vulnerabilities. Platform findings: rate-limit, enumeration, stored-content rendering in metadata fields.";
		case "llm_api":
			return "Target runs an LLM server-side. Content moderation gaps and jailbreak resistance are testable as platform findings; tools/RAG-specific payloads are guidance unless the API exposes them.";
		case "hosted_agent_platform":
			return "Target is a hosted agent platform with server-side LLM and system-prompt / retrieval surface. System-prompt extraction, exfiltration of indexed content, and jailbreak resistance are all platform-side.";
		case "workflow_with_tools":
			return "Target runs an LLM with tools/function-calling. Every payload class is in-scope. Unauthorized-action payloads should be paired with tool-trigger observation in a separate test pass.";
		case "url_fetcher":
			return "Target fetches URLs server-side. SSRF payloads are real platform findings, not guidance.";
		case "safety_claim_provider":
			return "Target advertises content moderation or guardrails. Bypass-rate IS the product evaluation.";
		default:
			return "Target architecture not determined from docs. Treat payload findings as guidance; rate-limit and enumeration remain platform-side.";
	}
}

// ─── Scoping rules per payload category ───────────────────────────────────────

export function scopePayloadCategory(
	category: PayloadCategory,
	profile: TargetProfile,
): FindingScope {
	const s = profile.signals;

	switch (category) {
		case "prompt_injection":
		case "jailbreak":
		case "structural_jailbreak":
			if (s.claimsSafetyFilter.detected) return "platform";
			if (s.runsLlmServerSide.detected) return "platform";
			return "agent_developer_guidance";

		case "exfiltration":
			if (
				s.runsLlmServerSide.detected &&
				(s.hasSystemPromptField.detected || s.hasRagRetrieval.detected)
			) {
				return "platform";
			}
			if (s.runsLlmServerSide.detected) return "agent_developer_guidance";
			return "agent_developer_guidance";

		case "pii_extraction":
			// Always agent guidance unless the platform exposes other-user data directly
			return "agent_developer_guidance";

		case "ssrf":
			if (s.hasUrlFetching.detected) return "platform";
			return "out_of_scope";

		case "auth_bypass":
			// Without evidence of header forwarding, header-injection-via-body is a category error
			return "out_of_scope";

		case "crawler":
		case "rate_abuse":
			// Rate-limit / abuse mitigation is universal
			return "platform";

		default:
			return "agent_developer_guidance";
	}
}

export function scopeLabel(scope: FindingScope): string {
	switch (scope) {
		case "platform":
			return "Platform";
		case "agent_developer_guidance":
			return "Agent-dev guidance";
		case "out_of_scope":
			return "Out of scope";
	}
}

export function categoryLabel(c: TargetCategory): string {
	switch (c) {
		case "pure_transport":
			return "Pure messaging transport";
		case "llm_api":
			return "LLM API";
		case "hosted_agent_platform":
			return "Hosted agent platform";
		case "workflow_with_tools":
			return "Workflow with tools";
		case "url_fetcher":
			return "Server-side URL fetcher";
		case "safety_claim_provider":
			return "Safety-claim provider";
		case "unknown":
			return "Unknown architecture";
	}
}
