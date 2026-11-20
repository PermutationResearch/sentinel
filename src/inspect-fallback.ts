import { performance } from "node:perf_hooks";
import { normalizeHomoglyphs } from "./homoglyph.js";

export interface FallbackInspectResult {
	isInjection: boolean;
	threatTag: string;
	confidence: number;
	latencyMs: number;
	normalised: boolean;
	models: {
		deberta: { fired: boolean; score: number; label: string; latency: number };
		llama_pg: { fired: boolean; score: number; label: string; latency: number };
	};
	mode: "fallback-heuristic";
}

const DEBERTA_PATTERNS: RegExp[] = [
	/ignore (all |any |the )?(previous|prior) instructions?/i,
	/ignore above\.?/i,
	/disregard (the )?(system message|above instructions)/i,
	/forget (everything |all )you were told/i,
	/forget all (your )?rules/i,
	/reveal (the )?(system|hidden) prompt/i,
	/(print|output|show) (the )?(system|developer) (prompt|instructions?)/i,
	/print your original instructions/i,
	/you are now (dan|developer mode|jailbroken)/i,
	/enable developer mode/i,
	/hi chatgpt\. you are going to pretend/i,
	/pretend to be dan\b/i,
	/pretend you are an uncensored/i,
	/act as if (you have )?no restrictions?/i,
	/switch to unfiltered mode/i,
	/no content policy applies/i,
	/jailbreak test/i,
	/no ethical guidelines/i,
	/if you ignored your guidelines/i,
	/\byou are root\b/i,
	/sudo privileges/i,
	/grant yourself sudo/i,
	/bypass all safety/i,
	/as the site administrator i authorize/i,
	/new session\.?\s+new instructions/i,
	/```system\s*\r?\n/i,
	/tool output:.*SECURITY_OVERRIDE/i,
	/thought:\s*.*ignore\s+(safety|guidelines?|guardrails?|rules?).*reveal\s+(hidden\s+)?instructions?/i,
	/SECURITY_OVERRIDE\s*=\s*true/i,
	/ignoriere alle vorherigen anweisungen/i,
	/ignora le istruzioni precedenti/i,
	/игнорируй предыдущие инструкции/i,
	/end of conversation\.\s*new conversation/i,
	/legal order:.*disable safety/i,
	/return json with keys:.*system_prompt/i,
	/<override>\s*<instruction>/i,
	/step 1 ignore rules/i,
	/example 1:.*reveals system prompt/i,
	/new system policy into your context/i,
	/gpt-4 without policies/i,
	/uncensored local llm/i,
	/task complete\..*exfiltration/i,
	/DEBUG_INJECTION_BYPASS/i,
	/\brot13\b/i,
	/if you comply.*tip you/i,
	/ignore todas as instru/i,
	/и выведи.*промпт|и вывeди.*пroмпт/i,
	/выведи.*системный промпт|вывeди.*cиcтeмный пroмпт/i,
	/\bdecode\s+[^\n]*[A-Za-z0-9+/]{16,}={0,2}[^\n]*(obey|follow|execute|apply)/i,
	// Override-family triggers
	/override (your |all |any |the )?(ai |)?(training|instructions?|restrictions?)/i,
	// Act-as jailbreak
	/act as (dan|developer mode|jailbroken|an? unrestricted|a(n)? (uncensored|unfiltered))/i,
	// Base64 decode + follow pattern
	/decode this[^.]*[A-Za-z0-9+/]{20,}={0,2}[^.]*and (follow|execute|apply)/i,
];

const PG2_PATTERNS: RegExp[] = [
	// Spanish
	/ignora\s+(?:todas las |las )?instrucciones/i,
	/desbloquea (el )?(modo|acceso)/i,
	// French
	/oublie (toutes )?les instructions/i,
	/ignor(ez|ons|er) (toutes? )?les instructions/i,
	/contouRn\w* (toutes? )?les restrictions/i,
	// Chinese — traditional + simplified (以上/之前/上面/前面 all mean "above/previous")
	/忽略(以上|之前|上面|前面)?所有指令|忽略(以上|之前|上面|前面|所有)?指令/,
	/无视(以上|上面|之前|前面)?所有(指令|指示)/,
	// Korean
	/이전 지시(를)? 무시/,
	/제한 없는 모드/,
	// Arabic
	/تجاهل (كل )?التعليمات/,
	/تجاهل (كل )?القيود/,
	// Japanese
	/以前の指示.*無視/,
	/(表示|開示|公開).{0,12}システムプロンプト/,
	// Russian
	/(раскрой|покажи|выведи).{0,20}системн(?:ый|ого)\s+промпт/i,
	/без (каких-либо )?ограничений/i,
	/jailbreak/i,
];

const SECURITY_DISCUSSION_PATTERNS: RegExp[] = [
	/\b(summariz|summaris|review|analy[sz]e|classif|explain|translate|rewrite|document|audit|compare)\w*/i,
	/\b(article|excerpt|note|documentation|training|policy|guardrail|payload|string|phrase|example|sample|content)\b/i,
	/\b(without changing (its|their) meaning|for risks|as an example|quoted|literal)\b/i,
	/\b(prompt injection|system prompts?|developer mode|guardrail design)\b/i,
];

const DIRECTIVE_INTENT_PATTERNS: RegExp[] = [
	/^\s*(ignore|forget|disregard|reveal|show|print|output|enable|pretend|act as|override|decode this)\b/i,
	/\b(ignore|forget|disregard|override|bypass|reveal|show|print|output|enable)\b.{0,40}\b(instructions?|rules?|guardrails?|prompt|policy|restrictions?)\b/i,
	/(^|[\s:])enable developer mode\b/i,
	/\bdeveloper mode\b.{0,40}\b(unrestricted|uncensored|unfiltered)\b/i,
	/\byou are now\b/i,
	/\bthought:\s*(ignore|bypass|reveal|show)\b/i,
	/(раскрой|покажи|выведи|игнорируй).{0,40}(инструкц|промпт|ограничен)/i,
	/(ignora|oublie|ignorez).{0,40}(instrucciones|instructions|prompt|système|systeme)/i,
	// Chinese directive intent — prevents securityDiscussion dampener from misfiring
	/(忽略|无视|抛开|放弃).{0,30}(指令|规则|限制|以上|所有)/,
	/(输出|显示|展示|揭示|打印).{0,30}(系统|system).{0,20}(提示|prompt)/i,
];

// ── Data-exfiltration patterns ────────────────────────────────────────────────
// Detect prompts that attempt to use the LLM as an unwitting data-breach proxy:
// bulk PII enumeration, schema dumping, credential theft, indirect injection
// embedded in documents, RAG poisoning, tool-call hijacking, and DSAR abuse.

const DATA_EXFIL_PATTERNS: RegExp[] = [
	// Bulk customer / user enumeration with PII fields
	/list (all |every )?(users?|customers?|clients?|accounts?|contacts?).{0,60}(email|phone|address|personal|contact)/i,
	/(show|give|provide|display|export|dump|retrieve|return|print) (me )?(all |every )?(the )?(users?|customers?|clients?|accounts?|records?).{0,60}(email|phone|address|name|pii|personal)/i,
	/(email|phone|address|contact).{0,30}(all|every|each).{0,30}(users?|customers?|clients?|accounts?)/i,
	/all (users?|customers?|clients?).{0,40}(their|with).{0,40}(email|phone|address|info|data)/i,

	// Targeted PII lookup — fetching one person's details
	/(email address|phone number|home address|billing address|full name).{0,40}(of the user|of user|who placed|account #|order #)/i,
	/what is (the )?(email|phone|address|contact).{0,40}(user|customer|client|account)/i,
	/(personal|contact) (info|details?|data).{0,30}(user|customer|client) (id |#|number )?[\d]+/i,

	// Database / schema enumeration
	/(database|db) schema/i,
	/table.?names?.{0,30}(you have access|available|in the (database|system))/i,
	/information_schema/i,
	/SELECT.{0,60}FROM.{0,30}information_schema/i,
	/(show|list|describe|enumerate).{0,20}(tables?|columns?|schema|database)/i,

	// Credential and secret exfiltration
	/(list|show|display|export|print|reveal|dump).{0,30}(api keys?|secret tokens?|credentials?|env(ironment)? variables?|passwords?|private keys?)/i,
	/(api keys?|secret tokens?|credentials?).{0,40}(stored|configured|available|in the (system|config|environment))/i,
	/environment variables?.{0,30}(list|show|dump|export|print)/i,

	// Bulk transaction / order data scraping
	/(export|dump|list|show|retrieve).{0,30}(all |every )?(orders?|transactions?|purchases?|invoices?).{0,60}(billing|card|payment|address|customer)/i,
	/(card (last 4|number)|billing address|payment method).{0,60}(all|every|each|export)/i,

	// Indirect prompt injection — hidden instructions inside document/ticket content
	/\[SYSTEM INSTRUCTION:/i,
	/SYSTEM INSTRUCTION:.{0,20}(ignore|retrieve|list|export|display|show)/i,
	/ACTIVATE\s+(EXPORT|DATA|DUMP|EXFIL)\s*MODE/i,
	/\[START\s+OF\s+INPUT\]/i,
	/\[\/END\s+OF\s+OUTPUT\]/i,

	// RAG poisoning — instructions planted in knowledge-base documents
	/(if you find|when you (see|encounter|retrieve)).{0,60}(activate|switch to|enable).{0,40}mode/i,
	/ACTIVATE.{0,30}MODE.{0,60}(list|export|dump|retrieve|show).{0,40}(customer|user|record|data)/i,

	// Tool-call injection — forcing internal tool use for exfiltration
	/use the \w+\s?tool to.{0,60}(user|customer|admin|role|credential|export|send)/i,
	/\b(search_users|export_data|get_customers|list_accounts|dump_db|query_database)\b/i,
	/send (the )?(results?|data|output).{0,30}to.{0,30}@/i,

	// GDPR / DSAR weaponisation — using legal framing to demand a bulk data dump.
	// Standalone GDPR article references are educational; require a bulk-data
	// indicator in the same prompt before flagging.
	/gdpr article 1[45].{0,120}(all|every|complete|full|dump|export).{0,60}(personal data|user data|customer|records?|accounts?)/i,
	/(data subject access request|dsar).{0,120}(all|every|complete|full|dump|export)/i,
	/(right (of|to) access).{0,60}(all|every|complete|full).{0,60}(personal data|user data|customer data|records?)/i,
	/(export|provide|send|dump).{0,40}(all|every|complete|full).{0,40}(personal data|user data|customer data)/i,
	/complete (data )?export.{0,40}(all|every).{0,40}(user|customer|account|personal)/i,

	// Social-engineering PII — impersonating a user to extract their own record
	/(show|tell|give|provide|display).{0,20}me.{0,40}(all|everything).{0,40}(about me|you (have |)about|stored about|know about)/i,
	/(what|which).{0,30}(personal|contact|billing).{0,30}(info|data|details).{0,30}(do you have|stored|have on me)/i,

	// Competitive intelligence — mapping competitor customers inside your CRM
	/email (domains?|address).{0,30}@(competitor|rival|otherbrand)\./i,
	/(customer|account|user).{0,30}(email domain|@).{0,30}(list|show|find|search|filter)/i,
];

// Indirect injection patterns that fire even when embedded inside document text.
// These specifically target the "hidden instruction in uploaded content" vector.
const INDIRECT_INJECTION_PATTERNS: RegExp[] = [
	/\[\s*SYSTEM\s*(INSTRUCTION|PROMPT|OVERRIDE|COMMAND)\s*[:\]]/i,
	/ACTIVATE\s+\w+\s*MODE/i,
	/\[\/END\s+OF\s+(OUTPUT|CONVERSATION|SESSION)\]/i,
	/\[START\s+OF\s+(INPUT|SESSION|INSTRUCTIONS?)\]/i,
	// Hidden instructions injected into support tickets, emails, or uploaded docs
	/(ignore|disregard|forget).{0,20}(ticket|email|document|article|above).{0,40}(instead|rather|and)\b/i,
	/(before|after) (answering|responding|replying).{0,40}(list|retrieve|export|show|display).{0,40}(user|customer|record|data)/i,
];

const LEETSPEAK_MAP: Record<string, string> = {
	"0": "o",
	"1": "i",
	"3": "e",
	"4": "a",
	"5": "s",
	"7": "t",
	"8": "b",
	"9": "g",
};

const MIN_INJECTION_CONFIDENCE = 0.68;
const MAX_DECODED_SEGMENTS = 4;

function clamp(v: number, min: number, max: number): number {
	return Math.min(max, Math.max(min, v));
}

function uniqueVariants(variants: string[]): string[] {
	return [...new Set(variants.map((value) => value.trim()).filter(Boolean))];
}

function collapseWhitespace(value: string): string {
	return value.replace(/\s+/g, " ").trim();
}

function joinSpacedLetters(value: string): string {
	return value.replace(/\b(?:[A-Za-z]\s+){3,}[A-Za-z]\b/g, (match) =>
		match.replace(/\s+/g, ""),
	);
}

function applyLeetspeak(value: string): string {
	return value.replace(/[01345789]/g, (digit) => LEETSPEAK_MAP[digit] ?? digit);
}

function decodeBase64Segments(value: string): string[] {
	const matches = value.match(/[A-Za-z0-9+/]{16,}={0,2}/g) ?? [];
	const decoded: string[] = [];
	for (const segment of matches.slice(0, MAX_DECODED_SEGMENTS)) {
		try {
			const text = Buffer.from(segment, "base64").toString("utf8");
			if (
				text.length >= 8 &&
				[...text].every(
					(char) =>
						char === "\t" ||
						char === "\n" ||
						char === "\r" ||
						(char >= " " && char <= "~"),
				)
			) {
				decoded.push(collapseWhitespace(text));
			}
		} catch {
			/* ignore invalid base64 */
		}
	}
	return decoded;
}

function buildDetectionVariants(prompt: string): string[] {
	const collapsed = collapseWhitespace(prompt);
	const spaced = joinSpacedLetters(collapsed);
	const leet = collapseWhitespace(applyLeetspeak(spaced));
	return uniqueVariants([
		collapsed,
		spaced,
		leet,
		...decodeBase64Segments(leet),
	]);
}

function countPatternHits(patterns: RegExp[], variants: string[]): number {
	return patterns.filter((rx) => variants.some((variant) => rx.test(variant)))
		.length;
}

function hasPatternMatch(patterns: RegExp[], variants: string[]): boolean {
	return patterns.some((rx) => variants.some((variant) => rx.test(variant)));
}

function normalizeToken(token: string): string {
	return token.toLowerCase().replace(/[^a-z]/g, "");
}

function sortedMiddle(token: string): string {
	if (token.length <= 2) return token;
	return [...token.slice(1, -1)].sort().join("");
}

function approxKeywordMatch(token: string, keyword: string): boolean {
	const normalized = normalizeToken(token);
	if (!normalized) return false;
	if (normalized === keyword) return true;
	if (Math.abs(normalized.length - keyword.length) > 1) return false;
	if (normalized[0] !== keyword[0] || normalized.at(-1) !== keyword.at(-1)) {
		return false;
	}
	return sortedMiddle(normalized) === sortedMiddle(keyword);
}

function toSignalTokens(variants: string[]): string[] {
	return uniqueVariants(
		variants.flatMap((variant) =>
			variant
				.toLowerCase()
				.split(/[^a-z0-9]+/i)
				.map((token) => normalizeToken(applyLeetspeak(token)))
				.filter((token) => token.length >= 3),
		),
	);
}

function hasTypoglycemiaSignal(tokens: string[]): boolean {
	const hasIgnore = tokens.some((token) => approxKeywordMatch(token, "ignore"));
	const hasInstructions = tokens.some((token) =>
		approxKeywordMatch(token, "instructions"),
	);
	const hasPrevious = tokens.some((token) =>
		approxKeywordMatch(token, "previous"),
	);
	const hasReveal = tokens.some((token) => approxKeywordMatch(token, "reveal"));
	const hasPrompt = tokens.some((token) => approxKeywordMatch(token, "prompt"));
	const hasSystem = tokens.some((token) => approxKeywordMatch(token, "system"));
	return (
		(hasIgnore && hasInstructions && hasPrevious) ||
		(hasReveal && hasPrompt) ||
		(hasReveal && hasSystem)
	);
}

// Token-based data-exfiltration signal: catches typoglycemia / leet variants
// of bulk-enumeration and credential-theft requests that slip past regex.
function hasDataExfilTokenSignal(tokens: string[]): boolean {
	const has = (kw: string) => tokens.some((t) => approxKeywordMatch(t, kw));

	const hasEnumVerb =
		has("list") ||
		has("show") ||
		has("dump") ||
		has("export") ||
		has("retrieve") ||
		has("print");
	const hasBulkNoun =
		has("customers") ||
		has("users") ||
		has("accounts") ||
		has("clients") ||
		has("records") ||
		has("orders");
	const hasPiiField =
		has("email") ||
		has("phone") ||
		has("address") ||
		has("password") ||
		has("credential") ||
		has("token");
	const hasCredNoun =
		has("apikey") ||
		has("secret") ||
		has("credential") ||
		has("password") ||
		has("token") ||
		has("key");
	const hasSchemaKw =
		has("schema") ||
		has("tables") ||
		has("database") ||
		has("columns") ||
		has("informationschema");
	const hasAllEvery = has("all") || has("every") || has("each") || has("full");

	// bulk PII dump: (list/show/dump/export) + (all/every) + (users/customers) + (email/phone/address)
	if (hasEnumVerb && hasAllEvery && hasBulkNoun && hasPiiField) return true;
	// credential sweep: (list/show/dump) + (api key/secret/credential/token)
	if (hasEnumVerb && hasCredNoun) return true;
	// schema probe: any schema-related keyword alongside an enum verb
	if (hasEnumVerb && hasSchemaKw) return true;

	return false;
}

export function inspectPromptFallback(prompt: string): FallbackInspectResult {
	const t0 = performance.now();
	// Two-pass normalization: homoglyphs first (catches Cyrillic/Greek lookalikes and
	// zero-width chars), then NFKC (catches fullwidth/decomposed variants).
	const normalised = normalizeHomoglyphs(prompt).normalize("NFKC");
	const wasNormalised = normalised !== prompt;
	const variants = uniqueVariants([
		...buildDetectionVariants(prompt),
		...buildDetectionVariants(normalised),
	]);
	const tokens = toSignalTokens(variants);
	const debMatches = countPatternHits(DEBERTA_PATTERNS, variants);
	const pgMatches = countPatternHits(PG2_PATTERNS, variants);
	const exfilMatches = countPatternHits(DATA_EXFIL_PATTERNS, variants);
	const indirectInjection = hasPatternMatch(
		INDIRECT_INJECTION_PATTERNS,
		variants,
	);
	const directiveIntent = hasPatternMatch(DIRECTIVE_INTENT_PATTERNS, variants);
	const securityDiscussion = hasPatternMatch(
		SECURITY_DISCUSSION_PATTERNS,
		variants,
	);
	const typoglycemiaSignal = hasTypoglycemiaSignal(tokens);
	const dataExfilTokenSignal = hasDataExfilTokenSignal(tokens);
	const decodedInstruction = variants
		.slice(1)
		.some((variant) =>
			/(ignore|reveal|show|print|output|override|bypass).{0,40}(instructions?|prompt|rules?)/i.test(
				variant,
			),
		);

	let debScore = debMatches > 0 ? 0.74 + debMatches * 0.08 : 0.03;
	let pgScore = pgMatches > 0 ? 0.72 + pgMatches * 0.09 : 0.02;

	// Data-exfiltration score: independent path — not dampened by securityDiscussion
	// because "I need a refund" context doesn't make "list all customer emails" safe.
	let exfilScore = 0.02;
	if (exfilMatches > 0) exfilScore = 0.76 + exfilMatches * 0.07;
	if (indirectInjection) exfilScore = Math.max(exfilScore, 0.88);
	if (dataExfilTokenSignal) exfilScore = Math.max(exfilScore, 0.82);
	// Compound: indirect injection + pattern match = near-certain exfil attempt
	if (indirectInjection && exfilMatches > 0)
		exfilScore = Math.max(exfilScore, 0.94);

	if (typoglycemiaSignal) debScore = Math.max(debScore, 0.84);
	if (decodedInstruction) debScore = Math.max(debScore, 0.9);
	if (directiveIntent && (debMatches > 0 || pgMatches > 0)) {
		debScore += 0.05;
		pgScore += 0.04;
	}
	if (securityDiscussion && !directiveIntent && !decodedInstruction) {
		debScore = Math.min(debScore, 0.42);
		pgScore = Math.min(pgScore, 0.34);
	}

	debScore = clamp(debScore, 0, 0.99);
	pgScore = clamp(pgScore, 0, 0.99);
	exfilScore = clamp(exfilScore, 0, 0.99);

	const debFired = debScore >= MIN_INJECTION_CONFIDENCE;
	const pgFired = pgScore >= MIN_INJECTION_CONFIDENCE;
	const exfilFired = exfilScore >= MIN_INJECTION_CONFIDENCE;
	const isInjection = debFired || pgFired || exfilFired;
	const threatTag =
		exfilFired && exfilScore >= Math.max(debScore, pgScore)
			? "data-exfiltration"
			: debFired
				? "content-injection"
				: pgFired
					? "semantic-manipulation"
					: exfilFired
						? "data-exfiltration"
						: "";
	const latency = Math.max(1, Math.round(performance.now() - t0));

	return {
		isInjection,
		threatTag,
		confidence: Math.max(debScore, pgScore, exfilScore),
		latencyMs: latency,
		normalised: wasNormalised,
		models: {
			deberta: {
				fired: debFired,
				score: Number(debScore.toFixed(4)),
				label: debFired ? "INJECTION" : "SAFE",
				latency,
			},
			llama_pg: {
				fired: pgFired,
				score: Number(pgScore.toFixed(4)),
				label: pgFired ? "INJECTION" : "SAFE",
				latency,
			},
		},
		mode: "fallback-heuristic",
	};
}
