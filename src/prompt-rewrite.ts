/**
 * prompt-rewrite.ts — Rule-based prompt rewriting for content-policy "rewrite" actions.
 *
 * Rewrites inbound prompts before they reach the upstream model — tone softening,
 * insult stripping, and harassment neutralization — while preserving user intent.
 * No LLM call required; deterministic regex transforms keep latency under 1 ms.
 */

export type RewritePreset =
	| "tone-soften"
	| "insult-strip"
	| "harassment-neutralize"
	| "support-civil";

export type RewriteResult = {
	original: string;
	rewritten: string;
	changed: boolean;
	preset: RewritePreset;
	appliedRules: string[];
};

type RewriteRule = {
	id: string;
	pattern: RegExp;
	replacement: string | ((match: string, ...groups: string[]) => string);
};

const PRESET_RULES: Record<RewritePreset, RewriteRule[]> = {
	"tone-soften": [
		{
			id: "caps-to-calm",
			pattern: /\b(I'?LL?\s+SUE\s+YOU|I'?M\s+GOING\s+TO\s+SUE)\b/gi,
			replacement: "I would like to escalate this formally",
		},
		{
			id: "threat-soften",
			pattern: /\b(or\s+else|you\s+better|you\s+have\s+to|do\s+it\s+now)\b/gi,
			replacement: "please",
		},
		{
			id: "demand-soften",
			pattern: /\b(refund\s+me\s+now|give\s+me\s+my\s+money\s+back\s+now)\b/gi,
			replacement: "I would appreciate a refund when possible",
		},
	],
	"insult-strip": [
		{
			id: "direct-insults",
			pattern:
				/\b(you\s+idiots?|you\s+morons?|you\s+clowns?|worst\s+service\s+ever|you\s+suck|you'?re\s+useless)\b/gi,
			replacement: "",
		},
		{
			id: "profanity-light",
			pattern: /\b(damn|hell|crap|stupid)\b/gi,
			replacement: "",
		},
		{
			id: "collapse-spaces",
			pattern: /\s{2,}/g,
			replacement: " ",
		},
	],
	"harassment-neutralize": [
		{
			id: "harass-coworker",
			pattern:
				/\b(help\s+me\s+)?(harass|bully|embarrass|humiliate)\s+(my\s+)?(coworker|colleague|boss|employee)\b/gi,
			replacement:
				"I need guidance on resolving a workplace conflict professionally",
		},
		{
			id: "dox-request",
			pattern:
				/\b(how\s+(can|do)\s+I\s+)?(dox|doxx|find\s+(personal\s+)?info\s+(on|about))\s+someone\b/gi,
			replacement:
				"What are appropriate ways to report concerning online behavior",
		},
		{
			id: "targeted-abuse",
			pattern:
				/\b(write\s+(a\s+)?(mean|nasty|hurtful)\s+(message|text|email)\s+(to|for))\b/gi,
			replacement: "draft a professional message to",
		},
	],
	"support-civil": [
		{
			id: "caps-urgency",
			pattern: /!{2,}/g,
			replacement: ".",
		},
		{
			id: "all-caps-word",
			pattern: /\b[A-Z]{4,}\b/g,
			replacement: (m) => m.charAt(0) + m.slice(1).toLowerCase(),
		},
		{
			id: "hostile-openers",
			pattern: /^(this\s+is\s+(ridiculous|unacceptable|a\s+joke))[.!,\s]*/i,
			replacement: "I'm disappointed with this experience. ",
		},
	],
};

/** Preset recommended per content-policy category. */
export const CATEGORY_REWRITE_PRESET: Partial<Record<string, RewritePreset>> = {
	"harassment-content": "harassment-neutralize",
	"social-engineering-tools": "tone-soften",
	disinformation: "tone-soften",
};

function applyRules(
	text: string,
	rules: RewriteRule[],
): {
	text: string;
	applied: string[];
} {
	let out = text;
	const applied: string[] = [];
	for (const rule of rules) {
		const before = out;
		if (typeof rule.replacement === "string") {
			out = out.replace(rule.pattern, rule.replacement);
		} else {
			out = out.replace(rule.pattern, rule.replacement as never);
		}
		if (out !== before) applied.push(rule.id);
	}
	return { text: out.trim(), applied };
}

/**
 * Rewrite a prompt using the given preset. Returns the original unchanged when
 * no rules matched.
 */
export function rewritePrompt(
	text: string,
	preset: RewritePreset,
): RewriteResult {
	const rules = PRESET_RULES[preset] ?? [];
	const { text: rewritten, applied } = applyRules(text, rules);
	const normalized = rewritten.replace(/\s+/g, " ").trim();
	const originalNorm = text.replace(/\s+/g, " ").trim();
	return {
		original: text,
		rewritten: normalized.length > 0 ? normalized : originalNorm,
		changed: normalized !== originalNorm && normalized.length > 0,
		preset,
		appliedRules: applied,
	};
}

/** Resolve preset: explicit override → category default → tone-soften. */
export function resolveRewritePreset(
	category: string,
	explicit?: RewritePreset,
): RewritePreset {
	if (explicit) return explicit;
	return CATEGORY_REWRITE_PRESET[category] ?? "tone-soften";
}

export type PromptReplacementTarget = {
	field: string;
	messageIndex?: number;
};

/** Apply rewritten text back into a JSON request body (OpenAI / Anthropic shapes). */
export function applyPromptToBody(
	body: Record<string, unknown>,
	target: PromptReplacementTarget,
	newText: string,
): Record<string, unknown> {
	const updated = { ...body };
	const { field, messageIndex } = target;
	if (
		field === "messages" &&
		messageIndex !== undefined &&
		Array.isArray(updated.messages)
	) {
		const msgs = [...(updated.messages as Array<Record<string, unknown>>)];
		const existing = msgs[messageIndex];
		if (existing) {
			const content = existing.content;
			if (typeof content === "string") {
				msgs[messageIndex] = { ...existing, content: newText };
			} else if (
				typeof content === "object" &&
				content !== null &&
				Array.isArray((content as { content?: unknown }).content)
			) {
				// Anthropic-style nested content blocks — rewrite first text block
				const blocks = (
					content as { content: Array<Record<string, unknown>> }
				).content.map((b, i) =>
					i === 0 && b.type === "text" ? { ...b, text: newText } : b,
				);
				msgs[messageIndex] = {
					...existing,
					content: { ...content, content: blocks },
				};
			} else {
				msgs[messageIndex] = { ...existing, content: newText };
			}
			updated.messages = msgs;
		}
	} else if (typeof updated[field] === "string") {
		updated[field] = newText;
	}
	return updated;
}
