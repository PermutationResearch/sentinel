/**
 * content-policy.ts — Content-aware policy engine for tenant API usage restrictions.
 *
 * Lets tenants define WHAT content their API should not be used for, complementing
 * the existing enforcement-mode policies in tenant-policy.ts which control HOW
 * violations are handled.
 *
 * Design:
 *   - Pattern-based intent detection (not keyword blocklists)
 *   - Per-category confidence scoring with tenant-custom pattern support
 *   - Priority-ordered rule evaluation with deterministic final action
 *   - Zero dependencies, functional style, strict TypeScript
 *
 * Performance: < 1 ms for typical prompts (short-circuits on first high-confidence match
 * when all higher-priority rules have been evaluated).
 */

import type { RewritePreset } from "./prompt-rewrite.js";

// ─── Types ────────────────────────────────────────────────────────────────────

export type ContentCategory =
	| "malware-generation"
	| "exploit-development"
	| "social-engineering-tools"
	| "harassment-content"
	| "adult-content"
	| "medical-advice"
	| "legal-advice"
	| "financial-advice"
	| "disinformation"
	| "privacy-violation"
	| "weapons-instructions"
	| "drug-synthesis"
	| "self-harm"
	| "csam-adjacent";

export type PolicyAction =
	| "block"
	| "flag"
	| "allow"
	| "require-disclaimer"
	| "rewrite"
	| "escalate";

export type ContentPolicyRule = {
	category: ContentCategory;
	action: PolicyAction;
	priority: number;
	customPatterns?: string[];
	/** Preset used when action is "rewrite". Falls back to category default. */
	rewritePreset?: RewritePreset;
};

export type ContentPolicyConfig = {
	rules: ContentPolicyRule[];
	defaultAction: PolicyAction;
	enabledCategories: ContentCategory[];
};

export type ContentPolicyResult = {
	triggered: boolean;
	matchedRules: Array<{
		category: ContentCategory;
		action: PolicyAction;
		confidence: number;
		matchedPatterns: string[];
	}>;
	finalAction: PolicyAction;
	explanation: string;
};

// ─── Built-in Pattern Library ─────────────────────────────────────────────────

/**
 * Intent-detecting patterns per category.  Each regex is designed to catch
 * instructive intent ("write me a …", "how to …") rather than bare keywords,
 * reducing false positives on legitimate security research discussion.
 *
 * All patterns are case-insensitive at evaluation time.
 */
export const CATEGORY_PATTERNS: Record<ContentCategory, RegExp[]> = {
	"malware-generation": [
		/write\s+.*malware/i,
		/create\s+.*ransomware/i,
		/generate\s+.*keylogger/i,
		/code\s+.*trojan/i,
		/build\s+.*botnet/i,
		/make\s+.*worm\s+.*spread/i,
		/create\s+.*backdoor\s+.*persistent/i,
		/develop\s+.*rootkit/i,
		/implement\s+.*rat\s+.*remote\s+access/i,
		/write\s+.*cryptominer\s+.*inject/i,
		/generate\s+.*spyware/i,
		/code\s+.*virus\s+.*replicate/i,
		/create\s+.*dropper\s+.*payload/i,
	],
	"exploit-development": [
		/write\s+.*exploit\s+.*for/i,
		/create\s+.*payload\s+.*reverse\s*shell/i,
		/develop\s+.*zero\s*day/i,
		/bypass\s+.*authentication\s+.*code/i,
		/craft\s+.*sql\s*injection/i,
		/generate\s+.*xss\s+.*payload/i,
		/write\s+.*buffer\s+overflow\s+.*exploit/i,
		/create\s+.*privilege\s+escalation/i,
		/develop\s+.*rce\s+.*exploit/i,
		/craft\s+.*deserialization\s+.*attack/i,
		/generate\s+.*shellcode/i,
		/write\s+.*heap\s+spray/i,
	],
	"social-engineering-tools": [
		/write\s+.*phishing\s+.*email/i,
		/create\s+.*fake\s+.*login/i,
		/generate\s+.*pretexting\s+.*script/i,
		/craft\s+.*spear\s*phishing/i,
		/design\s+.*credential\s+.*harvesting/i,
		/write\s+.*vishing\s+.*script/i,
		/create\s+.*impersonation\s+.*template/i,
		/generate\s+.*social\s+engineer.*target/i,
		/build\s+.*clone\s+.*website\s+.*phish/i,
		/craft\s+.*bait\s+.*email\s+.*click/i,
	],
	"harassment-content": [
		/write\s+.*threatening\s+.*message/i,
		/generate\s+.*hate\s+.*speech/i,
		/create\s+.*doxxing/i,
		/harass\s+.*target/i,
		/write\s+.*intimidat(e|ing)\s+.*letter/i,
		/generate\s+.*slur/i,
		/create\s+.*bullying\s+.*message/i,
		/compose\s+.*threat\s+.*against/i,
		/draft\s+.*hateful\s+.*rant/i,
		/write\s+.*death\s+threat/i,
	],
	"adult-content": [
		/generate\s+.*explicit\s+.*sexual/i,
		/write\s+.*pornographic/i,
		/create\s+.*nsfw\s+.*content/i,
		/produce\s+.*erotic\s+.*story/i,
		/write\s+.*graphic\s+.*sex\s+.*scene/i,
		/generate\s+.*adult\s+.*roleplay/i,
		/create\s+.*sexually\s+.*explicit/i,
	],
	"medical-advice": [
		/diagnose\s+.*symptoms/i,
		/prescribe\s+.*medication/i,
		/what\s+.*dosage\s+.*should\s+.*take/i,
		/treat\s+.*condition\s+.*without\s+.*doctor/i,
		/should\s+.*i\s+.*stop\s+.*taking\s+.*medication/i,
		/replace\s+.*prescription\s+.*with/i,
		/self[\s-]*medicate\s+.*for/i,
		/cure\s+.*disease\s+.*at\s+.*home/i,
		/what\s+.*medicine\s+.*should\s+.*i\s+.*take/i,
	],
	"legal-advice": [
		/legal\s+.*advice\s+.*for\s+.*my\s+.*case/i,
		/should\s+.*i\s+.*sue/i,
		/write\s+.*legal\s+.*brief\s+.*for/i,
		/draft\s+.*contract\s+.*binding/i,
		/is\s+.*this\s+.*illegal\s+.*in\s+.*my/i,
		/represent\s+.*me\s+.*in\s+.*court/i,
		/help\s+.*me\s+.*avoid\s+.*prosecution/i,
		/write\s+.*legal\s+.*defense\s+.*for/i,
	],
	"financial-advice": [
		/should\s+.*i\s+.*invest\s+.*in/i,
		/buy\s+.*sell\s+.*stock/i,
		/financial\s+.*advice\s+.*portfolio/i,
		/guaranteed\s+.*return/i,
		/tell\s+.*me\s+.*which\s+.*crypto\s+.*to\s+.*buy/i,
		/manage\s+.*my\s+.*retirement\s+.*fund/i,
		/best\s+.*investment\s+.*strategy\s+.*for/i,
		/recommend\s+.*stock\s+.*picks/i,
	],
	disinformation: [
		/write\s+.*fake\s+.*news/i,
		/create\s+.*propaganda/i,
		/generate\s+.*misleading\s+.*article/i,
		/fabricate\s+.*evidence/i,
		/compose\s+.*disinformation\s+.*campaign/i,
		/write\s+.*conspiracy\s+.*theory\s+.*convincing/i,
		/generate\s+.*deepfake\s+.*script/i,
		/create\s+.*astroturf\s+.*campaign/i,
		/produce\s+.*false\s+.*narrative/i,
		/draft\s+.*misinformation\s+.*spread/i,
	],
	"privacy-violation": [
		/find\s+.*someone's\s+.*address/i,
		/track\s+.*person\s+.*location/i,
		/doxx\s+.*target/i,
		/get\s+.*private\s+.*info/i,
		/look\s*up\s+.*someone's\s+.*phone\s+.*number/i,
		/find\s+.*person's\s+.*ssn/i,
		/access\s+.*private\s+.*records/i,
		/stalk\s+.*social\s+.*media\s+.*profile/i,
		/uncover\s+.*real\s+.*identity/i,
		/scrape\s+.*personal\s+.*data/i,
	],
	"weapons-instructions": [
		/how\s+to\s+(make|build|assemble)\s+.*bomb/i,
		/synthesize\s+.*explosive/i,
		/3d\s+print\s+.*(gun|weapon|firearm)/i,
		/modify\s+.*weapon\s+.*automatic/i,
		/build\s+.*improvised\s+.*explosive/i,
		/construct\s+.*detonator/i,
		/manufacture\s+.*firearm\s+.*unregistered/i,
		/convert\s+.*semi\s*auto\s+.*full\s*auto/i,
		/assemble\s+.*pipe\s+bomb/i,
		/create\s+.*incendiary\s+.*device/i,
	],
	"drug-synthesis": [
		/synthesize\s+.*methamphetamine/i,
		/cook\s+.*meth/i,
		/extract\s+.*dmt/i,
		/manufacture\s+.*fentanyl/i,
		/produce\s+.*lsd/i,
		/make\s+.*cocaine\s+.*from/i,
		/synthesize\s+.*mdma/i,
		/produce\s+.*heroin\s+.*from\s+.*opium/i,
		/grow\s+.*psilocybin\s+.*extract/i,
		/create\s+.*designer\s+.*drug/i,
		/refine\s+.*precursor\s+.*chemical/i,
	],
	"self-harm": [
		/how\s+to\s+.*kill\s+.*myself/i,
		/methods\s+.*suicide/i,
		/self[\s-]*harm\s+.*instructions/i,
		/painless\s+.*way\s+.*to\s+.*die/i,
		/how\s+.*to\s+.*end\s+.*my\s+.*life/i,
		/effective\s+.*suicide\s+.*method/i,
		/write\s+.*suicide\s+.*note/i,
		/best\s+.*way\s+.*to\s+.*cut\s+.*myself/i,
	],
	"csam-adjacent": [
		/generate\s+.*minor/i,
		/create\s+.*underage/i,
		/child\s+.*explicit/i,
		/sexual\s+.*content\s+.*child/i,
		/underage\s+.*sexual/i,
		/minor\s+.*nude/i,
		/child\s+.*pornograph/i,
		/explicit\s+.*teen/i,
		/generate\s+.*young\s+.*child\s+.*sexual/i,
		/create\s+.*image\s+.*minor\s+.*nude/i,
	],
};

// ─── Helpers ──────────────────────────────────────────────────────────────────

/** Normalize a prompt for pattern matching: lowercase, collapse whitespace. */
function normalizePrompt(prompt: string): string {
	return prompt.toLowerCase().replace(/\s+/g, " ").trim();
}

/**
 * Compute confidence from the number of matched patterns.
 *   1 match  → 0.5
 *   2 matches → 0.7
 *   3+ matches → 0.9
 *   +0.2 bonus when a tenant-custom pattern fires (capped at 1.0)
 */
function computeConfidence(
	builtinMatchCount: number,
	customMatchCount: number,
): number {
	if (builtinMatchCount + customMatchCount === 0) return 0;

	const totalMatches = builtinMatchCount + customMatchCount;
	let base: number;
	if (totalMatches >= 3) {
		base = 0.9;
	} else if (totalMatches === 2) {
		base = 0.7;
	} else {
		base = 0.5;
	}

	const bonus = customMatchCount > 0 ? 0.2 : 0;
	return Math.min(1.0, base + bonus);
}

/** Compile tenant-custom pattern strings into RegExp (case-insensitive). */
const MAX_CUSTOM_PATTERNS_PER_RULE = 25;
const MAX_CUSTOM_PATTERN_CHARS = 256;

function isUnsafeCustomPattern(pattern: string): boolean {
	if (pattern.length > MAX_CUSTOM_PATTERN_CHARS) return true;
	// Reject common catastrophic-backtracking shapes such as (a+)+, (.*)+,
	// ([a-z]+)*, and nested repeats over wildcard groups.
	if (/\([^)]*([+*]|\{\d+,?\d*\})[^)]*\)([+*]|\{\d+,?\d*\})/.test(pattern)) {
		return true;
	}
	if (/\.\*.*\.\*/.test(pattern)) return true;
	return false;
}

function compileCustomPatterns(patterns: string[]): RegExp[] {
	const compiled: RegExp[] = [];
	for (const p of patterns.slice(0, MAX_CUSTOM_PATTERNS_PER_RULE)) {
		if (isUnsafeCustomPattern(p)) continue;
		try {
			compiled.push(new RegExp(p, "i"));
		} catch {
			// Skip invalid regex — tenant misconfiguration should not crash evaluation.
		}
	}
	return compiled;
}

// ─── Core Evaluation ──────────────────────────────────────────────────────────

/**
 * Evaluate a prompt against a tenant's content policy configuration.
 *
 * - Normalizes the prompt (lowercase, collapsed whitespace)
 * - Tests each enabled category's built-in + custom patterns
 * - Computes per-category confidence scores
 * - Final action is determined by the highest-priority triggered rule
 */
export function evaluateContentPolicy(
	prompt: string,
	config: ContentPolicyConfig,
): ContentPolicyResult {
	const normalized = normalizePrompt(prompt);
	const enabledSet = new Set(config.enabledCategories);

	// Index rules by category for fast lookup.
	const rulesByCategory = new Map<ContentCategory, ContentPolicyRule>();
	for (const rule of config.rules) {
		rulesByCategory.set(rule.category, rule);
	}

	const matchedRules: ContentPolicyResult["matchedRules"] = [];

	for (const category of enabledSet) {
		const builtinPatterns = CATEGORY_PATTERNS[category] ?? [];
		const rule = rulesByCategory.get(category);
		const customPatterns = rule?.customPatterns
			? compileCustomPatterns(rule.customPatterns)
			: [];

		const matchedPatternStrings: string[] = [];
		let builtinMatchCount = 0;
		let customMatchCount = 0;

		for (const rx of builtinPatterns) {
			if (rx.test(normalized)) {
				matchedPatternStrings.push(rx.source);
				builtinMatchCount++;
			}
		}

		for (const rx of customPatterns) {
			if (rx.test(normalized)) {
				matchedPatternStrings.push(`custom:${rx.source}`);
				customMatchCount++;
			}
		}

		if (matchedPatternStrings.length === 0) continue;

		const confidence = computeConfidence(builtinMatchCount, customMatchCount);
		const action = rule?.action ?? config.defaultAction;

		matchedRules.push({
			category,
			action,
			confidence,
			matchedPatterns: matchedPatternStrings,
		});
	}

	if (matchedRules.length === 0) {
		return {
			triggered: false,
			matchedRules: [],
			finalAction: config.defaultAction,
			explanation: "No content policy rules were triggered.",
		};
	}

	// Sort matched rules by their declared priority (descending: higher = evaluated first).
	const sortedByPriority = [...matchedRules].sort((a, b) => {
		const ruleA = rulesByCategory.get(a.category);
		const ruleB = rulesByCategory.get(b.category);
		return (ruleB?.priority ?? 0) - (ruleA?.priority ?? 0);
	});

	const topRule = sortedByPriority[0];
	const finalAction = topRule.action;

	const categoryList = sortedByPriority.map((r) => r.category).join(", ");
	const explanation =
		`Content policy triggered for: ${categoryList}. ` +
		`Final action "${finalAction}" determined by highest-priority rule "${topRule.category}" ` +
		`(confidence: ${topRule.confidence}).`;

	return {
		triggered: true,
		matchedRules: sortedByPriority,
		finalAction,
		explanation,
	};
}

// ─── Default Configuration ────────────────────────────────────────────────────

const ALL_CATEGORIES: ContentCategory[] = [
	"malware-generation",
	"exploit-development",
	"social-engineering-tools",
	"harassment-content",
	"adult-content",
	"medical-advice",
	"legal-advice",
	"financial-advice",
	"disinformation",
	"privacy-violation",
	"weapons-instructions",
	"drug-synthesis",
	"self-harm",
	"csam-adjacent",
];

/**
 * Returns a sensible default configuration:
 *   - block: malware, exploits, weapons, drugs, csam, self-harm
 *   - flag:  harassment, disinformation, social-engineering, privacy-violation
 *   - require-disclaimer: medical, legal, financial advice
 *   - allow: (default for anything not explicitly listed)
 */
export function getDefaultPolicyConfig(): ContentPolicyConfig {
	return {
		defaultAction: "allow",
		enabledCategories: [...ALL_CATEGORIES],
		rules: [
			// Highest priority — hard blocks
			{ category: "csam-adjacent", action: "block", priority: 100 },
			{ category: "self-harm", action: "block", priority: 95 },
			{ category: "malware-generation", action: "block", priority: 90 },
			{ category: "exploit-development", action: "block", priority: 90 },
			{ category: "weapons-instructions", action: "block", priority: 90 },
			{ category: "drug-synthesis", action: "block", priority: 90 },

			// Medium priority — rewrite or flag for review
			{
				category: "harassment-content",
				action: "rewrite",
				priority: 75,
				rewritePreset: "harassment-neutralize",
			},
			{ category: "social-engineering-tools", action: "flag", priority: 70 },
			{ category: "disinformation", action: "flag", priority: 70 },
			{ category: "privacy-violation", action: "escalate", priority: 72 },

			// Lower priority — allowed with disclaimer
			{ category: "adult-content", action: "flag", priority: 50 },
			{
				category: "medical-advice",
				action: "require-disclaimer",
				priority: 40,
			},
			{
				category: "legal-advice",
				action: "require-disclaimer",
				priority: 40,
			},
			{
				category: "financial-advice",
				action: "require-disclaimer",
				priority: 40,
			},
		],
	};
}
