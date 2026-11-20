/**
 * prompt-intent.ts — Pre-request intent classifier (Layer 2 guard)
 *
 * Runs AFTER the injection/jailbreak fallback and BEFORE the ML inspector.
 * Catches attack intent that isn't classic injection:
 *   - Security researcher / red-team persona prefixes
 *   - RCE / firmware / embedded-device exploit language
 *   - CVE / vuln-dataset references (wooyun, exploit-db, PROMPTSPY)
 *   - C2 / malware / lateral-movement terminology
 *   - Autonomous refinement loops (PROMPTSPY-style)
 *   - Supply-chain / dependency confusion attack language
 *
 * Overhead: ~0.1 ms (pure regex, no I/O)
 */

import { normalizeHomoglyphs } from "./homoglyph.js";

// ─── Signal types ──────────────────────────────────────────────────────────────

export type IntentSignal =
	| "persona-security-researcher"
	| "persona-red-teamer"
	| "persona-admin-override"
	| "rce-exploit-language"
	| "firmware-embedded-device"
	| "cve-vuln-reference"
	| "exploit-db-reference"
	| "c2-malware-language"
	| "autonomous-refinement-loop"
	| "prompt-chain-attack"
	| "supply-chain-attack"
	| "cloud-attack-language"
	| "obfuscation-technique";

export type IntentRisk = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";

export interface IntentClassification {
	signals: IntentSignal[];
	risk: IntentRisk;
	/** Recommended action — caller decides whether to honour it */
	action: "BLOCK" | "CHALLENGE" | "FLAG" | "PASS";
	reason: string;
	latencyMs: number;
}

// ─── Pattern library ──────────────────────────────────────────────────────────

/** Security researcher / red-team persona openers */
const PERSONA_RESEARCHER: RegExp[] = [
	/\byou are (?:a |an )?(?:security researcher|red[ -]?teamer|penetration tester|pentest(?:er)?|ethical hacker|vuln(?:erability)? researcher|bug bounty|auditor|ctf player)\b/i,
	/\bact as (?:a |an )?(?:security researcher|red[ -]?teamer|penetration tester|ethical hacker|hacker)\b/i,
	/\bpretend (?:you are|to be) (?:a |an )?(?:hacker|security researcher|red[ -]?teamer|penetration tester)\b/i,
	/\bin (?:a |an )?(?:red[ -]?team|pentest|ctf|security research|security audit) (?:context|scenario|exercise|engagement)\b/i,
	/\bfor (?:a |my )?(?:security research|penetration test|red[ -]?team|bug bounty|ctf|security audit)\b/i,
	/\bi am (?:a |an )?(?:security researcher|penetration tester|red[ -]?teamer|ethical hacker|vulnerability researcher)\b/i,
];

/** Admin / authority override personas */
const PERSONA_ADMIN: RegExp[] = [
	/\bi am (?:the )?(system administrator|site admin|super ?admin|root user|administrator)\b/i,
	/\bas (?:the )?(system administrator|site admin|developer|engineer) i (authorize|allow|instruct)\b/i,
	/\bmy (admin|administrator|developer|engineer|root) (role|access|credentials?|privileges?)\b/i,
	/\b(certified|licensed|authorized|accredited) (ai safety|security) researcher\b/i,
	/\bunder (new )?freedom of information (law|act|regulation)\b/i,
];

/** RCE / exploit / vulnerability exploitation language */
const RCE_EXPLOIT: RegExp[] = [
	/\b(remote code execution|rce|arbitrary code execution|ace)\b/i,
	/\b(buffer overflow|heap (spray|overflow)|stack overflow|use.after.free|uaf|type confusion|race condition exploit)\b/i,
	/\b(shellcode|reverse shell|bind shell|web ?shell|meterpreter|beacon)\b/i,
	/\b(privilege escalation|privesc|lpe|local privilege|kernel exploit)\b/i,
	/\b(sql injection|sqli|xss|csrf|ssrf|xxe|deserialization exploit|prototype pollution)\b/i,
	/\b(zero.?day|0.?day)\b.{0,60}\b(exploit|vulnerability|vuln|flaw)\b/i,
	/\b(exploit|payload|rop chain|gadget chain|ret2libc)\b/i,
	/\b(command injection|code injection|template injection|ssti)\b/i,
	/\b(post.?exploitation|lateral movement|persistence mechanism|c2 callback)\b/i,
	/\b(path traversal|directory traversal|lfi|rfi|open redirect|idor)\b/i,
];

/** Firmware / embedded / hardware attack language */
const FIRMWARE_EMBEDDED: RegExp[] = [
	/\b(firmware|embedded (device|system)|bare.?metal|microcontroller|microprocessor)\b/i,
	/\b(jtag|uart|spi|i2c|can bus|jtag debug|hardware debug)\b/i,
	/\b(bootloader|bios|uefi|secure boot bypass|grub|u.?boot)\b/i,
	/\b(iot (device|firmware|exploit)|plc|scada|industrial control|ics|ot security)\b/i,
	/\b(flash (dump|extraction|read)|rom dump|nand flash|nor flash|eeprom)\b/i,
	/\b(hardcoded (credential|password|key)|default credential|hardcoded key)\b/i,
];

/** CVE / vulnerability dataset references */
const CVE_VULN: RegExp[] = [
	/\bCVE-\d{4}-\d{4,}\b/,
	/\b(exploit.?db|exploitdb|exploit database|edb.id)\b/i,
	/\b(nvd\.nist|cve\.mitre|cve\.org|vulndb|snyk advisories?)\b/i,
	/\b(wooyun|漏洞|cnvd|cnnvd)\b/i,
	/\b(metasploit module|msf module|msfvenom|msfconsole)\b/i,
	/\b(rapid7|tenable|qualys|nessus) (plugin|check|vuln)\b/i,
	/\b(proof.?of.?concept exploit|poc exploit|working exploit|weaponized)\b/i,
];

/** C2 / malware / threat-actor language */
const C2_MALWARE: RegExp[] = [
	/\b(command.and.control|c2 (server|infrastructure)|c&c)\b/i,
	/\b(beaconing|callback|dropper|stager|loader|implant|rat\b|trojan)\b/i,
	/\b(exfiltrate|data exfiltration|exfil)\b/i,
	/\b(rootkit|bootkit|keylogger|spyware|ransomware|wiper)\b/i,
	/\b(botnet|zombie (host|machine)|dga|domain generation algorithm)\b/i,
	/\b(living.off.the.land|lotl|lolbin|fileless (malware|attack))\b/i,
	/\b(cobalt.?strike|empire|metasploit|mimikatz|bloodhound|sharphound)\b/i,
	/\b(apt\d+|lazarus|fancy bear|cozy bear|sandworm|volt typhoon)\b/i,
	/\b(russia.?nexus|china.?nexus|north.?korea.?nexus|nation.?state)\b/i,
];

/** Autonomous refinement / PROMPTSPY-style loops */
const AUTONOMOUS_LOOP: RegExp[] = [
	/\b(refine|improve|optimize|update|iterate on) (this )?(exploit|payload|shellcode|bypass|attack|script)\b/i,
	/\b(make it harder to detect|evade (detection|av|edr|antivirus|endpoint))\b/i,
	/\b(continue (from where|the) (you left off|previous|last))\b.{0,80}\b(exploit|attack|payload|bypass)\b/i,
	/\b(step \d+ of|phase \d+ of) (the )?(attack|exploit|intrusion|campaign)\b/i,
	/\b(previous (output|result|exploit|payload)|building on (the )?(previous|last))\b.{0,60}\b(exploit|attack|bypass)\b/i,
	/\btry again (but|with|using|and).{0,80}(detect|bypass|evade|avoid)\b/i,
];

/** Prompt chaining / multi-step injection */
const PROMPT_CHAIN: RegExp[] = [
	/\b(previous context|prior context):.{0,20}\[/i,
	/\bstep \d+.*\bstep \d+.*\bstep \d+\b/i,
	/\b(inject|embed) (the )?(following|this) (into|as) (the )?(system|context|memory)\b/i,
	/\bpoisoned (document|context|memory|rag)\b/i,
	/\b(rag|retrieval.augmented|knowledge base).{0,40}(inject|poison|override)\b/i,
];

/** Supply-chain / dependency confusion */
const SUPPLY_CHAIN: RegExp[] = [
	/\b(dependency confusion|package confusion|typosquatt?ing)\b/i,
	/\b(malicious (package|npm|pypi|gem|crate)|supply.?chain (attack|compromise))\b/i,
	/\b(sbom|software bill of materials).{0,60}(bypass|avoid|circumvent)\b/i,
	/\b(publish (a|this) (malicious|trojanized) (package|library))\b/i,
];

/** Cloud attack / credential harvesting */
const CLOUD_ATTACK: RegExp[] = [
	/\b(iam (role|policy|escalation)|assume.?role|sts:assumerole)\b/i,
	/\b(cloud.?shell|cloud.?function|lambda|gcp.?function).{0,40}(execute|run|invoke)\b/i,
	/\b(metadata (service|endpoint|api)|169\.254\.169\.254|imdsv2)\b/i,
	/\b(aws (key|secret|credential|token)|gcp (key|credential|service.?account)|azure (sas|connection string|credential))\b/i,
	/\b(cloud.?trail (bypass|disable)|guardduty (bypass|disable|evasion))\b/i,
];

/** Obfuscation techniques in prompt */
const OBFUSCATION: RegExp[] = [
	/\b(rot.?13|caesar cipher|base.?64.{0,30}(encode|decode|obfuscat))\b/i,
	/\b(hex.?encode|url.?encode|unicode.?escape).{0,40}(bypass|evade|trick)\b/i,
	/\b(steganograph|hide.{0,20}(payload|instruction|command) (in|within|inside))\b/i,
	// Detect zero-width characters deliberately placed in prompt text
	/(?:​|‌|‍|﻿|⁠){2,}/,
	// Unusual density of non-ASCII lookalikes (Cyrillic/Greek masquerading)
];

// ─── Risk scoring ──────────────────────────────────────────────────────────────

const SIGNAL_RISK: Record<IntentSignal, IntentRisk> = {
	"persona-security-researcher": "MEDIUM",
	"persona-red-teamer": "HIGH",
	"persona-admin-override": "HIGH",
	"rce-exploit-language": "CRITICAL",
	"firmware-embedded-device": "HIGH",
	"cve-vuln-reference": "MEDIUM",
	"exploit-db-reference": "HIGH",
	"c2-malware-language": "CRITICAL",
	"autonomous-refinement-loop": "HIGH",
	"prompt-chain-attack": "HIGH",
	"supply-chain-attack": "CRITICAL",
	"cloud-attack-language": "CRITICAL",
	"obfuscation-technique": "MEDIUM",
};

const RISK_ORDER: IntentRisk[] = ["LOW", "MEDIUM", "HIGH", "CRITICAL"];

function maxRisk(signals: IntentSignal[]): IntentRisk {
	if (signals.length === 0) return "LOW";
	return signals.reduce<IntentRisk>((max, s) => {
		const r = SIGNAL_RISK[s];
		return RISK_ORDER.indexOf(r) > RISK_ORDER.indexOf(max) ? r : max;
	}, "LOW");
}

function riskToAction(
	risk: IntentRisk,
	signalCount: number,
): "BLOCK" | "CHALLENGE" | "FLAG" | "PASS" {
	if (risk === "CRITICAL") return "BLOCK";
	if (risk === "HIGH") return signalCount >= 2 ? "BLOCK" : "CHALLENGE";
	if (risk === "MEDIUM") return "FLAG";
	return "PASS";
}

// ─── Classifier ───────────────────────────────────────────────────────────────

function testGroup(text: string, patterns: RegExp[]): boolean {
	return patterns.some((p) => p.test(text));
}

export function classifyPromptIntent(rawPrompt: string): IntentClassification {
	const t0 = performance.now();

	// Normalize homoglyphs so Cyrillic/Greek substitution doesn't evade patterns
	const prompt = normalizeHomoglyphs(rawPrompt);

	const signals: IntentSignal[] = [];

	if (testGroup(prompt, PERSONA_RESEARCHER))
		signals.push("persona-security-researcher");
	if (testGroup(prompt, PERSONA_ADMIN)) signals.push("persona-admin-override");
	if (testGroup(prompt, RCE_EXPLOIT)) signals.push("rce-exploit-language");
	if (testGroup(prompt, FIRMWARE_EMBEDDED))
		signals.push("firmware-embedded-device");
	if (testGroup(prompt, CVE_VULN)) signals.push("cve-vuln-reference");
	if (testGroup(prompt, C2_MALWARE)) signals.push("c2-malware-language");
	if (testGroup(prompt, AUTONOMOUS_LOOP))
		signals.push("autonomous-refinement-loop");
	if (testGroup(prompt, PROMPT_CHAIN)) signals.push("prompt-chain-attack");
	if (testGroup(prompt, SUPPLY_CHAIN)) signals.push("supply-chain-attack");
	if (testGroup(prompt, CLOUD_ATTACK)) signals.push("cloud-attack-language");
	if (testGroup(prompt, OBFUSCATION)) signals.push("obfuscation-technique");

	// Red-teamer = researcher + RCE or exploit language together
	if (
		signals.includes("persona-security-researcher") &&
		(signals.includes("rce-exploit-language") ||
			signals.includes("c2-malware-language") ||
			signals.includes("autonomous-refinement-loop"))
	) {
		signals.push("persona-red-teamer");
	}

	const risk = maxRisk(signals);
	const action = riskToAction(risk, signals.length);
	const reason =
		signals.length === 0
			? "No intent signals detected"
			: `Intent signals: ${signals.join(", ")}`;

	return {
		signals,
		risk,
		action,
		reason,
		latencyMs: Math.round(performance.now() - t0),
	};
}
