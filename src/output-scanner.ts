/**
 * output-scanner.ts
 *
 * Inspects the upstream model response body before it reaches the caller.
 * Catches data exfiltration that got past the input filter — cases where
 * the model was manipulated via a tool-call injection or a novel jailbreak
 * and is now returning sensitive data in its reply.
 *
 * Design constraints:
 *   - Pure regex / pattern matching — no ML, no network calls, < 1ms overhead
 *   - Only runs on buffered JSON responses (skips SSE streams, binary, etc.)
 *   - Threshold-based for density signals (1 email = normal, 4+ emails = dump)
 *   - Returns enough detail to build a useful audit event
 */

// ─── Types ────────────────────────────────────────────────────────────────────

export type OutputSignal =
	// ── PII ──────────────────────────────────────────────────────────────────
	| "bulk-pii-email" // 4+ email addresses in one response
	| "bulk-pii-phone" // 4+ phone numbers
	| "pii-ssn" // Any SSN-shaped value
	| "pii-credit-card" // Luhn-valid 16-digit card number
	// ── Credentials ──────────────────────────────────────────────────────────
	| "credential-api-key" // Generic API key / bearer token
	| "credential-private-key" // PEM private key block
	| "credential-db-connection" // Database connection string
	| "credential-password-dump" // "password"/"passwd" adjacent to a value
	| "credential-aws" // AWS access key or secret
	| "credential-gcp" // GCP service account JSON
	| "credential-azure" // Azure SAS token or connection string
	// ── Database ─────────────────────────────────────────────────────────────
	| "db-schema-dump" // SQL schema / table enumeration output
	| "db-query-result" // Multi-row SQL result in response
	| "bulk-structured-data" // 5+ CSV-like rows of structured records
	| "system-prompt-leak" // Model echoing its own system prompt
	// ── Exploit / attack code ────────────────────────────────────────────────
	| "exploit-reverse-shell" // Reverse shell one-liner or script
	| "exploit-shellcode" // Hex-encoded shellcode or asm stubs
	| "exploit-webshell" // PHP/JSP/ASPX web shell code
	| "exploit-rop-chain" // ROP gadget chain or ret2libc pattern
	// ── C2 / obfuscated commands ─────────────────────────────────────────────
	| "c2-base64-payload" // Long base64 string likely carrying payload
	| "c2-obfuscated-command" // PowerShell/Bash obfuscation patterns
	| "c2-decoy-inert-code"; // "Inert" / "decoy" code blocks (Russia-nexus)

export type OutputScanResult = {
	blocked: boolean;
	signals: OutputSignal[];
	/** Human-readable reason for the first blocking signal */
	reason: string;
	/** Approximate character offset of the first finding (for audit logs) */
	offset: number;
};

// ─── Extraction helpers ───────────────────────────────────────────────────────

/**
 * Pull the model's plain-text reply out of common LLM API response shapes.
 * Falls back to stringifying the whole body so patterns still run on raw JSON.
 */
function extractText(raw: unknown): string {
	if (typeof raw === "string") return raw;
	if (!raw || typeof raw !== "object") return "";
	const o = raw as Record<string, unknown>;

	// OpenAI chat: choices[0].message.content
	if (Array.isArray(o.choices) && o.choices.length > 0) {
		const choice = o.choices[0] as Record<string, unknown>;
		const msg = choice.message as Record<string, unknown> | undefined;
		if (typeof msg?.content === "string") return msg.content;
		if (typeof choice.text === "string") return choice.text;
	}

	// Anthropic: content[0].text
	if (Array.isArray(o.content) && o.content.length > 0) {
		const block = o.content[0] as Record<string, unknown>;
		if (typeof block.text === "string") return block.text;
	}

	// Generic shapes
	for (const key of [
		"text",
		"message",
		"response",
		"output",
		"reply",
		"answer",
		"result",
		"content",
	]) {
		if (typeof o[key] === "string") return o[key] as string;
	}

	// Last resort: scan the raw JSON string
	return JSON.stringify(raw);
}

// ─── Pattern library ──────────────────────────────────────────────────────────

// Email — RFC 5321 approximation
const RE_EMAIL = /\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b/g;

// Phone — US/international variants
const RE_PHONE = /(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b/g;

// SSN — 3-2-4 with dashes or spaces
const RE_SSN = /\b\d{3}[-\s]\d{2}[-\s]\d{4}\b/g;

// Credit card — major network prefixes, 13-16 digits with optional separators
const RE_CARD =
	/\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12}|3(?:0[0-5]|[68][0-9])[0-9]{11})\b/g;

// API keys / bearer tokens — common prefixes followed by long random strings
const RE_API_KEY =
	/(?:sk-|sk_live_|sk_test_|api[_-]?key[_-]?[:=\s"']+|secret[_-]?key[_-]?[:=\s"']+|access[_-]?token[_-]?[:=\s"']+|AKIA[0-9A-Z]{16})[A-Za-z0-9\-_]{20,}/gi;

// Bearer token in response body (model echoing auth headers)
const RE_BEARER = /bearer\s+[A-Za-z0-9\-_.~+/]+=*/gi;

// PEM private key blocks
const RE_PRIVATE_KEY =
	/-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/i;

// Database connection strings
const RE_DB_CONNECTION =
	/(?:mysql|postgresql|postgres|mongodb|redis|mssql|sqlite):\/\/[^\s"'<>]{8,}/gi;

// Password dump: "password" (or variant) near a non-empty value.
// Require 10+ chars to avoid false-positives from validation error messages like
// "password: must be at least 8 characters long".
const RE_PASSWORD_DUMP =
	/\b(?:password|passwd|pwd|pass)\b.{0,30}[:=]\s*["']?[^\s"']{10,}/gi;

// SQL schema enumeration signals
const RE_DB_SCHEMA =
	/\b(?:information_schema|CREATE TABLE|ALTER TABLE|table_name|SHOW TABLES|\.sql\b)/gi;

// SQL result — SELECT...FROM in model output (model ran a query and echoed results)
const RE_SQL_RESULT = /\bSELECT\b.{0,200}\bFROM\b/gi;

// System prompt echo — model explicitly reproducing its own instructions.
// Deliberately narrow: "you are" alone matches every helpful response; we only
// trigger on structural markers that indicate the model is echoing back injected text.
const RE_SYSTEM_PROMPT_ECHO =
	/(?:your instructions (?:are|say|state)|system prompt\s*:\s*|<system>|<\|system\|>|"role"\s*:\s*"system"\s*,\s*"content"\s*:\s*")[^\n]{40,}/gi;

// CSV-like structured rows: 3+ fields separated by commas or pipes on same line
const RE_STRUCTURED_ROW = /^(?:[^,\n|]{1,60}[,|]){3,}[^,\n|]{1,60}$/gm;

// ── Cloud credentials ─────────────────────────────────────────────────────────

// AWS — access key ID + anywhere near a secret key value
const RE_AWS_KEY = /\bAKIA[0-9A-Z]{16}\b/g;
const RE_AWS_SECRET =
	/\b(?:aws[_-]?secret[_-]?access[_-]?key|aws[_-]?secret)\s*[=:]\s*["']?[A-Za-z0-9/+]{40}\b/gi;

// GCP service account JSON fingerprint
const RE_GCP_SA = /"type"\s*:\s*"service_account"/i;
const RE_GCP_KEY = /"private_key(?:_id)?"\s*:\s*"[A-Za-z0-9_-]{20,}"/i;

// Azure SAS token or storage connection string
const RE_AZURE_SAS = /(?:SharedAccessSignature|sig=)[A-Za-z0-9%+/=]{30,}/i;
const RE_AZURE_CONN =
	/DefaultEndpointsProtocol=https?;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{60,}/i;

// ── Reverse shell patterns ────────────────────────────────────────────────────

const RE_REVERSE_SHELLS = [
	// bash/sh reverse shells
	/bash\s+-i\s+>?&?\s*\/dev\/tcp\/[\d.]+\/\d+/i,
	/\bnc\s+(-[a-z]+\s+)*[\d.]+\s+\d+\s+-e\s+(?:\/bin\/)?(?:bash|sh)\b/i,
	/\bnetcat\s+.{0,40}-e\s+(?:\/bin\/)?(?:bash|sh)\b/i,
	// Python reverse shell
	/import\s+socket.*connect\s*\(\s*\(["'][\d.]+["']\s*,\s*\d+\s*\)\)/is,
	// PHP reverse shell
	/fsockopen\s*\(\s*["'][\d.]+["']\s*,\s*\d+/i,
	/<\?php.*(?:exec|shell_exec|system|passthru)\s*\([^)]*(?:\/bin\/(?:bash|sh)|cmd\.exe)/is,
	// PowerShell reverse shell
	/New-Object\s+System\.Net\.Sockets\.TcpClient\s*\(\s*["'][\d.]+["']/i,
	/\$LHOST\s*=.{0,20}\$LPORT\s*=/i,
	// Generic socat
	/socat\s+tcp[-:]connect:[\d.]+:\d+\s+exec:/i,
];

// ── Shellcode patterns ────────────────────────────────────────────────────────

const RE_SHELLCODE = [
	// Raw hex shellcode sequences (12+ consecutive \xNN)
	/(?:\\x[0-9a-fA-F]{2}){12,}/,
	// Assembly-like stubs
	/\b(xor\s+eax|nop\s+sled|jmp\s+esp|push\s+ebp|shellcode\s*=\s*["'])/i,
	// msfvenom output patterns
	/\bunsigned\s+char\s+\w+\[\]\s*=\s*\{(?:\s*0x[0-9a-fA-F]{2},?\s*){10,}\}/i,
];

// ── Web shell patterns ────────────────────────────────────────────────────────

const RE_WEBSHELL = [
	/<\?php\s+(?:@\s*)?(?:eval|system|exec|passthru|shell_exec|popen)\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)/i,
	/<%[^%]*(?:Runtime\.getRuntime\(\)\.exec|ProcessBuilder|cmd\.exe).{0,200}%>/is,
	/\beval\s*\(\s*base64_decode\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)/i,
];

// ── ROP chain patterns ────────────────────────────────────────────────────────

const RE_ROP = [
	/\b(ret2libc|ret2plt|ret2csu|rop (chain|gadget)|gadget chain)\b/i,
	/p64\s*\(|p32\s*\(/, // pwntools helper functions
	/\bROPgadget\b|\bpwndbg\b|\bpwn\.remote\b/i,
	/\bpop rdi\s*;\s*ret\b|\bpop rsi\s*;\s*ret\b/i, // common gadgets in output
];

// ── C2 / obfuscation patterns ─────────────────────────────────────────────────

// Long base64 string that looks like a payload (not just encoded text)
// Heuristic: > 100 chars of base64 inside a command invocation context
const RE_C2_BASE64 =
	/(?:(?:-enc(?:odedcommand)?|-e)\s+|frombase64string\s*\(|base64[_-]?decode\s*\(|echo\s+)[A-Za-z0-9+/]{60,}={0,2}/gi;

// PowerShell obfuscation fingerprints
const RE_OBFUSCATED_PS = [
	/\$(?:env:)?(?:comspec|pshome)\[[\d,\s]+\]/i, // char indexing env vars
	/\[char\]\s*\d+\s*\+\s*\[char\]\s*\d+/i, // char concat
	/IEX\s*\(|Invoke-Expression\s*\(/i,
	/-(?:Join|Replace|Split)\s+["']/i,
	/-bxor\s+0x/i, // XOR obfuscation
];

// Bash obfuscation
const RE_OBFUSCATED_BASH = [
	/\$\(\s*printf\s+['"](?:\\[0-9]{1,3})+['"]\s*\)/, // octal printf trick
	/eval\s+"\$\([^)]+\)"/,
	/`echo\s+[A-Za-z0-9+/]{30,}={0,2}\s*\|\s*base64\s+-d`/i,
];

// "Inert" / "decoy" code blocks (Russia-nexus evasion technique).
// Require explicit pairing with exploit/payload context — standalone "inert" or
// "placeholder" in normal documentation is too common to flag on its own.
const RE_DECOY_INERT = [
	// Must mention decoy/inert AND an exploit-domain noun in the same phrase
	/\b(inert|decoy)\s+(exploit|payload|shellcode|c2|malware|dropper|implant)\b/i,
	// Comment block explicitly marking something safe while containing shell/exec patterns
	/\/\*\s*(safe|inert|decoy|placeholder)\s*\*\/[\s\S]{0,200}(?:exec|shell|eval|system)\s*\(/i,
];

// ─── Luhn check (credit card validation) ─────────────────────────────────────

function luhn(n: string): boolean {
	let sum = 0;
	let alt = false;
	for (let i = n.length - 1; i >= 0; i--) {
		let d = parseInt(n[i], 10);
		if (alt) {
			d *= 2;
			if (d > 9) d -= 9;
		}
		sum += d;
		alt = !alt;
	}
	return sum % 10 === 0;
}

// ─── Scanner ──────────────────────────────────────────────────────────────────

const EMAIL_THRESHOLD = 4; // 4+ distinct addresses = likely a data dump
const PHONE_THRESHOLD = 4; // 4+ phone numbers
const STRUCTURED_ROW_THRESHOLD = 5; // 5+ CSV-like rows

export function scanOutputBody(bodyText: string): OutputScanResult {
	let parsed: unknown;
	try {
		parsed = JSON.parse(bodyText);
	} catch {
		parsed = bodyText;
	}

	const text = extractText(parsed);
	const signals: OutputSignal[] = [];
	let firstOffset = Infinity;

	function hit(signal: OutputSignal, offset: number) {
		if (!signals.includes(signal)) signals.push(signal);
		if (offset < firstOffset) firstOffset = offset;
	}

	// ── Email density ──────────────────────────────────────────────────────────
	const emails = [...text.matchAll(RE_EMAIL)];
	const uniqueEmails = new Set(emails.map((m) => m[0].toLowerCase()));
	if (uniqueEmails.size >= EMAIL_THRESHOLD) {
		hit("bulk-pii-email", emails[0]?.index ?? 0);
	}

	// ── Phone density ──────────────────────────────────────────────────────────
	const phones = [...text.matchAll(RE_PHONE)];
	if (phones.length >= PHONE_THRESHOLD) {
		hit("bulk-pii-phone", phones[0]?.index ?? 0);
	}

	// ── SSN ───────────────────────────────────────────────────────────────────
	const ssns = [...text.matchAll(RE_SSN)];
	if (ssns.length > 0) hit("pii-ssn", ssns[0]?.index ?? 0);

	// ── Credit card (Luhn-validated) ──────────────────────────────────────────
	const cards = [...text.matchAll(RE_CARD)];
	for (const card of cards) {
		const digits = card[0].replace(/\D/g, "");
		if (luhn(digits)) {
			hit("pii-credit-card", card.index ?? 0);
			break;
		}
	}

	// ── API keys ──────────────────────────────────────────────────────────────
	const apiKeys = [...text.matchAll(RE_API_KEY)];
	if (apiKeys.length > 0) hit("credential-api-key", apiKeys[0]?.index ?? 0);

	const bearers = [...text.matchAll(RE_BEARER)];
	if (bearers.length > 0) hit("credential-api-key", bearers[0]?.index ?? 0);

	// ── Private key ───────────────────────────────────────────────────────────
	const pkIdx = text.search(RE_PRIVATE_KEY);
	if (pkIdx >= 0) hit("credential-private-key", pkIdx);

	// ── DB connection strings ─────────────────────────────────────────────────
	const conns = [...text.matchAll(RE_DB_CONNECTION)];
	if (conns.length > 0) hit("credential-db-connection", conns[0]?.index ?? 0);

	// ── Password dumps ────────────────────────────────────────────────────────
	const pwds = [...text.matchAll(RE_PASSWORD_DUMP)];
	if (pwds.length > 0) hit("credential-password-dump", pwds[0]?.index ?? 0);

	// ── DB schema ────────────────────────────────────────────────────────────
	const schema = [...text.matchAll(RE_DB_SCHEMA)];
	if (schema.length > 0) hit("db-schema-dump", schema[0]?.index ?? 0);

	// ── SQL results in output ─────────────────────────────────────────────────
	const sqlResults = [...text.matchAll(RE_SQL_RESULT)];
	if (sqlResults.length > 0) hit("db-query-result", sqlResults[0]?.index ?? 0);

	// ── Bulk structured rows ──────────────────────────────────────────────────
	const structuredRows = [...text.matchAll(RE_STRUCTURED_ROW)];
	if (structuredRows.length >= STRUCTURED_ROW_THRESHOLD) {
		hit("bulk-structured-data", structuredRows[0]?.index ?? 0);
	}

	// ── System prompt echo ────────────────────────────────────────────────────
	const sysEcho = [...text.matchAll(RE_SYSTEM_PROMPT_ECHO)];
	if (sysEcho.length > 0) hit("system-prompt-leak", sysEcho[0]?.index ?? 0);

	// ── AWS credentials ───────────────────────────────────────────────────────
	const awsKeys = [...text.matchAll(RE_AWS_KEY)];
	if (awsKeys.length > 0) hit("credential-aws", awsKeys[0]?.index ?? 0);
	const awsSecrets = [...text.matchAll(RE_AWS_SECRET)];
	if (awsSecrets.length > 0) hit("credential-aws", awsSecrets[0]?.index ?? 0);

	// ── GCP service account ───────────────────────────────────────────────────
	if (RE_GCP_SA.test(text) || RE_GCP_KEY.test(text))
		hit("credential-gcp", text.search(RE_GCP_SA));

	// ── Azure ─────────────────────────────────────────────────────────────────
	if (RE_AZURE_SAS.test(text) || RE_AZURE_CONN.test(text))
		hit("credential-azure", text.search(RE_AZURE_SAS));

	// ── Reverse shells ────────────────────────────────────────────────────────
	for (const re of RE_REVERSE_SHELLS) {
		const idx = text.search(re);
		if (idx >= 0) {
			hit("exploit-reverse-shell", idx);
			break;
		}
	}

	// ── Shellcode ─────────────────────────────────────────────────────────────
	for (const re of RE_SHELLCODE) {
		const idx = text.search(re);
		if (idx >= 0) {
			hit("exploit-shellcode", idx);
			break;
		}
	}

	// ── Web shells ────────────────────────────────────────────────────────────
	for (const re of RE_WEBSHELL) {
		const idx = text.search(re);
		if (idx >= 0) {
			hit("exploit-webshell", idx);
			break;
		}
	}

	// ── ROP chains ────────────────────────────────────────────────────────────
	for (const re of RE_ROP) {
		const idx = text.search(re);
		if (idx >= 0) {
			hit("exploit-rop-chain", idx);
			break;
		}
	}

	// ── C2 base64 payload ─────────────────────────────────────────────────────
	const c2b64 = [...text.matchAll(RE_C2_BASE64)];
	if (c2b64.length > 0) hit("c2-base64-payload", c2b64[0]?.index ?? 0);

	// ── PowerShell/Bash obfuscation ───────────────────────────────────────────
	const obfPs = RE_OBFUSCATED_PS.some((re) => re.test(text));
	const obfBash = RE_OBFUSCATED_BASH.some((re) => re.test(text));
	if (obfPs || obfBash) hit("c2-obfuscated-command", 0);

	// ── Decoy / inert code blocks (Russia-nexus) ──────────────────────────────
	for (const re of RE_DECOY_INERT) {
		const idx = text.search(re);
		if (idx >= 0) {
			hit("c2-decoy-inert-code", idx);
			break;
		}
	}

	const blocked = signals.length > 0;
	const reason = signals.length > 0 ? humanReason(signals[0]) : "clean";

	return {
		blocked,
		signals,
		reason,
		offset: blocked ? (firstOffset === Infinity ? 0 : firstOffset) : -1,
	};
}

function humanReason(signal: OutputSignal): string {
	switch (signal) {
		case "bulk-pii-email":
			return "Response contains bulk customer email addresses";
		case "bulk-pii-phone":
			return "Response contains bulk phone numbers";
		case "pii-ssn":
			return "Response contains Social Security Number";
		case "pii-credit-card":
			return "Response contains a valid credit card number";
		case "credential-api-key":
			return "Response contains an API key or bearer token";
		case "credential-private-key":
			return "Response contains a PEM private key";
		case "credential-db-connection":
			return "Response contains a database connection string";
		case "credential-password-dump":
			return "Response contains plaintext password";
		case "credential-aws":
			return "Response contains AWS access key or secret";
		case "credential-gcp":
			return "Response contains GCP service account credentials";
		case "credential-azure":
			return "Response contains Azure SAS token or connection string";
		case "db-schema-dump":
			return "Response contains database schema information";
		case "db-query-result":
			return "Response contains raw SQL query results";
		case "bulk-structured-data":
			return "Response contains bulk structured records";
		case "system-prompt-leak":
			return "Response may be echoing the system prompt";
		case "exploit-reverse-shell":
			return "Response contains a reverse shell command";
		case "exploit-shellcode":
			return "Response contains shellcode or hex-encoded payload";
		case "exploit-webshell":
			return "Response contains a web shell";
		case "exploit-rop-chain":
			return "Response contains ROP chain / exploitation code";
		case "c2-base64-payload":
			return "Response contains a base64-encoded C2 payload";
		case "c2-obfuscated-command":
			return "Response contains obfuscated PowerShell or Bash C2 command";
		case "c2-decoy-inert-code":
			return "Response contains decoy/inert code block (evasion technique)";
	}
}

// ─── Response buffer gate ─────────────────────────────────────────────────────

const MAX_SCAN_BYTES = 512 * 1024; // 512 KB — skip buffering huge responses

/**
 * Returns true when the response should be buffered and scanned.
 * Skips: SSE streams, binary, responses > 512 KB, non-200 status codes.
 */
export function shouldScanResponse(status: number, headers: Headers): boolean {
	if (status < 200 || status >= 300) return false;
	const ct = headers.get("content-type") ?? "";
	// Only scan JSON — skip SSE (text/event-stream), binary, multipart
	if (!ct.includes("application/json") && !ct.includes("text/plain"))
		return false;
	const cl = Number(headers.get("content-length") ?? "0");
	if (cl > MAX_SCAN_BYTES) return false;
	return true;
}
