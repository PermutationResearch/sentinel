/**
 * Centralised env-derived configuration.
 *
 * Import from this module instead of reading process.env directly inside
 * route handlers or service functions so that every constant is defined
 * in one place and typed correctly.
 */

import { randomBytes } from "node:crypto";
import { getAddress } from "viem";
import {
	freeChatRelayFromEnv,
	freeChatUpstreamFromEnv,
} from "./chat-provider.js";

export const DEV_MODE = process.env.DEV_MODE === "true";
/** Single-host, loopback-only Sentinel API for an owner-operated Hearth instance. */
export const PRIVATE_MODE = process.env.SENTINEL_PRIVATE_MODE === "true";
/**
 * Keep user-authority and security events in this server's own database
 * instead of delivering them to webhooks. Private mode always does; a
 * single-server deployment can opt in with SENTINEL_OUTBOX_LOCAL_ARCHIVE.
 */
export const OUTBOX_LOCAL_ARCHIVE =
	PRIVATE_MODE || process.env.SENTINEL_OUTBOX_LOCAL_ARCHIVE === "true";

export function requireEnv(name: string): string {
	const value = process.env[name]?.trim();
	if (!value) throw new Error(`${name} is required`);
	return value;
}

// ─── Env validation (production only) ─────────────────────────────────────────
// Called once at startup in src/index.ts.
export function assertProductionEnv(): void {
	if (PRIVATE_MODE) {
		if (DEV_MODE || process.env.SENTINEL_LISTEN_HOST?.trim() !== "127.0.0.1") {
			throw new Error(
				"Private mode requires production mode and an IPv4 loopback listener",
			);
		}
		for (const [name, protocols] of [
			["DATABASE_URL", ["postgres:", "postgresql:"]],
			["REDIS_URL", ["redis:", "rediss:"]],
			["INSPECTOR_URL", ["http:"]],
		] as const) {
			let url: URL;
			try {
				url = new URL(process.env[name] ?? "");
			} catch {
				throw new Error(`Private mode requires a loopback ${name}`);
			}
			if (
				url.hostname !== "127.0.0.1" ||
				!(protocols as readonly string[]).includes(url.protocol)
			)
				throw new Error(
					`Private mode requires a loopback ${name} with a supported protocol`,
				);
		}
	}
	if (
		OUTBOX_LOCAL_ARCHIVE &&
		(process.env.USER_OUTBOX_WEBHOOK_URL?.trim() ||
			process.env.SECURITY_OUTBOX_WEBHOOK_URL?.trim())
	) {
		throw new Error(
			"The local outbox archive keeps events in this server's database and does not accept webhook URLs",
		);
	}
	if (process.env.DEV_MODE === "true") {
		if (!(process.env.ADMIN_API_KEY ?? "").trim()) {
			console.warn(
				"[startup] ADMIN_API_KEY is empty — admin routes, dashboard login, and VeilStream dev secret fallback are disabled",
			);
		}
		return;
	}

	const required: [string, string][] = [
		["ADMIN_API_KEY", "required for admin API access (min 32 chars)"],
		[
			"DATABASE_URL",
			"required for authoritative users, billing, organizations, evidence, and audit state",
		],
		[
			"REDIS_URL",
			"required for distributed rate limits, lockouts, idempotency, and shared caches",
		],
		[
			"USER_AUTHORITY_ENCRYPTION_KEY",
			"required to encrypt recoverable tenant API keys in PostgreSQL",
		],
		[
			"USER_OUTBOX_WEBHOOK_URL",
			"required for durable user-authority event delivery and reconciliation",
		],
		[
			"SECURITY_OUTBOX_WEBHOOK_URL",
			"required for durable trust-receipt and compliance-event delivery",
		],
		[
			"SECURITY_OUTBOX_WEBHOOK_SECRET",
			"required to authenticate trust-receipt and compliance-event webhooks",
		],
		[
			"DASHBOARD_SESSION_SECRET",
			"required for dashboard session HMAC — must be a dedicated secret, not ADMIN_API_KEY",
		],
		[
			"MFA_ENCRYPTION_KEY",
			"required to encrypt TOTP factors and derive recovery-code hashes",
		],
		[
			"AGENT_IDENTITY_HASH_KEY",
			"required to pseudonymize portable agent identity bindings",
		],
		["STRIPE_SECRET_KEY", "required for billing (subscriptions + credits)"],
		[
			"STRIPE_WEBHOOK_SECRET",
			"required for Stripe webhook signature verification",
		],
		[
			"RESEND_API_KEY",
			"required for transactional email (verification, reports)",
		],
		[
			"PROBE_VERIFICATION_SECRET",
			"required for probe domain-ownership verification HMAC — dedicated secret, not ADMIN_API_KEY",
		],
	];

	const privateOptional = new Set([
		"USER_OUTBOX_WEBHOOK_URL",
		"SECURITY_OUTBOX_WEBHOOK_URL",
		"STRIPE_SECRET_KEY",
		"STRIPE_WEBHOOK_SECRET",
		"RESEND_API_KEY",
	]);
	const localArchiveOptional = new Set([
		"USER_OUTBOX_WEBHOOK_URL",
		"SECURITY_OUTBOX_WEBHOOK_URL",
	]);
	const missing = required.filter(
		([k]) =>
			!(PRIVATE_MODE && privateOptional.has(k)) &&
			!(OUTBOX_LOCAL_ARCHIVE && localArchiveOptional.has(k)) &&
			!process.env[k],
	);
	if (missing.length) {
		console.error(
			"\n  [startup] Missing required environment variables in production:\n",
		);
		for (const [k, desc] of missing) console.error(`    ✗  ${k}  —  ${desc}`);
		console.error(
			"\n  Set these in your .env file or deployment environment and restart.\n",
		);
		process.exit(1);
	}

	const adminKey = (process.env.ADMIN_API_KEY ?? "").trim();
	if (adminKey.length < 32) {
		console.error(
			"\n  [startup] ADMIN_API_KEY must be set to a non-empty string of at least 32 characters in production.\n",
		);
		process.exit(1);
	}
	const userAuthorityKey = (
		process.env.USER_AUTHORITY_ENCRYPTION_KEY ?? ""
	).trim();
	if (userAuthorityKey.length < 32 || userAuthorityKey === adminKey) {
		console.error(
			"\n  [startup] USER_AUTHORITY_ENCRYPTION_KEY must contain at least 32 characters and must not reuse ADMIN_API_KEY.\n",
		);
		process.exit(1);
	}
	const securityOutboxSecret = (
		process.env.SECURITY_OUTBOX_WEBHOOK_SECRET ?? ""
	).trim();
	if (
		securityOutboxSecret.length < 32 ||
		securityOutboxSecret === adminKey ||
		securityOutboxSecret === userAuthorityKey
	) {
		console.error(
			"\n  [startup] SECURITY_OUTBOX_WEBHOOK_SECRET must contain at least 32 characters and must not reuse ADMIN_API_KEY or USER_AUTHORITY_ENCRYPTION_KEY.\n",
		);
		process.exit(1);
	}
	const mfaEncryptionKey = (process.env.MFA_ENCRYPTION_KEY ?? "").trim();
	if (
		mfaEncryptionKey.length < 32 ||
		mfaEncryptionKey === adminKey ||
		mfaEncryptionKey === userAuthorityKey ||
		mfaEncryptionKey === securityOutboxSecret
	) {
		console.error(
			"\n  [startup] MFA_ENCRYPTION_KEY must contain at least 32 characters and must not reuse another application secret.\n",
		);
		process.exit(1);
	}
	const agentIdentityHashKey = (
		process.env.AGENT_IDENTITY_HASH_KEY ?? ""
	).trim();
	if (
		agentIdentityHashKey.length < 32 ||
		[
			adminKey,
			userAuthorityKey,
			securityOutboxSecret,
			mfaEncryptionKey,
		].includes(agentIdentityHashKey)
	) {
		console.error(
			"\n  [startup] AGENT_IDENTITY_HASH_KEY must contain at least 32 characters and must not reuse another application secret.\n",
		);
		process.exit(1);
	}

	// Proxy encryption key — a default is shipped in dev; must be rotated for production.
	const encKey = process.env.PROXY_ENCRYPTION_KEY ?? "";
	if (!encKey || encKey === "default-dev-key-change-in-production") {
		console.error(
			"\n  [startup] PROXY_ENCRYPTION_KEY is not set or is the default dev value.\n" +
				"  Generate a strong key: openssl rand -base64 32\n" +
				"  Then set it in your deployment environment.\n",
		);
		process.exit(1);
	}

	// Trust receipts — the private key must be stable across instances so receipt
	// signatures remain verifiable by callers and for audit/dispute resolution.
	if (!process.env.TRUST_RECEIPT_PRIVATE_KEY_PEM) {
		console.error(
			"\n  [startup] TRUST_RECEIPT_PRIVATE_KEY_PEM is not set.\n" +
				"  Trust receipts require a stable Ed25519 key pair across all instances.\n" +
				"  Without it, receipts signed by one instance cannot be verified after\n" +
				"  a restart or by a sibling instance — breaking audit and dispute resolution.\n" +
				"  Generate: openssl genpkey -algorithm ed25519 | tee private.pem\n" +
				"           openssl pkey -in private.pem -pubout > public.pem\n" +
				"  Then set TRUST_RECEIPT_PRIVATE_KEY_PEM and TRUST_RECEIPT_PUBLIC_KEY_PEM.\n",
		);
		process.exit(1);
	}

	if ((process.env.REQUIRE_ADMIN_IP_ALLOWLIST ?? "false") === "true") {
		const list = (process.env.ADMIN_IP_ALLOWLIST ?? "").trim();
		if (!list) {
			console.error(
				"\n  [startup] REQUIRE_ADMIN_IP_ALLOWLIST=true but ADMIN_IP_ALLOWLIST is empty — " +
					"set CIDRs/IPs or disable REQUIRE_ADMIN_IP_ALLOWLIST.\n",
			);
			process.exit(1);
		}
	}

	// VeilStream vault key — must be a dedicated secret, never shared with ADMIN_API_KEY.
	// Using ADMIN_API_KEY as the fallback would break all active sessions on key rotation.
	const vsSecret = (process.env.VEILSTREAM_SESSION_SECRET ?? "").trim();
	if (!vsSecret) {
		console.error(
			"\n  [startup] VEILSTREAM_SESSION_SECRET is not set.\n" +
				"  VeilStream vault HMAC keys are derived from this secret — without a stable,\n" +
				"  dedicated value, PASP anchors cannot be verified across restarts or instances.\n" +
				"  Generate: openssl rand -base64 32\n" +
				"  Then set VEILSTREAM_SESSION_SECRET in your deployment environment.\n",
		);
		process.exit(1);
	}

	const pairwiseSubjectSecret = (
		process.env.PAIRWISE_SUBJECT_SECRET ?? ""
	).trim();
	if (!pairwiseSubjectSecret || pairwiseSubjectSecret.length < 32) {
		console.error(
			"\n  [startup] PAIRWISE_SUBJECT_SECRET must be a dedicated secret of at least 32 characters.\n" +
				"  It derives organization- and purpose-scoped rotating subject references.\n" +
				"  Generate: openssl rand -base64 32\n" +
				"  Do not reuse ADMIN_API_KEY, VEILSTREAM_SESSION_SECRET, or a signing key.\n",
		);
		process.exit(1);
	}

	if ((process.env.FEDERATION_ENABLED ?? "false") === "true") {
		const federationReferenceSecret = (
			process.env.FEDERATION_REFERENCE_SECRET ?? ""
		).trim();
		if (federationReferenceSecret.length < 32) {
			console.error(
				"\n  [startup] FEDERATION_REFERENCE_SECRET must contain at least 32 characters when federation is enabled.\n" +
					"  It protects rotating actor, contributor, and entity references from dictionary attacks.\n" +
					"  Generate: openssl rand -base64 32\n" +
					"  Do not reuse identity, encryption, receipt-signing, or VeilStream keys.\n",
			);
			process.exit(1);
		}
	}

	// Privy — validate credentials at startup when enabled to fail fast rather than
	// on the first auth request.
	if ((process.env.PRIVY_ENABLED ?? "false") === "true") {
		const privyMissing: string[] = [];
		if (!process.env.PRIVY_APP_ID?.trim()) privyMissing.push("PRIVY_APP_ID");
		if (!process.env.PRIVY_APP_SECRET?.trim())
			privyMissing.push("PRIVY_APP_SECRET");
		if (privyMissing.length) {
			console.error(
				`\n  [startup] PRIVY_ENABLED=true but missing: ${privyMissing.join(", ")}\n` +
					"  Set these variables or set PRIVY_ENABLED=false.\n",
			);
			process.exit(1);
		}
	}
}

// ─── Core config ───────────────────────────────────────────────────────────────

export const ADMIN_API_KEY = process.env.ADMIN_API_KEY ?? "";
export const PORT = Number(process.env.PORT) || 8000;
// Unset preserves Node's existing default; set a loopback address for private deployments.
export const LISTEN_HOST =
	process.env.SENTINEL_LISTEN_HOST?.trim() || undefined;
export const BASE_URL = process.env.BASE_URL ?? `http://localhost:${PORT}`;

// ─── Auth / billing ────────────────────────────────────────────────────────────

export const PRIVY_ENABLED =
	(process.env.PRIVY_ENABLED ?? (DEV_MODE ? "true" : "false")) === "true";

export const RESEND_API_KEY = process.env.RESEND_API_KEY ?? "";
export const REPORTS_FROM =
	process.env.REPORTS_FROM ?? "reports@reputation-api.dev";

// ─── Reputation backend ────────────────────────────────────────────────────────

export const REPUTATION_BACKEND: string =
	process.env.REPUTATION_BACKEND ??
	(!DEV_MODE &&
	process.env.RPC_URL &&
	process.env.REPUTATION_REGISTRY &&
	process.env.SERVICE_PRIVATE_KEY
		? "evm"
		: "offchain");

export const USE_EVM_BACKEND = REPUTATION_BACKEND === "evm";

export const RPC_URL = process.env.RPC_URL;
export const REPUTATION_ADDR = USE_EVM_BACKEND
	? getAddress(requireEnv("REPUTATION_REGISTRY"))
	: null;
export const PRIVATE_KEY = USE_EVM_BACKEND
	? (requireEnv("SERVICE_PRIVATE_KEY") as `0x${string}`)
	: null;

/** Chain id for REPUTATION_BACKEND=evm RPC (Base=8453, Optimism=10, Ethereum=1, …). */
export const EVM_CHAIN_ID = Number(
	process.env.EVM_CHAIN_ID ?? process.env.CHAIN_ID ?? "1",
);

/** When EVM write/read cannot resolve ERC-8004 token id, fall back to off-chain store / legacy BigInt(internalId). Off by default outside dev. */
export const ERC8004_EVM_FALLBACK_OFFCHAIN =
	(process.env.ERC8004_EVM_FALLBACK_OFFCHAIN ??
		(DEV_MODE ? "true" : "false")) === "true";

/** If true, EVM use requires an active provider-verified ERC-8004 identity binding plus its authority-gated cache entry. On by default in production. */
export const ERC8004_REQUIRE_MAPPING_FOR_EVM =
	(process.env.ERC8004_REQUIRE_MAPPING_FOR_EVM ??
		(DEV_MODE ? "false" : "true")) === "true";

export const ERC8004_WRITE_MAX_RETRIES = Number(
	process.env.ERC8004_WRITE_MAX_RETRIES ?? "3",
);

// ─── Feature dormancy flags ──────────────────────────────────────────────────
// ERC-8004 and x402 are kept as dormant options while the flywheel is the
// priority. Set FEATURE_ERC8004_ACTIVE=true / FEATURE_X402_ACTIVE=true to
// re-enable write endpoints and active development paths.

/** When false, ERC-8004 write/mapping endpoints return 503. Read-only lookups remain available. */
export const FEATURE_ERC8004_ACTIVE =
	(process.env.FEATURE_ERC8004_ACTIVE ?? "false") === "true";

// ─── Free chat (/chat/v1/*) ───────────────────────────────────────────────────
// The provider and its one model come from FREE_CHAT_PROVIDER (a preset) or
// FREE_CHAT_UPSTREAM_BASE_URL and FREE_CHAT_MODEL, plus
// FREE_CHAT_UPSTREAM_API_KEY. See chat-provider.ts. Without them chat answers 503.
/** Encrypted relay: on when the provider is Tinfoil or Phala. See chat-provider.ts. */
export const FREE_CHAT_RELAY = freeChatRelayFromEnv(process.env);
/**
 * Plain chat, where this server reads each prompt to forward it. Off whenever
 * the encrypted relay is on, so that no route receives chat text.
 */
export const FREE_CHAT_UPSTREAM = FREE_CHAT_RELAY
	? undefined
	: freeChatUpstreamFromEnv(process.env);
/**
 * The private chat's web search. SEARXNG_URL points at a self-hosted SearXNG
 * (free, open source) and is asked first; BRAVE_SEARCH_API_KEY adds Brave's
 * paid API, used when SearXNG fails or finds nothing. With neither, the search
 * mode is not offered. Searches count against their own daily allowance, the
 * same size as the account's prompts.
 */
export const SEARXNG_URL = process.env.SEARXNG_URL?.trim() || undefined;
export const BRAVE_SEARCH_API_KEY =
	process.env.BRAVE_SEARCH_API_KEY?.trim() || undefined;
/**
 * How long, in milliseconds, each search backend may take; unset means the
 * route's own default. Development raises it for its slower stand-in.
 */
export const CHAT_SEARCH_TIMEOUT_MS = (() => {
	const raw = process.env.CHAT_SEARCH_TIMEOUT_MS?.trim();
	if (!raw) return undefined;
	const value = Number(raw);
	if (!Number.isInteger(value) || value <= 0)
		throw new Error("CHAT_SEARCH_TIMEOUT_MS must be a positive whole number");
	return value;
})();
/** Where searches go; development points it at a local stand-in. */
export const BRAVE_SEARCH_ENDPOINT =
	process.env.BRAVE_SEARCH_ENDPOINT?.trim() ||
	"https://api.search.brave.com/res/v1/web/search";
/**
 * Cloudflare Turnstile site key (public). With TURNSTILE_SECRET_KEY, the chat
 * page shows the check and email sign-in requires it.
 */
export const TURNSTILE_SITE_KEY =
	process.env.TURNSTILE_SITE_KEY?.trim() || undefined;
/** The name shown on the chat page. */
export const CHAT_APP_NAME =
	process.env.CHAT_APP_NAME?.trim() || "Private Chat";
/** Prompts per account in each window. */
export const FREE_CHAT_PROMPTS = Number(process.env.FREE_CHAT_PROMPTS ?? 10);
/** Window length; it opens with the account's first prompt. */
export const FREE_CHAT_WINDOW_MS = Number(
	process.env.FREE_CHAT_WINDOW_MS ?? 86_400_000,
);
export const FREE_CHAT_MAX_OUTPUT_TOKENS = Number(
	process.env.FREE_CHAT_MAX_OUTPUT_TOKENS ?? 1024,
);
export const FREE_CHAT_MAX_REQUEST_BYTES = Number(
	process.env.FREE_CHAT_MAX_REQUEST_BYTES ?? 262_144,
);

/** When false, x402 payment endpoints return 503. Existing settlement records remain queryable. */
export const FEATURE_X402_ACTIVE =
	(process.env.FEATURE_X402_ACTIVE ?? "false") === "true";

/** When false, MPP (mpp.dev) payment endpoints return 503. Dormant by default, like x402. */
export const FEATURE_MPP_ACTIVE =
	(process.env.FEATURE_MPP_ACTIVE ?? "false") === "true";

/** Federation v2 stays off by default until its dedicated reference key exists. */
export const FEDERATION_ENABLED =
	(process.env.FEDERATION_ENABLED ?? (DEV_MODE ? "true" : "false")) === "true";
const _federationDevEphemeral = `dev-federation-${randomBytes(24).toString("hex")}`;
export const FEDERATION_REFERENCE_SECRET =
	(process.env.FEDERATION_REFERENCE_SECRET ?? "").trim() ||
	(DEV_MODE || process.env.NODE_TEST_CONTEXT ? _federationDevEphemeral : "");
export const FEDERATION_REFERENCE_EPOCH_DAYS = Math.min(
	30,
	Math.max(1, Number(process.env.FEDERATION_REFERENCE_EPOCH_DAYS ?? 8)),
);

// ─── ERC-8004 read-only (on-chain summary; independent of REPUTATION_BACKEND) ─

export const ERC8004_READ_ENABLED =
	(process.env.ERC8004_READ_ENABLED ?? "false") === "true";
export const ERC8004_RPC_URL = (
	process.env.ERC8004_RPC_URL ??
	process.env.RPC_URL ??
	""
).trim();
export const ERC8004_REPUTATION_REGISTRY = (
	process.env.ERC8004_REPUTATION_REGISTRY ??
	process.env.REPUTATION_REGISTRY ??
	""
).trim();
export const ERC8004_CHAIN_ID = Number(process.env.ERC8004_CHAIN_ID ?? "8453");
export const ERC8004_SUMMARY_CLIENT_ADDRESSES =
	process.env.ERC8004_SUMMARY_CLIENT_ADDRESSES ?? "";

export function getErc8004RegistryAddress(): `0x${string}` | null {
	if (!ERC8004_REPUTATION_REGISTRY) return null;
	try {
		return getAddress(ERC8004_REPUTATION_REGISTRY);
	} catch {
		return null;
	}
}

export function erc8004ReadReady(): boolean {
	return (
		ERC8004_READ_ENABLED &&
		ERC8004_RPC_URL.length > 0 &&
		getErc8004RegistryAddress() !== null &&
		Number.isFinite(ERC8004_CHAIN_ID) &&
		ERC8004_CHAIN_ID > 0
	);
}

// ─── MPP (mpp.dev — HTTP 402, Tempo USDC rail) ────────────────────────────────
// Quickstart: https://mpp.dev/quickstart/server  ·  agent: /quickstart/agent
// Dormant by default; enable with FEATURE_MPP_ACTIVE=true. Recipient/currency
// default to MPP docs' well-known local test values for safe testnet runs.

export const MPP_ENABLED = (process.env.MPP_ENABLED ?? "false") === "true";

/** Tempo currency contract. Defaults to the MPP docs test currency. */
export const MPP_TEMPO_CURRENCY = (
	process.env.MPP_TEMPO_CURRENCY ?? "0x20c0000000000000000000000000000000000000"
).trim();

/** Payment recipient. Defaults to the well-known Anvil/Hardhat test address. */
export const MPP_PAY_TO = (
	process.env.MPP_PAY_TO ?? "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
).trim();

/**
 * Server signing key — required by the Tempo rail to sign on-chain channel
 * close/settlement (an address alone is not sufficient). Defaults to the
 * well-known Anvil account #0 private key, whose address is exactly the
 * MPP_PAY_TO default above. MUST be overridden with a funded key in prod.
 */
export const MPP_PRIVATE_KEY = (
	process.env.MPP_PRIVATE_KEY ??
	"0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
).trim();

/** Price (in currency units) charged for the MPP-gated resource. */
export const MPP_PRICE = (process.env.MPP_PRICE ?? "0.10").trim();

/**
 * MPP platform secret key (from mpp.dev). Required by Mppx.create() for the
 * facilitator/discovery surface. No safe default exists — when empty the MPP
 * server fails init gracefully and /mpp/score returns 503.
 */
export const MPP_SECRET_KEY = (process.env.MPP_SECRET_KEY ?? "").trim();

// ─── x402 (HTTP 402 + PAYMENT-REQUIRED) ───────────────────────────────────────

export const X402_ENABLED = (process.env.X402_ENABLED ?? "false") === "true";
export const X402_FACILITATOR_URL = (
	process.env.X402_FACILITATOR_URL ?? ""
).trim();
export const X402_PAY_TO = (process.env.X402_PAY_TO ?? "").trim();
export const X402_NETWORK = (process.env.X402_NETWORK ?? "eip155:8453").trim();
export const X402_PING_PRICE = process.env.X402_PING_PRICE ?? "0.01";

/** Multiply x402 quoted price by reputation tier (requires ?agentId= on /paid/ping). */
export const X402_USE_REP_MULTIPLIER =
	(process.env.X402_USE_REP_MULTIPLIER ?? "false") === "true";

/** TTL (ms) for durable x402 settlement idempotency keys (Redis). Default 25h. */
export const X402_SETTLE_IDEMPOTENCY_TTL_MS = Math.max(
	3_600_000,
	Number(process.env.X402_SETTLE_IDEMPOTENCY_TTL_MS ?? 25 * 3_600_000),
);

export type X402LedgerMode = "none" | "credit" | "consume";

const _ledger = (process.env.X402_LEDGER_MODE ?? "none").toLowerCase();
export const X402_LEDGER_MODE: X402LedgerMode =
	_ledger === "credit" || _ledger === "consume" ? _ledger : "none";

// ─── Proxy / inspector ─────────────────────────────────────────────────────────

export const INSPECTOR_URL =
	process.env.INSPECTOR_URL ?? "http://localhost:8001";
export const MAX_PROXY_JSON_BYTES = Number(
	process.env.MAX_PROXY_JSON_BYTES ?? 1_048_576,
); // 1 MB
export const DEFAULT_INSPECT_TIMEOUT_MS = Number(
	process.env.INSPECT_TIMEOUT_MS ?? (PRIVATE_MODE ? 5_000 : 350),
);
export const FP_CACHE_TTL_MS = Number(process.env.FP_CACHE_TTL_MS ?? 60_000); // 1 min

export const WEBHOOK_HOST_ALLOWLIST = (process.env.WEBHOOK_HOST_ALLOWLIST ?? "")
	.split(",")
	.map((s) => s.trim().toLowerCase())
	.filter(Boolean);

// ─── VeilStream ────────────────────────────────────────────────────────────────

// Default on in prod, off in dev (opt-out via VEILSTREAM_ENABLED=false)
export const VEILSTREAM_ENABLED = process.env.VEILSTREAM_ENABLED !== "false";

/**
 * HMAC secret for VeilStream vault session key derivation.
 * Must be a dedicated secret — never share with ADMIN_API_KEY because rotating
 * the admin key would silently invalidate all active VeilStream sessions.
 * Falls back to a dev-only placeholder; production startup rejects an unset value.
 */
const _vsDevEphemeral = `dev-ephemeral-${randomBytes(16).toString("hex")}`;
export const VEILSTREAM_SESSION_SECRET =
	(process.env.VEILSTREAM_SESSION_SECRET ?? "").trim() ||
	(DEV_MODE ? _vsDevEphemeral : "");

/** Redis key prefix for VeilStream vault sessions (isolate from cache / x402 keys). */
export const VEILSTREAM_REDIS_PREFIX =
	(process.env.VEILSTREAM_REDIS_PREFIX ?? "vs:vault:").trim() || "vs:vault:";

const _pairwiseDevEphemeral = `dev-pairwise-${randomBytes(24).toString("hex")}`;
export const PAIRWISE_SUBJECT_SECRET =
	(process.env.PAIRWISE_SUBJECT_SECRET ?? "").trim() ||
	(DEV_MODE || process.env.NODE_TEST_CONTEXT ? _pairwiseDevEphemeral : "");
export const PAIRWISE_SUBJECT_ROTATION_DAYS = Math.min(
	365,
	Math.max(1, Number(process.env.PAIRWISE_SUBJECT_ROTATION_DAYS ?? 90)),
);

// ─── Governed inference gateway (resell upstream tokens) ─────────────────────

/** When true, expose POST /v1/chat/completions via INFERENCE_CLIENT_ID proxy. */
export const INFERENCE_ENABLED = (process.env.INFERENCE_ENABLED ?? "0") === "1";

/** Proxy client slug for inference (must be registered). Default: sentinel-inference */
export const INFERENCE_CLIENT_ID =
	process.env.INFERENCE_CLIENT_ID ?? "sentinel-inference";

/** Retail price in cents per 1k tokens (prompt + completion). */
export const INFERENCE_CENTS_PER_1K_TOKENS = Math.max(
	1,
	Number(process.env.INFERENCE_CENTS_PER_1K_TOKENS ?? 3),
);
