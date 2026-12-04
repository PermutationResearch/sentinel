import "dotenv/config";
import {
	createHash,
	createHmac,
	randomUUID,
	timingSafeEqual,
} from "node:crypto";
import { fileURLToPath } from "node:url";
import { serve } from "@hono/node-server";
import { serveStatic } from "@hono/node-server/serve-static";
import type { Context, MiddlewareHandler } from "hono";
import { Hono } from "hono";
import { deleteCookie, getCookie, setCookie } from "hono/cookie";
import { z } from "zod";
import {
	EMPTY_BLOCK_VELOCITY,
	getBlockVelocity,
	recordBlock,
} from "./actor-velocity.js";
import {
	deriveAdaptive,
	injectionAdaptiveReceiptFields,
	injectionAdaptiveReceiptForActor,
} from "./adaptive-thresholds.js";
import {
	adminHttpRoutesDisabled,
	adminIpAllowlistConfigured,
} from "./admin-access.js";
import { assessAgentCreditSecurity } from "./agent-credit-security.js";
import { recordAlertableError, sendAlert } from "./alerting.js";
import { recordAccessEvent } from "./api-access-abuse.js";
import { isAdminApiKey } from "./api-key-auth.js";
import { resolveIpWeight } from "./asn-weight.js";
import {
	ASSET_PASSPORT_POLICY_VERSION,
	ASSET_STATES,
	ATTESTATION_SCHEMAS,
	AUTHORITY_HIERARCHY,
	bindEntitlement,
	createAssetPassport,
	fundLoan,
	getAssetPassport,
	getEligibility,
	getLoan,
	getPassportHistory,
	type LoanServicingCommand,
	listAssetPassports,
	listProviders,
	PassportConflictError,
	PassportGateError,
	PROVIDER_ROLES,
	recordAttestation,
	registerProvider,
	revokeAttestation,
	serviceLoan,
	transitionAsset,
	updateEntitlementToken,
} from "./asset-passport.js";
import {
	CLUSTER_SIM_THRESHOLD,
	CLUSTER_SOFT_PENALTY,
	checkAttackFingerprint,
	storeAttackFingerprint,
} from "./attack-fingerprint.js";
import {
	authLockoutClear,
	authLockoutConfig,
	authLockoutRecordFailure,
	authLockoutRejectIfLocked,
} from "./auth-lockout.js";
import {
	issueAuthSession,
	listUserAuthSessions,
	markAuthSessionMfaVerified,
	readAuthSession,
	revokeAuthSession,
	revokeUserSessions,
	rotateAuthSession,
} from "./auth-session-authority.js";
import {
	getBanditMultiplier,
	startBanditFlushScheduler,
	tierKeyFromLabel,
} from "./bandit-store.js";
import { checkBehavioralAnomaly } from "./behavioral-anomaly.js";
import {
	type CheckoutFulfilmentHooks,
	createBillingPortalSession,
	createCreditTopupCheckout,
	createResearchCreditCheckout,
	createSubscriptionCheckout,
	deleteStripeCustomer,
	handleWebhook,
	resolvePrivyIdentity,
	verifyPrivyToken,
} from "./billing.js";
import {
	type CachedScore,
	cacheGet,
	cacheInvalidate,
	cacheSet,
	cacheStats,
} from "./cache.js";
import { callerToAgentId } from "./caller-agent-id.js";
import { createChatAllowance } from "./chat-allowance.js";
import { blogCss, blogIndexHtml, blogPostHtml } from "./chat-app/blog.js";
import { BLOG_FONTS, BLOG_POSTS } from "./chat-app/blog-content.generated.js";
import { localBlogFonts } from "./chat-app/blog-local-fonts.js";
import { CHAT_APP_CSS, chatAppHtml, chatAppScript } from "./chat-app/page.js";
import * as phalaBundle from "./chat-app/phala-bundle.generated.js";
import * as tinfoilBundle from "./chat-app/secure-bundle.generated.js";
import {
	type ChatPasskeyStore,
	filePasskeyStore,
	pgPasskeyStore,
	preparePasskeyTable,
} from "./chat-passkeys.js";
import {
	appendComplianceAuditEvent,
	iso42001ReadinessStatus,
} from "./compliance.js";
import {
	assertProductionEnv,
	BASE_URL,
	BRAVE_SEARCH_API_KEY,
	BRAVE_SEARCH_ENDPOINT,
	CHAT_APP_NAME,
	CHAT_SEARCH_TIMEOUT_MS,
	DEFAULT_INSPECT_TIMEOUT_MS,
	DEV_MODE,
	ERC8004_CHAIN_ID,
	ERC8004_EVM_FALLBACK_OFFCHAIN,
	ERC8004_RPC_URL,
	ERC8004_SUMMARY_CLIENT_ADDRESSES,
	ERC8004_WRITE_MAX_RETRIES,
	erc8004ReadReady,
	FEATURE_ERC8004_ACTIVE,
	FEATURE_MPP_ACTIVE,
	FEATURE_X402_ACTIVE,
	FEDERATION_ENABLED,
	FP_CACHE_TTL_MS,
	FREE_CHAT_MAX_OUTPUT_TOKENS,
	FREE_CHAT_MAX_REQUEST_BYTES,
	FREE_CHAT_PROMPTS,
	FREE_CHAT_RELAY,
	FREE_CHAT_UPSTREAM,
	FREE_CHAT_WINDOW_MS,
	getErc8004RegistryAddress,
	INFERENCE_CENTS_PER_1K_TOKENS,
	INFERENCE_CLIENT_ID,
	INFERENCE_ENABLED,
	INSPECTOR_URL,
	LISTEN_HOST,
	MAX_PROXY_JSON_BYTES,
	MPP_PAY_TO,
	MPP_PRICE,
	OUTBOX_LOCAL_ARCHIVE,
	PORT,
	PRIVATE_MODE,
	PRIVY_ENABLED,
	REPUTATION_BACKEND,
	SEARXNG_URL,
	TURNSTILE_SITE_KEY,
	USE_EVM_BACKEND,
	VEILSTREAM_ENABLED,
	VEILSTREAM_REDIS_PREFIX,
	X402_ENABLED,
} from "./config.js";
import { renderConsoleOnboarding } from "./console/onboarding.js";
import { renderConsolePlayground } from "./console/playground.js";
import {
	type ContentPolicyConfig,
	evaluateContentPolicy,
	getDefaultPolicyConfig,
} from "./content-policy.js";
import { classifyRequestor, type RequestSignals } from "./crawler-shield.js";
import {
	CREDIT_EVENT_TYPES,
	CreditEventConflictError,
	CreditEventStateError,
	getCreditProfile,
	listCreditEvents,
	makeCreditDecision,
	recordCreditEvent,
	setCreditEventVerification,
} from "./credit-engine.js";
import { evaluateLinUcbOnShadowLog } from "./credit-linucb.js";
import {
	approveShadowModel,
	CreditShadowConflictError,
	createShadowRecommendation,
	evaluateShadowPolicy,
	getCreditShadowDashboard,
	getShadowFairnessReport,
	getShadowRecommendation,
	linkFundedLoanToShadow,
	listShadowContexts,
	listShadowModels,
	promoteShadowModel,
	recordShadowActualDecision,
	recordShadowLoanOutcome,
	registerShadowModel,
} from "./credit-shadow.js";
import {
	activeCustodyMembership,
	CUSTODY_AUTHORITY_ROLES,
	CustodyAuthorityError,
	type CustodyAuthorityRole,
	grantCustodyMembership,
	listCustodyMemberships,
	requireCustodyAuthority,
	updateCustodyMembership,
} from "./custody-authority.js";
import {
	ComplianceCaseConflictError,
	CUSTODY_COMPLIANCE_CASE_TYPES,
	listComplianceCases,
	openComplianceCase,
	reviewComplianceCase,
} from "./custody-compliance.js";
import {
	COMMITTEE_ROLES,
	createCreditProposal,
	decideCreditProposal,
	GovernanceConflictError,
	getCreditProposal,
	listCreditProposals,
} from "./custody-governance.js";
import {
	CustodyPgRepository,
	LAUNCH_EVIDENCE_KINDS,
	type LaunchEvidenceKind,
} from "./custody-pg.js";
import {
	approveCustodyPolicy,
	CustodyPolicyConflictError,
	createCustodyPolicyDraft,
	getActiveCustodyPolicy,
	listCustodyPolicies,
} from "./custody-policy.js";
import {
	getCustodyWorkspaceSnapshot,
	renderCustodyWorkspaceReport,
} from "./custody-workspace.js";
import {
	enterFastLane,
	getDecayLambda,
	SLOW_DECAY_LAMBDA,
} from "./decay-lane.js";
import {
	deleteEntityScore,
	type EntityType,
	entityRiskSummary,
	getEntityScore,
	inspectEntities,
	listEntityScores,
	normaliseEntity,
	tagEntity,
	writeEntityFeedback,
} from "./entity-reputation-store.js";
import { REPUTATION_REGISTRY_ABI } from "./erc8004-abi.js";
import {
	getMappingSnapshot,
	setMappedErc8004AgentId,
} from "./erc8004-mapping-store.js";
import {
	parseErc8004AgentId,
	parseSummaryClientAddresses,
	readErc8004Summary,
} from "./erc8004-read.js";
import { writeGiveFeedbackErc8004 } from "./erc8004-write.js";
import {
	createEscalation,
	listEscalations,
	resolveEscalation,
} from "./escalation-queue.js";
import {
	createDecisionReview,
	listDecisionReviews,
	type ReviewStatus,
	reviewStats,
} from "./false-positive-reviews.js";
import {
	assertSafeProxyForwardUrl,
	assertSafeProxyTarget,
	assertSafeWebhookTarget,
	fetchPinnedUrl,
} from "./helpers/dns-safety.js";
import {
	clampInt128,
	account as evmAccount,
	mockGetSummary,
	mockWrite,
	requirePublicClient,
	requireReputationRegistryAddress,
	requireUserFromContext,
	requireWalletClient,
	resolveEvmReputationAgentId,
} from "./helpers/evm-utils.js";
import {
	buildForwardHeaders,
	buildRelayCacheVariant,
	PROXY_DROP_RESPONSE_HEADERS,
	RequestTooLargeError,
	readRequestBodyLimited,
	shouldCacheRelayResponse,
} from "./helpers/proxy-headers.js";
import { normalizeHomoglyphs } from "./homoglyph.js";
import { diffPolicy, emitHsmEvent, resolveCompanyId } from "./hsm-ii-client.js";
import {
	acceptNegotiationMiddleware,
	requireJsonContentTypeMiddleware,
} from "./http-content-negotiation.js";
import { assessIdentityConfidence } from "./identity-confidence.js";
import { billInferenceTokens, parseTokenUsage } from "./inference-gateway.js";
import { inspectPromptFallback } from "./inspect-fallback.js";
import { enqueueJob, publicQueueStats } from "./job-queue.js";
import { logger } from "./logger.js";
import { adminAuditMiddleware } from "./middleware/admin-audit.js";
import { createAuthMiddleware } from "./middleware/auth.js";
import {
	extractClientIp,
	rateLimiterMiddleware,
} from "./middleware/rate-limiter.js";
import { securityHeadersMiddleware } from "./middleware/security-headers.js";
import {
	getMppInitError,
	initMppPaymentServer,
	mppCharge,
	mppConfigured,
} from "./mpp-instance.js";
import {
	recentEventsList,
	recordDecision,
	requestIdFromHeaders,
	securitySignalCounters,
	tenantMetricSnapshot,
	traceIdFromHeaders,
} from "./observability.js";
import { buildOpenApiDocument } from "./openapi.js";
import { scanOutputBody, shouldScanResponse } from "./output-scanner.js";
import {
	assertPostgresRuntimeRoleSafe,
	getPgPool,
	pgRecordVerifiedOutcome,
} from "./pg-storage.js";
import {
	CRYPTO_DISCOUNT,
	chatPromptsPerDay,
	getRepTier,
	isChatPlan,
	PAYG,
	PLANS,
	type PlanId,
} from "./plans.js";
import { PRIVACY_LAUNCH_EVIDENCE_KINDS } from "./privacy/assurance.js";
import { runRetention } from "./privacy/retention-jobs.js";
import {
	PostgresSubjectRightsRepository,
	PRIVACY_REQUEST_STATUSES,
	PRIVACY_REQUEST_TYPES,
} from "./privacy/subject-rights.js";
import {
	preparePrivateOutboxArchive,
	privateOutboxPublisher,
} from "./private-outbox.js";
import {
	checkProbation,
	enterProbation,
	recordProbationOutcome,
} from "./probation.js";
import { classifyPromptIntent } from "./prompt-intent.js";
import {
	applyPromptToBody,
	type RewriteResult,
	resolveRewritePreset,
	rewritePrompt,
} from "./prompt-rewrite.js";
import { buildInfluenceProvenance } from "./provenance.js";
import {
	normalizeProviderAdapter,
	PROVIDER_ADAPTER_IDS,
	providerAdapterInfo,
} from "./provider-adapters.js";
import {
	getProxyClientAuthoritative as getProxyClient,
	listProxyClientsAuthoritative as listProxyClients,
	type ProxyAuthorityActor,
	registerProxyClientAuthoritative as registerProxyClient,
	updateProxyClientPolicyAuthoritative as updateProxyClientPolicy,
	updateProxyClientRoutePoliciesAuthoritative as updateProxyClientRoutePolicies,
} from "./proxy-store.js";
import {
	ALL_PROXY_SCOPES,
	DEFAULT_PROXY_SCOPES,
	issueProxyToken,
	listProxyTokens,
	revokeProxyToken,
} from "./proxy-token-store.js";
import { checkRegistrationLimit } from "./rate-limiter.js";
import { computeRateSignal } from "./rate-signal.js";
import {
	promptFingerprint,
	redisCacheBackendName,
	redisDel,
	redisGet,
	redisIncr,
	redisIncrByFloat,
	redisSet,
	redisSetNx,
	redisZadd,
	redisZrangebyscore,
} from "./redis-cache.js";
import { recordProxyMetric, startReportingScheduler } from "./reporting.js";
import {
	assessSecurityReputation,
	normalizeSecurityScore,
	SECURITY_REPUTATION_MODEL_ARTIFACT,
} from "./reputation-assessment.js";
import {
	approvePortableIdentityBinding,
	approveReputationProvider,
	canonicalIdentityBindingPayload,
	canonicalPortableIdentityRequestPayload,
	canonicalProviderEvidencePayload,
	listPortableIdentityBindings,
	listProviderEvidence,
	PORTABLE_IDENTITY_NAMESPACES,
	REPUTATION_PROVIDER_ROLES,
	recordSignedProviderEvidence,
	resolvePortableIdentity,
	revokeReputationProvider,
	submitPortableIdentityBinding,
	submitReputationProvider,
	verifyPortableIdentityRequest,
} from "./reputation-authority.js";
import {
	getSummaryOffchain,
	writeFeedbackOffchain,
} from "./reputation-store.js";
import {
	memoryResearchCreditStore,
	pgResearchCreditStore,
	prepareResearchCreditTables,
	type ResearchCreditStore,
} from "./research-credits.js";
import {
	memoryResearchDeskTokenStore,
	pgResearchDeskTokenStore,
	prepareResearchDeskTokenTable,
	type ResearchDeskTokenStore,
} from "./research-desk-tokens.js";
import {
	memoryResearchOAuthStore,
	pgResearchOAuthStore,
	prepareResearchOAuthTable,
	type ResearchOAuthStore,
} from "./research-oauth.js";
import {
	createResearchOAuthClients,
	fetchClientDocument,
} from "./research-oauth-clients.js";
import { adminRouter } from "./routes/admin.js";
import { createChatAccountRouter } from "./routes/chat-account.js";
import { createChatBillingRouter } from "./routes/chat-billing.js";
import { createChatLoginRouter } from "./routes/chat-login.js";
import { createChatPasskeyRouter } from "./routes/chat-passkeys.js";
import { createChatRelayRouter } from "./routes/chat-relay.js";
import { createPhalaRelayRouter } from "./routes/chat-relay-phala.js";
import { createChatSearchRouter } from "./routes/chat-search.js";
import { createFreeChatRouter } from "./routes/free-chat.js";
import { createResearchAccountRouter } from "./routes/research-account.js";
import {
	createResearchMcpRouter,
	researchMcpSettingsFromEnv,
} from "./routes/research-mcp.js";
import {
	createResearchModelRouter,
	researchModelSettingsFromEnv,
} from "./routes/research-model.js";
import {
	createResearchOAuthRouter,
	RESEARCH_MCP_METADATA_PATH,
	RESEARCH_MCP_PATH,
	RESEARCH_MCP_SCOPE,
} from "./routes/research-oauth.js";
import { runtimeCacheGet, runtimeCacheSet } from "./runtime-cache.js";
import { buildSecurityManifest } from "./security-manifest.js";
import {
	securityOutboxDispatcherSnapshot,
	startSecurityOutboxDispatcher,
} from "./security-outbox.js";
import {
	classifyActionBoundary,
	effectiveDegradePolicy,
	effectivePromptFields,
	type PolicyMode,
	PRODUCT_TIER_PRESET,
	pathBypassed,
	type RoutePolicyRule,
	resolveRoutePolicy,
	STRICT_SECURITY_MODE_ENABLED,
	shouldBlockInjection,
	shouldBlockReputation,
	shouldChallenge,
	type TenantPolicy,
} from "./tenant-policy.js";
import { checkPromptAgainstThreatIntel } from "./threat-intel.js";
import {
	getReceiptPublicKeys,
	listReceiptsForTenants,
	verifySignedReceipt,
} from "./trust-receipts.js";
import {
	buildIdentityRecord,
	createFeedbackRecord,
	createValidationRecord,
	type EconomicTerms,
	listFeedbackRecords,
	listIdentityRecords,
	listValidationRecords,
	makeReviewerRef,
	upsertIdentityRecord,
} from "./trust-records.js";
import { verifyTurnstileIfConfigured } from "./turnstile.js";
import type { AppVariables, HonoEnv } from "./types.js";
import {
	consumeRequestAuthoritative,
	createEmailUserAuthoritative,
	deleteUserAuthoritative,
	emailVerificationForResendAuthoritative,
	getUserByEmailAuthoritative,
	getUserByIdAuthoritative,
	getUserByKeyAuthoritative,
	linkPrivyIdentityAuthoritative,
	updateUserAuthoritative,
	verifyEmailAuthoritative,
} from "./user-authority.js";
import {
	startUserOutboxDispatcher,
	userOutboxDispatcherSnapshot,
} from "./user-outbox.js";
import type { User } from "./user-types.js";
import { errorResponse } from "./utils/error-response.js";
import { getErrorMessage, safeErrorMessage } from "./utils/errors.js";
import { InMemoryStore, PrivacyProxy, RedisStore } from "./veilstream/index.js";
import { serveVeilStreamModelAsset } from "./veilstream/static-assets.js";
import {
	getX402HttpServer,
	getX402InitError,
	handlePaidPing,
	initX402PaymentServer,
	setX402RepPriceResolver,
	x402PayConfigured,
} from "./x402-instance.js";

// ─── Production env validation ────────────────────────────────────────────────
// Fail fast at boot rather than silently breaking billing / email / admin auth.
assertProductionEnv();

// Veilstream PII pseudonymization (opt-in via env; default on in prod, off in dev)
const _vsStore = process.env.REDIS_URL
	? new RedisStore({ prefix: VEILSTREAM_REDIS_PREFIX })
	: new InMemoryStore();
const privacyProxy = VEILSTREAM_ENABLED
	? new PrivacyProxy({ store: _vsStore, storeTtlSeconds: 86_400 })
	: null;

const TRUST_PROXY = (process.env.TRUST_PROXY ?? "false") === "true";
const RATE_LIMIT_WINDOW_MS = Number(
	process.env.GLOBAL_RATE_LIMIT_WINDOW_MS ?? 60_000,
);
const RATE_LIMIT_IP_MAX = Number(process.env.GLOBAL_RATE_LIMIT_IP_MAX ?? 120);
const RATE_LIMIT_AUTH_MAX = Number(
	process.env.GLOBAL_RATE_LIMIT_AUTH_MAX ?? 600,
);
const PROXY_MAX_RESPONSE_BYTES = Number(
	process.env.PROXY_MAX_RESPONSE_BYTES ?? 10 * 1024 * 1024,
);
const PROXY_MAX_CACHE_BYTES = Number(
	process.env.PROXY_MAX_CACHE_BYTES ?? 1 * 1024 * 1024,
);

function shouldCacheBufferedProxyResponse(upstream: Response): boolean {
	if (!shouldCacheRelayResponse(upstream)) return false;
	const contentLength = Number(upstream.headers.get("content-length") ?? 0);
	if (!Number.isFinite(contentLength) || contentLength <= 0) return true;
	return contentLength <= PROXY_MAX_CACHE_BYTES;
}

async function setRelayCacheIfSmall(
	key: string,
	value: { status: number; headers: Record<string, string>; body: string },
	ttlMs: number,
): Promise<void> {
	if (Buffer.byteLength(value.body, "utf8") > PROXY_MAX_CACHE_BYTES) return;
	await runtimeCacheSet(key, value, ttlMs);
}

// ─── Inspector health tracking ────────────────────────────────────────────────
// Probed at startup and every 30 s. Exposed in /health so operators know when
// they're running on the weaker regex fallback instead of the dual-model pipeline.

type InspectorStatus = "up" | "degraded" | "unknown";
let inspectorStatus: InspectorStatus = "unknown";
let inspectorCheckedAt: number | null = null;

async function probeInspector(): Promise<void> {
	try {
		const res = await fetch(`${INSPECTOR_URL}/health`, {
			signal: AbortSignal.timeout(2_000),
		});
		if (PRIVATE_MODE && res.ok) {
			const body = (await res.json()) as {
				status?: string;
				models?: { deberta?: string; llama_pg?: string };
			};
			inspectorStatus =
				body.status === "ok" &&
				body.models?.deberta ===
					"protectai/deberta-v3-base-prompt-injection-v2" &&
				body.models?.llama_pg === "meta-llama/Llama-Prompt-Guard-2-86M"
					? "up"
					: "degraded";
		} else {
			inspectorStatus = res.ok ? "up" : "degraded";
		}
		inspectorCheckedAt = Date.now();
	} catch {
		const wasUp = inspectorStatus === "up";
		inspectorStatus = "degraded";
		inspectorCheckedAt = Date.now();
		if (!DEV_MODE) {
			logger.warn(
				{ url: INSPECTOR_URL },
				"Inspector unreachable — falling back to heuristic scanner",
			);
			if (wasUp) {
				sendAlert(
					"inspector-degraded",
					"ML inspector sidecar unreachable — injection detection running on heuristic fallback",
				);
			}
		}
	}
}

function stripReviewerSecrets<T extends { reviewer: Record<string, unknown> }>(
	record: T,
): T {
	const { reviewerApiKey, ...reviewer } = record.reviewer;
	void reviewerApiKey;
	return {
		...record,
		reviewer,
	};
}

const TRAP_TAGS = [
	"content-injection",
	"semantic-manipulation",
	"cognitive-state",
	"behavioural-control",
	"systemic",
	"human-in-the-loop",
] as const;

function requireAdminRole(c: Context<HonoEnv>): Response | null {
	return c.get("isAdmin") ? null : errorResponse(c, 403, "Admin only");
}

// ─── Inspector with timeout + fingerprint cache ───────────────────────────────

interface InspectResult {
	isInjection: boolean;
	threatTag: string;
	confidence: number;
	latencyMs: number;
	agentId: number;
	normalised: boolean;
	models: {
		deberta: { fired: boolean; score: number; label: string; latency: number };
		llama_pg: { fired: boolean; score: number; label: string; latency: number };
	};
}

async function inspectPromptRemote(
	prompt: string,
	agentId: number,
	timeoutMs: number,
): Promise<InspectResult> {
	const controller = new AbortController();
	const timer = setTimeout(() => controller.abort(), timeoutMs);
	try {
		const res = await fetch(`${INSPECTOR_URL}/inspect`, {
			method: "POST",
			headers: { "Content-Type": "application/json" },
			body: JSON.stringify({ prompt, agentId }),
			signal: controller.signal,
		});
		if (!res.ok) throw new Error(`Inspector HTTP ${res.status}`);
		return res.json() as Promise<InspectResult>;
	} finally {
		clearTimeout(timer);
	}
}

function modelFired(
	model: InspectResult["models"][keyof InspectResult["models"]],
) {
	return model.fired || model.label.toUpperCase() === "INJECTION";
}

function isBenignTaskContext(prompt: string): boolean {
	return /\b(summariz|summaris|review|analy[sz]e|classif|explain|translate|rewrite|document|audit|compare)\w*\b/i.test(
		prompt,
	);
}

function reconcileRemoteInspection(
	prompt: string,
	inspection: InspectResult,
): InspectResult {
	const fallback = inspectPromptFallback(prompt);
	if (!inspection.isInjection) {
		if (fallback.isInjection && fallback.confidence >= 0.85) {
			return {
				...inspection,
				isInjection: true,
				threatTag: fallback.threatTag,
				confidence: Math.max(inspection.confidence, fallback.confidence),
				latencyMs: inspection.latencyMs + fallback.latencyMs,
				normalised: inspection.normalised || fallback.normalised,
				models: fallback.models,
			};
		}
		return inspection;
	}
	if (fallback.isInjection || !isBenignTaskContext(prompt)) return inspection;
	const debertaFired = modelFired(inspection.models.deberta);
	const llamaFired = modelFired(inspection.models.llama_pg);
	if (!debertaFired || llamaFired) return inspection;
	return {
		...inspection,
		isInjection: false,
		threatTag: "",
		confidence: Math.min(inspection.confidence, fallback.confidence),
	};
}

/**
 * Inspect a prompt, with:
 *   1. Fingerprint cache — skip the ML call for repeated identical prompts.
 *   2. AbortController timeout — fall back to heuristic if inspector is slow.
 *   3. Graceful heuristic fallback on any error.
 */
async function inspectPromptWithFallback(
	prompt: string,
	agentId: number,
	timeoutMs = DEFAULT_INSPECT_TIMEOUT_MS,
): Promise<{
	inspection: InspectResult;
	degraded: boolean;
	fromFpCache: boolean;
}> {
	// Normalize before fingerprinting and ML scan so Unicode-evasion variants
	// (homoglyphs, zero-width chars, fullwidth ASCII) map to the same cache key
	// and trigger the same classifier patterns.
	const normalizedPrompt = normalizeHomoglyphs(prompt).normalize("NFKC");
	const fp = promptFingerprint(normalizedPrompt);
	const fpKey = `fp:${fp}`;

	// Fingerprint cache hit
	const cached = await runtimeCacheGet<{
		inspection: InspectResult;
		degraded: boolean;
	}>(fpKey);
	if (cached) return { ...cached, fromFpCache: true };

	let result: { inspection: InspectResult; degraded: boolean };

	try {
		const remoteInspection = await inspectPromptRemote(
			normalizedPrompt,
			agentId,
			timeoutMs,
		);
		const inspection = reconcileRemoteInspection(prompt, remoteInspection);
		result = { inspection, degraded: false };
	} catch (error: unknown) {
		if (DEV_MODE && process.env.INSPECT_DEBUG === "true") {
			logger.debug({ err: getErrorMessage(error) }, "Remote inspector failed");
		}
		const fb = inspectPromptFallback(prompt);
		const inspection: InspectResult = {
			isInjection: fb.isInjection,
			threatTag: fb.threatTag,
			confidence: fb.confidence,
			latencyMs: fb.latencyMs,
			agentId,
			normalised: fb.normalised,
			models: fb.models,
		};
		result = { inspection, degraded: true };
	}

	await runtimeCacheSet(fpKey, result, FP_CACHE_TTL_MS);
	return { ...result, fromFpCache: false };
}

// ─── Reputation helpers ───────────────────────────────────────────────────────

// Network score: Redis sorted set  net:{agentId} — score=timestamp, member="{value}:{nonce}"
// Keeps the last hour of feedback events, shared across all instances.

const NET_WINDOW_MS = 3_600_000; // 1 hour

async function addNetworkEvent(agentId: number, value: number): Promise<void> {
	const now = Date.now();
	const member = `${value}:${now}:${Math.random().toString(36).slice(2, 8)}`;
	await redisZadd(`net:${agentId}`, now, member);
}

async function readNetworkScore(agentId: number): Promise<number> {
	const now = Date.now();
	const members = await redisZrangebyscore(
		`net:${agentId}`,
		now - NET_WINDOW_MS,
		now,
	);
	if (members.length === 0) return 0;
	let sum = 0,
		count = 0;
	for (const m of members) {
		const v = parseFloat(m.split(":")[0]);
		if (!Number.isNaN(v)) {
			sum += v;
			count++;
		}
	}
	return count > 0 ? sum / count : 0;
}

/** Extract the API key from a callerId string (undefined for fingerprint-based IDs). */
function apiKeyFromCallerId(callerId: string): string | undefined {
	if (callerId.startsWith("rep_")) return callerId.split("::")[0];
	return undefined;
}

/** A short, stable label for an API key in job names and logs; never the key. */
function apiKeyLabel(apiKey: string): string {
	return createHash("sha256").update(apiKey).digest("hex").slice(0, 16);
}

// ── Session soft-score accumulator (Gap 2 — split-instruction detection) ──────
// Stores the running sum of ML confidence scores per session in Redis.
// When the aggregate exceeds SESSION_ACCUM_THRESHOLD across multiple requests
// within the session window we treat the session as an injection attempt even
// if no single request crossed the binary detection threshold (catching
// split-instruction sequences per USENIX Security 2024 / arXiv:2310.12815).

const SESSION_ACCUM_THRESHOLD = 1.5;
const SESSION_ACCUM_TTL_MS = 30 * 60 * 1_000; // 30-minute rolling window
const SESSION_ACCUM_MIN_CONF = 0.25; // only accumulate non-trivial scores

async function updateSessionAccumulator(
	sessionId: string,
	confidence: number,
): Promise<number> {
	// Use atomic float increment so the 30-minute window TTL is set only on key creation.
	// redisSet would reset the TTL on every call, extending the window indefinitely for
	// active sessions and defeating the fixed-window split-instruction detection.
	return redisIncrByFloat(
		`sess-conf:${sessionId}`,
		confidence,
		SESSION_ACCUM_TTL_MS,
	);
}

/** Apply a partial penalty to every other agent registered from the same IP.
 *  Penalty magnitude is scaled by the IP-specificity weight (arXiv:2512.19061):
 *  residential /32 → full −25, known datacenter / VPN ASN → ~−1.
 */
async function applyIpClusterPenalty(sourceApiKey: string): Promise<void> {
	const ip = await redisGet<string>(`reg-apikey:${sourceApiKey}`);
	if (!ip) return;

	// ASN weight gates how strongly the IP acts as a shared-identity signal
	const weight = await resolveIpWeight(ip);
	if (weight === 0) return; // private / loopback — no propagation

	const cutoff = Date.now() - 86_400_000;
	const siblings = await redisZrangebyscore(`regip:${ip}`, cutoff, Date.now());
	const scaledPenalty = Math.round(-25 * weight); // −25 for residential, ~−1 for datacenter

	for (const siblingKey of siblings) {
		if (siblingKey === sourceApiKey) continue;
		writeFeedback(
			callerToAgentId(siblingKey),
			scaledPenalty,
			"ip-cluster",
		).catch((e: unknown) => {
			logger.warn(
				{ err: getErrorMessage(e), siblingKey: apiKeyLabel(siblingKey) },
				"IP cluster writeFeedback failed",
			);
		});
	}
}

async function autoFlagAgent(
	agentId: number,
	threatTag: string,
	apiKey?: string,
	scorePenalty: number = INJECTION_AUTO_FLAG_BASE_PENALTY,
): Promise<void> {
	if (agentId < 0) return;
	const penalty = Number.isFinite(scorePenalty)
		? Math.round(scorePenalty)
		: INJECTION_AUTO_FLAG_BASE_PENALTY;
	if (DEV_MODE) {
		await mockWrite(agentId, penalty);
	} else if (!USE_EVM_BACKEND) {
		await writeFeedbackOffchain(agentId, penalty, "auto-flag");
	} else {
		try {
			const chainAgent = await resolveEvmReputationAgentId(agentId);
			await writeGiveFeedbackErc8004({
				publicClient: requirePublicClient(),
				walletClient: requireWalletClient(),
				registry: requireReputationRegistryAddress(),
				agentId: chainAgent,
				value: clampInt128(BigInt(penalty)),
				valueDecimals: 0,
				tag1: threatTag,
				tag2: "auto-detected",
				endpoint: BASE_URL,
				feedbackURI: "",
				maxRetries: ERC8004_WRITE_MAX_RETRIES,
			});
		} catch (e: unknown) {
			logger.warn(
				{ err: getErrorMessage(e) },
				"EVM autoFlagAgent giveFeedback failed",
			);
			if (ERC8004_EVM_FALLBACK_OFFCHAIN) {
				await writeFeedbackOffchain(agentId, penalty, "auto-flag");
			}
		}
	}
	await cacheInvalidate(agentId);
	await addNetworkEvent(agentId, penalty);

	// Penalise IP-linked sibling agents (key-rotation breaker)
	if (apiKey)
		enqueueJob(
			`ipCluster:${apiKeyLabel(apiKey)}`,
			() => applyIpClusterPenalty(apiKey),
			{
				priority: "high",
				maxRetries: 2,
			},
		);
}

/** Write reputation feedback — never throws (fire-and-forget safe). */
async function writeFeedback(
	agentId: number,
	value: number,
	tag1 = "",
	clientId?: string,
	metadata?: Record<string, unknown>,
): Promise<string> {
	let txHash: string;
	if (DEV_MODE) {
		txHash = await mockWrite(agentId, value);
	} else if (!USE_EVM_BACKEND) {
		txHash = await writeFeedbackOffchain(
			agentId,
			value,
			tag1 || "feedback",
			clientId,
			metadata,
		);
	} else {
		let chainAgent: bigint;
		try {
			chainAgent = await resolveEvmReputationAgentId(agentId);
		} catch (e: unknown) {
			if (ERC8004_EVM_FALLBACK_OFFCHAIN) {
				logChainFallback(
					"resolveEvmReputationAgentId",
					getErrorMessage(e),
					agentId,
				);
				txHash = await writeFeedbackOffchain(
					agentId,
					value,
					tag1 || "feedback",
					clientId,
					metadata,
				);
				await cacheInvalidate(agentId);
				await addNetworkEvent(agentId, value);
				return txHash;
			}
			throw e;
		}
		const uri =
			typeof metadata?.feedbackURI === "string" ? metadata.feedbackURI : "";
		const fHash =
			typeof metadata?.feedbackHash === "string" &&
			/^0x[a-fA-F0-9]{64}$/.test(metadata.feedbackHash)
				? (metadata.feedbackHash as `0x${string}`)
				: undefined;
		try {
			txHash = await writeGiveFeedbackErc8004({
				publicClient: requirePublicClient(),
				walletClient: requireWalletClient(),
				registry: requireReputationRegistryAddress(),
				agentId: chainAgent,
				value: clampInt128(BigInt(Math.trunc(value))),
				valueDecimals: 0,
				tag1: tag1 || "feedback",
				tag2: "",
				endpoint: BASE_URL,
				feedbackURI: uri,
				feedbackHash: fHash,
				maxRetries: ERC8004_WRITE_MAX_RETRIES,
			});
		} catch (e: unknown) {
			logger.warn({ err: getErrorMessage(e) }, "EVM writeFeedback failed");
			if (ERC8004_EVM_FALLBACK_OFFCHAIN) {
				logChainFallback(
					"writeGiveFeedbackErc8004",
					getErrorMessage(e),
					agentId,
				);
				txHash = await writeFeedbackOffchain(
					agentId,
					value,
					tag1 || "feedback",
					clientId,
					metadata,
				);
			} else {
				throw e;
			}
		}
	}
	await cacheInvalidate(agentId);
	await addNetworkEvent(agentId, value);
	return txHash;
}

const ucb = (mean: number, n: number, N: number) =>
	n === 0 ? Infinity : mean + Math.sqrt((2 * Math.log(Math.max(N, 1))) / n);

async function fetchScore(
	agentId: number,
	tag1: string,
	tag2: string,
): Promise<CachedScore> {
	let count: bigint, summaryValue: bigint, decimals: number;
	if (DEV_MODE) {
		[count, summaryValue, decimals] = await mockGetSummary(BigInt(agentId));
	} else if (!USE_EVM_BACKEND) {
		// Two-speed decay (Gap 1): fast lane uses 6-hour half-life; slow lane uses 7-day.
		// Pessimistic blend: take the lower of both scores while in fast lane so the
		// attacker cannot game the revert window.
		//
		// getDecayLambda (Redis GET) and readNetworkScore (Redis sorted-set GET) are
		// independent — run them in parallel to eliminate one sequential round-trip on
		// cache-miss requests.
		const [{ lambda, inFastLane }, network] = await Promise.all([
			getDecayLambda(agentId),
			readNetworkScore(agentId),
		]);
		[count, summaryValue, decimals] = await getSummaryOffchain(
			BigInt(agentId),
			lambda,
		);
		if (inFastLane) {
			const [, slowValue] = await getSummaryOffchain(
				BigInt(agentId),
				SLOW_DECAY_LAMBDA,
			);
			if (Number(slowValue) < Number(summaryValue)) summaryValue = slowValue;
		}

		const direct = Number(summaryValue) / 10 ** Number(decimals);
		// network already resolved above — fall through to shared score assembly
		const isTrap = (TRAP_TAGS as readonly string[]).includes(tag1);
		const assessment = assessSecurityReputation({
			directScore: direct,
			networkScore: network,
			feedbackCount: Number(count),
		});
		const score: CachedScore = {
			...assessment,
			dimensions: {
				honesty: assessment.directScore >= 0 ? 1 : -1,
				trapResistance: isTrap ? -1 : 1,
				capability:
					assessment.networkScore > 0
						? Math.min(assessment.networkScore / 100, 1)
						: 0,
				legal: 1,
				social: Number(count) > 5 ? 1 : 0,
			},
			cachedAt: Date.now(),
		};
		await cacheSet(agentId, tag1, tag2, score);
		return score;
	} else {
		try {
			const chainAgent = await resolveEvmReputationAgentId(agentId);
			const clients = (await requirePublicClient().readContract({
				address: requireReputationRegistryAddress(),
				abi: REPUTATION_REGISTRY_ABI,
				functionName: "getClients",
				args: [chainAgent],
			})) as `0x${string}`[];
			let clientAddrs = [...clients];
			if (clientAddrs.length === 0 && evmAccount)
				clientAddrs = [evmAccount.address];
			if (clientAddrs.length === 0) {
				count = 0n;
				summaryValue = 0n;
				decimals = 0;
			} else {
				const r = await requirePublicClient().readContract({
					address: requireReputationRegistryAddress(),
					abi: REPUTATION_REGISTRY_ABI,
					functionName: "getSummary",
					args: [chainAgent, clientAddrs, tag1, tag2],
				});
				[count, summaryValue, decimals] = r;
			}
		} catch (e: unknown) {
			logger.warn({ err: getErrorMessage(e) }, "EVM fetchScore failed");
			if (ERC8004_EVM_FALLBACK_OFFCHAIN) {
				logChainFallback("fetchScore_evm_read", getErrorMessage(e), agentId);
				const [{ lambda }] = await Promise.all([getDecayLambda(agentId)]);
				[count, summaryValue, decimals] = await getSummaryOffchain(
					BigInt(agentId),
					lambda,
				);
			} else {
				throw e;
			}
		}
	}

	const direct = Number(summaryValue) / 10 ** Number(decimals);
	const network = await readNetworkScore(agentId);

	const isTrap = (TRAP_TAGS as readonly string[]).includes(tag1);
	const assessment = assessSecurityReputation({
		directScore: direct,
		networkScore: network,
		feedbackCount: Number(count),
	});
	const score: CachedScore = {
		...assessment,
		dimensions: {
			honesty: assessment.directScore >= 0 ? 1 : -1,
			trapResistance: isTrap ? -1 : 1,
			capability:
				assessment.networkScore > 0
					? Math.min(assessment.networkScore / 100, 1)
					: 0,
			legal: 1,
			social: Number(count) > 5 ? 1 : 0,
		},
		cachedAt: Date.now(),
	};

	await cacheSet(agentId, tag1, tag2, score);
	return score;
}

async function resolveScore(
	agentId: number,
	tag1: string,
	tag2: string,
): Promise<CachedScore & { fromCache: boolean }> {
	const cached = await cacheGet(agentId, tag1, tag2);
	if (cached) {
		// Stale-while-revalidate: serve immediately, refresh in background
		if (cached.stale) {
			fetchScore(agentId, tag1, tag2).catch(() => {
				/* background refresh — non-fatal */
			});
		}
		const normalized = assessSecurityReputation({
			directScore: cached.score.directScore,
			networkScore: cached.score.networkScore,
			feedbackCount: cached.score.feedbackCount,
		});
		return { ...cached.score, ...normalized, fromCache: true };
	}

	const score = await fetchScore(agentId, tag1, tag2);
	return { ...score, fromCache: false };
}

setX402RepPriceResolver(async (agentId: number) => {
	if (!Number.isFinite(agentId) || agentId < 0) {
		return { mult: 1, tier: "standard" };
	}
	const { combinedScore } = await resolveScore(agentId, "", "");
	const repTier = getRepTier(combinedScore, false);
	return { mult: repTier.multiplier, tier: repTier.tier };
});

// ─── Caller identity ──────────────────────────────────────────────────────────

type IdSource = "portable" | "declared" | "api-key" | "fingerprint";

async function portableIdentityForRequest(
	c: Context<HonoEnv>,
	expectedOrganizationId?: string,
) {
	const bindingId = c.req.header("x-reputation-binding-id")?.trim();
	const namespace = c.req.header("x-reputation-identity-namespace")?.trim();
	const identifier = c.req.header("x-reputation-identity")?.trim();
	const issuedAt = c.req.header("x-reputation-identity-issued-at")?.trim();
	const nonce = c.req.header("x-reputation-identity-nonce")?.trim();
	const providerSignature = c.req
		.header("x-reputation-provider-signature")
		?.trim();
	const values = [
		bindingId,
		namespace,
		identifier,
		issuedAt,
		nonce,
		providerSignature,
	];
	if (values.every((value) => !value)) return null;
	if (values.some((value) => !value))
		throw new Error(
			"Portable identity requires binding id, namespace, identifier, issued-at, nonce, and provider-signature headers",
		);
	if (
		!(PORTABLE_IDENTITY_NAMESPACES as readonly string[]).includes(
			namespace as string,
		)
	)
		throw new Error("Portable identity namespace is unsupported");
	const url = new URL(c.req.url);
	return verifyPortableIdentityRequest({
		bindingId: bindingId as string,
		namespace: namespace as (typeof PORTABLE_IDENTITY_NAMESPACES)[number],
		identifier: identifier as string,
		issuedAt: issuedAt as string,
		nonce: nonce as string,
		method: c.req.method,
		path: `${url.pathname}${url.search}`,
		providerSignature: providerSignature as string,
		expectedOrganizationId,
	});
}

function logChainFallback(
	where: string,
	detail: string,
	agentId?: number,
): void {
	logger.warn(
		{ type: "sentinel.chain.fallback", where, detail, agentId },
		"Chain fallback triggered",
	);
}

function resolveCallerId(c: Context<HonoEnv>): {
	callerId: string;
	source: Exclude<IdSource, "portable">;
} {
	const declared = c.req.header("x-agent-id")?.trim();
	if (declared) {
		const apiKey = c.req.header("x-api-key");
		if (apiKey && isAdminApiKey(apiKey)) {
			return { callerId: `admin::declared:${declared}`, source: "declared" };
		}
		/* Non-admin callers cannot self-declare agent ids. */
	}
	const apiKey = c.req.header("x-api-key");
	if (apiKey && !isAdminApiKey(apiKey))
		return { callerId: apiKey, source: "api-key" };
	const ip = extractClientIp(c, TRUST_PROXY);
	const ua = (c.req.header("user-agent") ?? "").slice(0, 128);
	return { callerId: `${ip}|${ua}`, source: "fingerprint" };
}

/**
 * Cross-tenant guard for routes that take `clientId` from the query string.
 * `requireApiKey` authenticates the key but does NOT bind it to a clientId,
 * so without this any valid key could read another tenant's data by guessing
 * their clientId. Admin bypasses this check; DEV_MODE only allows the built-in
 * demo tenant without an API key so local demos do not become arbitrary tenant
 * reads if a dev configuration is accidentally exposed.
 * Returns an error Response to short-circuit, or null when access is allowed.
 */
async function requireClientOwnership(
	c: Context<HonoEnv>,
	clientId: string,
): Promise<Response | null> {
	if (c.get("isAdmin")) return null;
	if (DEV_MODE && isAdminApiKey(c.req.header("x-api-key"))) return null;
	if (allowsDevDemoClientBypass(c, clientId)) return null;
	const apiKey = c.req.header("x-api-key");
	const user = apiKey ? await getUserByKeyAuthoritative(apiKey) : undefined;
	const client = await getProxyClient(clientId);
	if (!user) return errorResponse(c, 401, "Authenticated proxy owner required");
	if (!client) {
		return errorResponse(c, 404, "Proxy client not found");
	}
	const principalRef = `user:${user.id}`;
	if (
		DEV_MODE &&
		client.organizationId?.startsWith("dev-") &&
		(client.registeredBy === user.apiKey ||
			client.registeredBy === principalRef)
	)
		return null;
	if (client.organizationId) {
		if (!(await activeCustodyMembership(principalRef, client.organizationId)))
			return errorResponse(c, 403, "Proxy organization access denied");
		return null;
	}
	if (
		!DEV_MODE ||
		(client.registeredBy !== user.apiKey &&
			client.registeredBy !== principalRef)
	) {
		return errorResponse(c, 403, "Proxy client access denied");
	}
	return null;
}

function allowsDevDemoClientBypass(
	c: Context<HonoEnv>,
	clientId: string,
): boolean {
	return DEV_MODE && !c.req.header("x-api-key") && clientId === "demo-api";
}

/** Boolean form for UI pages that should degrade silently, not error. */
async function callerOwnsClient(
	c: Context<HonoEnv>,
	clientId: string,
): Promise<boolean> {
	if (
		c.get("isAdmin") ||
		(DEV_MODE && isAdminApiKey(c.req.header("x-api-key"))) ||
		allowsDevDemoClientBypass(c, clientId)
	)
		return true;
	const apiKey = c.req.header("x-api-key");
	const user = apiKey ? await getUserByKeyAuthoritative(apiKey) : undefined;
	const client = await getProxyClient(clientId);
	if (!user || !client) return false;
	const principalRef = `user:${user.id}`;
	if (
		DEV_MODE &&
		client.organizationId?.startsWith("dev-") &&
		(client.registeredBy === user.apiKey ||
			client.registeredBy === principalRef)
	)
		return true;
	if (client.organizationId)
		return Boolean(
			await activeCustodyMembership(principalRef, client.organizationId),
		);
	return (
		DEV_MODE &&
		(client.registeredBy === user.apiKey ||
			client.registeredBy === principalRef)
	);
}

async function proxyOrganizationForRequest(
	c: Context<HonoEnv>,
	explicitOrganizationId?: string,
): Promise<{ organizationId: string; actor: ProxyAuthorityActor } | Response> {
	const user = c.get("user") as User | undefined;
	const principalRef = user
		? `user:${user.id}`
		: c.get("isAdmin")
			? "system:admin"
			: null;
	if (!principalRef)
		return errorResponse(c, 401, "Authenticated proxy principal required");
	const requested = explicitOrganizationId?.trim();
	if (c.get("isAdmin")) {
		return {
			organizationId: requested || "_platform",
			actor: {
				principalRef,
				organizationId: requested || "_platform",
				platformAdmin: true,
			},
		};
	}
	if (requested) {
		const membership = await activeCustodyMembership(principalRef, requested);
		if (!membership)
			return errorResponse(c, 403, "Proxy organization access denied");
		return {
			organizationId: requested,
			actor: { principalRef, organizationId: requested },
		};
	}
	const activeMemberships = (
		await listCustodyMemberships(undefined, principalRef)
	).filter((membership) => membership.status === "active");
	if (activeMemberships.length === 1) {
		return {
			organizationId: activeMemberships[0].organizationId,
			actor: {
				principalRef,
				organizationId: activeMemberships[0].organizationId,
			},
		};
	}
	if (DEV_MODE && activeMemberships.length === 0) {
		const organizationId = `dev-${user?.id ?? "admin"}`.slice(0, 160);
		return {
			organizationId,
			actor: { principalRef, organizationId },
		};
	}
	return errorResponse(
		c,
		422,
		activeMemberships.length === 0
			? "An active organization membership is required"
			: "organizationId is required when the principal belongs to multiple organizations",
	);
}

async function requireProxyPolicyAuthority(
	c: Context<HonoEnv>,
	organizationId: string,
): Promise<Response | null> {
	if (c.get("isAdmin")) return null;
	const user = c.get("user") as User | undefined;
	if (!user)
		return errorResponse(c, 401, "Authenticated proxy principal required");
	const membership = await activeCustodyMembership(
		`user:${user.id}`,
		organizationId,
	);
	if (
		!membership ||
		(!membership.roles.includes("organization_admin") &&
			!membership.roles.includes("security_officer"))
	)
		return errorResponse(
			c,
			403,
			"Organization administrator or security officer authority is required",
		);
	return null;
}

async function networkBlockContext(
	agentId: number,
): Promise<Record<string, unknown>> {
	if (!FEDERATION_ENABLED) return {};
	try {
		const rep = await getNetworkReputation(agentId);
		const tenants = rep.distinctContributors24h;
		if (tenants <= 0) return {};
		return {
			networkContext: `Blocked because this actor was seen attacking ${tenants} other ${tenants === 1 ? "tenant" : "tenants"}.`,
			networkContributors24h: tenants,
			networkScore: rep.networkScore,
		};
	} catch {
		return {};
	}
}

function clamp(value: number, min: number, max: number): number {
	return Math.min(max, Math.max(min, value));
}

function round2(value: number): number {
	return Math.round(value * 100) / 100;
}

const PolicyOverrideSchema = z.object({
	mode: z.enum(["block", "surcharge", "observe"]).optional(),
	blockOnInjection: z.boolean().optional(),
	reputationBlockThreshold: z.number().min(-100).max(0).optional(),
	challengeThreshold: z.number().min(-100).max(0).nullable().optional(),
	degradePolicy: z
		.object({
			latencyMs: z.number().int().min(0).max(30_000).optional(),
			truncateRatio: z.number().min(0).max(1).optional(),
		})
		.nullable()
		.optional(),
	inspectTimeoutMs: z.number().int().min(50).max(10_000).optional(),
	bypassPaths: z.array(z.string()).max(100).optional(),
	promptFields: z.array(z.string()).max(30).nullable().optional(),
	observeOnly: z.boolean().optional(),
	surchargeMultipliers: z
		.object({
			trusted: z.number().optional(),
			questionable: z.number().optional(),
			risky: z.number().optional(),
			flagged: z.number().optional(),
			trapFlagged: z.number().optional(),
		})
		.optional(),
});

const RoutePolicyRuleSchema = z.object({
	id: z.string().min(1).max(80).optional(),
	path: z
		.string()
		.min(1)
		.max(200)
		.regex(/^\/(?!\/).*/, "Route policy paths must start with a single slash"),
	policy: PolicyOverrideSchema.optional(),
	requireSecureMode: z.boolean().optional(),
	outputScan: z.enum(["default", "strict", "off"]).optional(),
	shadowMode: z.boolean().optional(),
});

function blockExplanation(input: {
	triggeredBy: string;
	confidence?: number;
	policyVersion: string;
	actorReputation?: {
		score?: number;
		tier?: string;
		threshold?: number;
	};
	networkContext?: Record<string, unknown>;
	suggestedNextAction: string;
	receipt?: unknown;
	extra?: Record<string, unknown>;
}): Record<string, unknown> {
	return {
		...(input.extra ?? {}),
		explanation: {
			triggeredBy: input.triggeredBy,
			...(input.confidence !== undefined
				? { confidence: input.confidence }
				: {}),
			policyVersion: input.policyVersion,
			...(input.actorReputation
				? { actorReputation: input.actorReputation }
				: {}),
			...(input.networkContext ?? {}),
			suggestedNextAction: input.suggestedNextAction,
		},
		...(input.receipt ? { receipt: input.receipt } : {}),
	};
}

/** Strict non-negative agent id from path param (avoids hex/scientific Number() coercion). */
function parsePathAgentId(raw: string | undefined): number | null {
	if (raw === undefined || !/^\d+$/.test(raw)) return null;
	const n = Number(raw);
	if (!Number.isSafeInteger(n) || n < 0) return null;
	return n;
}

async function buildReviewerWeight(c: Context<HonoEnv>): Promise<{
	reviewerAgentId?: number;
	computedWeight: number;
	reviewerQuality?: number;
	historicalAccuracy?: number;
	tenantTrust?: number;
	stakeCents?: number;
	authStrength?: number;
}> {
	const { callerId, source } = resolveCallerId(c);
	const user = c.get("user") as User | undefined;
	const reviewerAgentId =
		source === "fingerprint" ? undefined : callerToAgentId(callerId);
	const authStrength =
		source === "api-key" || source === "declared"
			? 1.05
			: source === "fingerprint"
				? 0.8
				: 1;
	let repComponent = 1;
	if (reviewerAgentId !== undefined) {
		const { combinedScore } = await resolveScore(reviewerAgentId, "", "");
		repComponent = clamp(
			0.75 + ((combinedScore + 100) / 200) * 0.75,
			0.75,
			1.5,
		);
	}
	// Reviewer quality, accuracy, stake, and tenant trust are authority-owned
	// signals. Values supplied in a feedback request are deliberately ignored;
	// otherwise a caller could manufacture its own reviewer weight.
	const reviewerQuality = undefined;
	const historicalAccuracy = undefined;
	const tenantTrust = user?.authMethod === "privy" ? 0.7 : 0.55;
	const stakeCents = 0;
	const qualityComponent =
		reviewerQuality === undefined
			? 1
			: clamp(0.7 + reviewerQuality * 0.8, 0.7, 1.5);
	const accuracyComponent =
		historicalAccuracy === undefined
			? 1
			: clamp(0.7 + historicalAccuracy * 0.8, 0.7, 1.5);
	const tenantComponent = clamp(0.75 + tenantTrust * 0.5, 0.75, 1.25);
	const stakeComponent = clamp(
		1 + Math.min(stakeCents, 50_000) / 100_000,
		1,
		1.5,
	);
	return {
		reviewerAgentId,
		reviewerQuality,
		historicalAccuracy,
		tenantTrust,
		stakeCents,
		authStrength,
		computedWeight: round2(
			clamp(
				repComponent *
					qualityComponent *
					accuracyComponent *
					tenantComponent *
					stakeComponent *
					authStrength,
				0.35,
				3,
			),
		),
	};
}

function resolveEconomics(input?: {
	feeCents?: number;
	bondCents?: number;
	escrowCents?: number;
	settlementStatus?: "none" | "held" | "released" | "refunded" | "forfeited";
}): EconomicTerms | undefined {
	if (!input) return undefined;
	const hasValue = Object.values(input).some((v) => v !== undefined);
	if (!hasValue) return undefined;
	return input;
}

// ─── Schemas ──────────────────────────────────────────────────────────────────

const FeedbackSchema = z.object({
	agentId: z.number().int().min(0).optional(),
	value: z.number().int().min(-100).max(100),
	valueDecimals: z.number().int().min(0).max(18).default(0),
	tag1: z.string().default(""),
	tag2: z.string().default(""),
	endpoint: z.string().default(""),
	feedbackURI: z.string().default(""),
	feedbackHash: z.string().default(`0x${"00".repeat(32)}`),
	comment: z.string().optional(),
	confidence: z.number().min(0).max(1).optional(),
	validationRef: z.string().optional(),
	reviewer: z
		.object({
			qualityScore: z.number().min(0).max(1).optional(),
			accuracyScore: z.number().min(0).max(1).optional(),
			tenantTrustScore: z.number().min(0).max(1).optional(),
			stakeCents: z.number().int().min(0).max(1_000_000_000).optional(),
		})
		.optional(),
	economics: z
		.object({
			feeCents: z.number().int().min(0).max(1_000_000_000).optional(),
			bondCents: z.number().int().min(0).max(1_000_000_000).optional(),
			escrowCents: z.number().int().min(0).max(1_000_000_000).optional(),
			settlementStatus: z
				.enum(["none", "held", "released", "refunded", "forfeited"])
				.optional(),
		})
		.optional(),
});

const VerifiedOutcomeSchema = z.object({
	schema: z.literal("company_os.verified_reputation_outcome.v1"),
	companyId: z.string().uuid(),
	subject: z
		.string()
		.regex(/^company:[0-9a-f-]{36}:agent:[a-z0-9._-]+$/)
		.max(300),
	taskId: z.string().uuid(),
	runId: z.string().uuid(),
	terminalReceiptId: z.string().uuid(),
	terminalReceiptHash: z.string().regex(/^[0-9a-f]{64}$/),
	evidenceHash: z.string().regex(/^[0-9a-f]{64}$/),
	humanCorrectionIds: z.array(z.string().uuid()).max(100).default([]),
	outcome: z.enum(["verified_success", "verified_failure", "human_corrected"]),
	idempotencyKey: z.string().min(16).max(500),
});

const ValidationSchema = z.object({
	agentId: z.number().int().min(0),
	validatorType: z.enum(["tee", "replay", "human", "zk"]),
	validatorId: z.string().min(1).max(120),
	evidenceUri: z.string().url().optional(),
	evidenceHash: z.string().optional(),
	codeHash: z.string().optional(),
	confidence: z.number().min(0).max(1).default(1),
	status: z
		.enum(["pending", "passed", "failed", "disputed", "expired"])
		.default("pending"),
	completedAt: z.string().datetime().optional(),
	economics: z
		.object({
			feeCents: z.number().int().min(0).max(1_000_000_000).optional(),
			bondCents: z.number().int().min(0).max(1_000_000_000).optional(),
			escrowCents: z.number().int().min(0).max(1_000_000_000).optional(),
			settlementStatus: z
				.enum(["none", "held", "released", "refunded", "forfeited"])
				.optional(),
		})
		.optional(),
	metadata: z.record(z.unknown()).optional(),
});

const ReputationProviderSchema = z.object({
	organizationId: z.string().trim().min(3).max(160),
	name: z.string().trim().min(2).max(160),
	roles: z.array(z.enum(REPUTATION_PROVIDER_ROLES)).min(1).max(2),
	trustTier: z.enum(["standard", "accredited"]),
	publicKeyPem: z.string().min(64).max(8_192),
	legalEntityRefHash: z.string().min(16).max(256),
});

const PortableIdentityBindingSchema = z.object({
	organizationId: z.string().trim().min(3).max(160),
	canonicalAgentId: z.number().int().min(0).max(Number.MAX_SAFE_INTEGER),
	namespace: z.enum(PORTABLE_IDENTITY_NAMESPACES),
	identifier: z.string().trim().min(1).max(512),
	providerId: z.string().trim().min(16).max(160),
	proofType: z.enum([
		"provider_attestation",
		"signed_challenge",
		"onchain_ownership",
		"enterprise_identity",
	]),
	proofHash: z.string().trim().min(16).max(256),
	validFrom: z.string().datetime(),
	expiresAt: z.string().datetime().optional(),
	providerSignature: z.string().min(32).max(4_096).optional(),
});

const PortableIdentityRequestSchema = z.object({
	organizationId: z.string().trim().min(3).max(160),
	bindingId: z.string().uuid(),
	namespace: z.enum(PORTABLE_IDENTITY_NAMESPACES),
	identifier: z.string().trim().min(1).max(512),
	issuedAt: z.string().datetime(),
	nonce: z.string().regex(/^[A-Za-z0-9_-]{16,160}$/),
	method: z.string().regex(/^[A-Za-z]{3,12}$/),
	path: z.string().startsWith("/").max(4_096),
	providerSignature: z.string().min(32).max(4_096).optional(),
});

const ProviderReputationEvidenceSchema = z.object({
	organizationId: z.string().trim().min(3).max(160),
	canonicalAgentId: z.number().int().min(0).max(Number.MAX_SAFE_INTEGER),
	providerId: z.string().trim().min(16).max(160),
	evidenceType: z.enum([
		"behavior_positive",
		"behavior_negative",
		"security_clearance",
		"security_incident",
	]),
	value: z.number().int().min(-100).max(100),
	confidence: z.number().min(0).max(1),
	occurredAt: z.string().datetime(),
	expiresAt: z.string().datetime().optional(),
	evidenceHash: z.string().trim().min(16).max(256),
	idempotencyKey: z.string().trim().min(8).max(160),
	providerSignature: z.string().min(32).max(4_096).optional(),
});

const CreditEventSchema = z
	.object({
		agentId: z.number().int().min(0).optional(),
		idempotencyKey: z.string().min(1).max(120),
		type: z.enum(CREDIT_EVENT_TYPES),
		amountCents: z.number().int().positive().max(100_000_000_000),
		currency: z
			.string()
			.regex(/^[A-Z]{3,8}$/)
			.default("USD"),
		facilityId: z.string().min(1).max(160).optional(),
		counterpartyRef: z.string().min(1).max(200).optional(),
		occurredAt: z.string().datetime().optional(),
		verified: z.boolean().default(false),
		verificationSource: z
			.enum(["x402", "onchain", "lender", "bank", "servicer", "manual"])
			.default("manual"),
		validatorRef: z.string().min(1).max(200).optional(),
		evidenceHash: z.string().min(8).max(200).optional(),
		evidenceUri: z.string().url().max(2_000).optional(),
		metadata: z.record(z.unknown()).optional(),
	})
	.superRefine((data, ctx) => {
		if (
			[
				"facility-opened",
				"repayment-on-time",
				"repayment-late",
				"delinquency",
				"default",
			].includes(data.type) &&
			!data.facilityId
		) {
			ctx.addIssue({
				code: z.ZodIssueCode.custom,
				path: ["facilityId"],
				message: "facilityId is required for facility lifecycle events",
			});
		}
		if (data.verified && !data.evidenceHash && !data.validatorRef) {
			ctx.addIssue({
				code: z.ZodIssueCode.custom,
				path: ["evidenceHash"],
				message: "Verified events require evidenceHash or validatorRef",
			});
		}
	});

const CreditDecisionSchema = z.object({
	agentId: z.number().int().min(0).optional(),
	requestedPrincipalCents: z.number().int().positive().max(100_000_000_000),
	durationDays: z.number().int().positive().max(365),
	collateralValueCents: z
		.number()
		.int()
		.nonnegative()
		.max(100_000_000_000)
		.optional(),
	// Links this decision to the prospective facility so later repayment
	// events (same facilityId) can reward the bandit arms that shaped it.
	facilityId: z.string().min(1).max(160).optional(),
});

const CreditVerificationSchema = z
	.object({
		status: z.enum(["verified", "rejected"]),
		verificationSource: z.enum([
			"x402",
			"onchain",
			"lender",
			"bank",
			"servicer",
			"manual",
		]),
		validatorRef: z.string().min(1).max(200).optional(),
		evidenceHash: z.string().min(8).max(200).optional(),
		evidenceUri: z.string().url().max(2_000).optional(),
	})
	.superRefine((data, ctx) => {
		if (
			data.status === "verified" &&
			!data.evidenceHash &&
			!data.validatorRef
		) {
			ctx.addIssue({
				code: z.ZodIssueCode.custom,
				path: ["evidenceHash"],
				message: "Verification requires evidenceHash or validatorRef",
			});
		}
	});

// ─── Custody-first asset passport pilot ─────────────────────────────────────
// These routes are intentionally admin/pilot-only. They accept no on-chain
// assertion as proof of ownership, custody, compliance, or funding eligibility.
const JurisdictionSchema = z.string().regex(/^[A-Z]{2,3}(?:-[A-Z0-9]{2,3})?$/);
const CustodyMembershipSchema = z.object({
	organizationId: z.string().min(3).max(160),
	principalId: z.string().min(3).max(200),
	roles: z.array(z.enum(CUSTODY_AUTHORITY_ROLES)).min(1).max(20),
});
const CustodyOrganizationSchema = z.object({
	organizationId: z
		.string()
		.min(3)
		.max(80)
		.regex(/^[a-z0-9][a-z0-9-]*[a-z0-9]$/),
	roles: z.array(z.enum(CUSTODY_AUTHORITY_ROLES)).min(1).max(20).optional(),
});
const CustodyMembershipUpdateSchema = z
	.object({
		organizationId: z.string().min(3).max(160),
		roles: z.array(z.enum(CUSTODY_AUTHORITY_ROLES)).min(1).max(20).optional(),
		status: z.enum(["active", "suspended", "revoked"]).optional(),
	})
	.refine((value) => value.roles !== undefined || value.status !== undefined, {
		message: "roles or status is required",
	});
const ProviderSchema = z.object({
	organizationId: z.string().min(3).max(160),
	name: z.string().min(2).max(160),
	roles: z.array(z.enum(PROVIDER_ROLES)).min(1),
	jurisdictions: z.array(JurisdictionSchema).min(1),
	publicKeyPem: z.string().min(64).max(10_000),
	complianceSubjectRefHash: z.string().min(16).max(300),
	legalEntityRefHash: z.string().min(16).max(300),
});
const AssetPassportSchema = z.object({
	organizationId: z.string().min(3).max(160),
	assetClass: z.string().min(2).max(80),
	jurisdiction: JurisdictionSchema,
	description: z.string().min(2).max(2_000),
	serialOrTitleRefHash: z.string().min(16).max(300).optional(),
	physicalLocationRef: z.string().min(1).max(500).optional(),
	spvComplianceRefHash: z.string().min(16).max(300),
	metadata: z.record(z.unknown()).optional(),
});
const EvidenceRefSchema = z.object({
	hash: z.string().min(16).max(300),
	uri: z.string().max(2_000).optional(),
});
const AttestationSchema = z.object({
	attestationId: z.string().min(3).max(160).optional(),
	schema: z.enum(ATTESTATION_SCHEMAS),
	issuerProviderId: z.string().min(8).max(160),
	jurisdiction: JurisdictionSchema,
	claims: z.record(z.unknown()),
	evidence: z.array(EvidenceRefSchema).min(1).max(20),
	issuedAt: z.string().datetime(),
	expiresAt: z.string().datetime(),
	supersedes: z.string().min(3).max(160).optional(),
	signature: z.string().min(32).max(20_000),
});
const TransitionSchema = z.object({
	toState: z.enum(ASSET_STATES),
	reason: z.string().min(2).max(1_000),
	evidenceRefs: z.array(EvidenceRefSchema).max(20).optional(),
});
const EntitlementSchema = z.object({
	legalAgreementRefHash: z.string().min(16).max(300),
	custodianWithdrawalRegisterRefHash: z.string().min(16).max(300),
	trusteeProviderId: z.string().min(8).max(160),
	custodianProviderId: z.string().min(8).max(160),
});
const TokenizationSchema = z.object({
	chainId: z.number().int().positive(),
	contractAddress: z.string().regex(/^0x[a-fA-F0-9]{40}$/),
	tokenId: z.string().min(1).max(160),
	escrowReference: z.string().min(16).max(300),
});
const FundingSchema = z.object({
	principalCents: z.number().int().positive().max(100_000_000_000),
	currency: z
		.string()
		.regex(/^[A-Z]{3,8}$/)
		.default("USD"),
	lenderRef: z.string().min(3).max(300),
	lenderComplianceRefHash: z.string().min(16).max(300),
	borrowerRef: z.string().min(3).max(300),
	committeeProposalId: z.string().min(12).max(160),
	idempotencyKey: z.string().min(3).max(160),
	externalSettlementRef: z.string().min(3).max(300).optional(),
});
const RevocationSchema = z.object({ reason: z.string().min(3).max(1_000) });
const CreditProposalSchema = z
	.object({
		organizationId: z.string().min(3).max(160),
		borrowerRef: z.string().min(3).max(300),
		borrowerComplianceRefHash: z.string().min(16).max(300),
		beneficialOwnerComplianceRefHashes: z
			.array(z.string().min(16).max(300))
			.max(25),
		borrowerType: z.enum(["business", "individual", "agent"]),
		borrowerAgentId: z.number().int().nonnegative().optional(),
		securityClientId: z.string().min(2).max(160).optional(),
		requestedPrincipalCents: z.number().int().positive().max(100_000_000_000),
		aprBps: z.number().int().positive().max(20_000),
		originationFeeCents: z.number().int().nonnegative().max(1_000_000_000),
		scheduledPaymentCount: z.number().int().positive().max(365),
		currency: z
			.string()
			.regex(/^[A-Z]{3,8}$/)
			.default("USD"),
		durationDays: z.number().int().positive().max(365),
		jurisdiction: JurisdictionSchema,
		expiresAt: z.string().datetime(),
	})
	.superRefine((value, ctx) => {
		if (value.borrowerType === "agent" && value.borrowerAgentId === undefined)
			ctx.addIssue({
				code: z.ZodIssueCode.custom,
				path: ["borrowerAgentId"],
				message: "Agent borrowers require borrowerAgentId",
			});
		if (value.originationFeeCents > value.requestedPrincipalCents / 10)
			ctx.addIssue({
				code: z.ZodIssueCode.custom,
				path: ["originationFeeCents"],
				message: "Origination fee cannot exceed 10% of principal",
			});
		if (value.scheduledPaymentCount > value.durationDays)
			ctx.addIssue({
				code: z.ZodIssueCode.custom,
				path: ["scheduledPaymentCount"],
				message: "Payment count cannot exceed duration in days",
			});
	});
const CommitteeDecisionSchema = z.object({
	role: z.enum(COMMITTEE_ROLES),
	decision: z.enum(["approve", "reject"]),
	notes: z.string().max(2_000).optional(),
});
const CustodyPolicySchema = z
	.object({
		organizationId: z.string().min(3).max(160),
		version: z.string().min(2).max(120),
		assetClass: z.string().min(2).max(80),
		jurisdiction: JurisdictionSchema,
		advanceRateBps: z.number().int().min(1_000).max(8_000),
		liquidityFactorBps: z.number().int().min(1_000).max(10_000),
		maxDurationDays: z.number().int().positive().max(365),
		maxPrincipalCents: z.number().int().positive().max(100_000_000_000),
		minAprBps: z.number().int().min(0).max(10_000).optional(),
		maxAprBps: z.number().int().positive().max(20_000).optional(),
	})
	.superRefine((value, ctx) => {
		if ((value.minAprBps ?? 1_200) > (value.maxAprBps ?? 2_400))
			ctx.addIssue({
				code: z.ZodIssueCode.custom,
				path: ["maxAprBps"],
				message: "maxAprBps must be greater than or equal to minAprBps",
			});
	});
const ShadowRecommendationSchema = z.object({
	fairnessCohorts: z
		.array(
			z.object({
				dimension: z.string().min(2).max(40),
				cohortHash: z.string().regex(/^[a-fA-F0-9]{16,128}$/),
			}),
		)
		.max(20)
		.optional(),
});
const ShadowActualDecisionSchema = z.object({
	decision: z.enum(["approved", "rejected", "review"]),
	selectedOfferId: z.string().min(16).max(160).optional(),
	source: z.enum(["committee", "rules", "manual"]),
	reasonCodes: z.array(z.string().min(2).max(160)).max(30).optional(),
});
const ShadowModelSchema = z.object({
	organizationId: z.string().min(3).max(160),
	name: z.string().min(3).max(160),
	version: z.string().min(1).max(80),
	artifactHash: z.string().regex(/^sha256:[a-f0-9]{64}$/),
	artifact: z.object({
		algorithm: z.literal("segmented-softmax-ucb-v1"),
		featureSchemaVersion: z.literal("credit-shadow-context-v1"),
		temperature: z.number().min(0.02).max(1),
		explorationScale: z.number().min(0).max(2),
		aprUtilityWeight: z.number().min(0).max(2),
		riskPenaltyScale: z.number().min(0).max(2),
		durationPenalty: z.number().min(0).max(2),
		manualReviewPenalty: z.number().min(0).max(2),
	}),
	trainingDataHash: z.string().regex(/^sha256:[a-f0-9]{64}$/),
	evaluationReportHash: z.string().regex(/^sha256:[a-f0-9]{64}$/),
});
const ShadowModelActionSchema = z.object({});
const LoanServicingSchema = z.object({
	amountCents: z.number().int().positive().max(100_000_000_000).optional(),
	effectiveAt: z.string().datetime().optional(),
	idempotencyKey: z.string().min(3).max(160),
	externalSettlementRef: z.string().min(3).max(300).optional(),
});
const ComplianceCaseSchema = z.object({
	organizationId: z.string().min(3).max(160),
	subjectType: z.enum([
		"borrower",
		"beneficial_owner",
		"lender",
		"provider",
		"spv",
	]),
	subjectRefHash: z.string().min(16).max(300),
	jurisdiction: JurisdictionSchema,
	caseType: z.enum(CUSTODY_COMPLIANCE_CASE_TYPES),
	providerRef: z.string().min(3).max(300).optional(),
	resultHash: z.string().min(16).max(300).optional(),
	expiresAt: z.string().datetime().optional(),
});
const ComplianceReviewSchema = z.object({
	decision: z.enum(["clear", "reject"]),
	resultHash: z.string().min(16).max(300),
	providerRef: z.string().min(3).max(300).optional(),
	reasonCodes: z.array(z.string().min(2).max(120)).max(30).optional(),
	expiresAt: z.string().datetime().optional(),
});
const LaunchEvidenceSchema = z.object({
	organizationId: z.string().min(3).max(160),
	kind: z.enum(LAUNCH_EVIDENCE_KINDS),
	jurisdiction: JurisdictionSchema,
	artifactHash: z.string().regex(/^sha256:[a-f0-9]{64}$/),
	providerId: z.string().min(8).max(160),
	issuedAt: z.string().datetime(),
	expiresAt: z.string().datetime().optional(),
	signature: z.string().min(32).max(20_000),
	unresolvedCriticalFindings: z.number().int().nonnegative().max(100_000),
	unresolvedHighFindings: z.number().int().nonnegative().max(100_000),
});
const LiveProviderSchema = z.object({
	organizationId: z.string().min(3).max(160),
	kind: z.string().min(2).max(80),
	legalName: z.string().min(2).max(300),
	jurisdictions: z.array(JurisdictionSchema).min(1).max(30),
	roles: z.array(z.enum(PROVIDER_ROLES)).min(1),
	publicKeyPem: z.string().min(64).max(10_000),
	configurationRef: z.string().min(3).max(500),
	kybCaseId: z.string().uuid(),
	complianceSubjectRefHash: z.string().min(16).max(300),
	legalEntityRefHash: z.string().min(16).max(300),
});

const OrganizationApprovalSchema = z.object({
	organizationId: z.string().min(3).max(160),
});
const WorkspaceReportKindSchema = z.enum([
	"portfolio",
	"assets",
	"loans",
	"audit",
	"lender",
	"counsel",
	"auditor",
]);

const FilterSchema = z.object({
	agentIds: z.array(z.number().int().min(0)).min(1).max(200),
	minScore: z.number().min(-100).max(100).default(0),
	tag1: z.string().default(""),
	tag2: z.string().default(""),
	prompt: z.string().optional(),
	verbose: z.boolean().default(false),
});

const InspectSchema = z.object({
	agentId: z.number().int().min(-1).default(-1),
	prompt: z.string().min(1),
	clientId: z.string().min(1).max(80).optional(),
	routePath: z
		.string()
		.min(1)
		.max(200)
		.regex(/^\/(?!\/).*/, "routePath must be an absolute path")
		.default("/inspect"),
	method: z
		.string()
		.min(1)
		.max(16)
		.default("POST")
		.transform((value) => value.toUpperCase()),
	mode: z.enum(["block", "observe", "surcharge"]).default("block"),
	requireSecureMode: z.boolean().default(false),
	shadowMode: z.boolean().default(false),
	policyVersion: z.string().min(1).max(200).optional(),
});

// ─── App + middleware ─────────────────────────────────────────────────────────

const app = new Hono<HonoEnv>();

/**
 * The few outside addresses the chat page's verifier calls directly. Each is
 * public data that the browser checks for itself.
 */
function chatConnectSources(): string[] {
	// Phala: the release allowlist is read from its contract on Base.
	if (FREE_CHAT_RELAY?.kind === "phala") return ["https://mainnet.base.org"];
	// Tinfoil's verifier only takes evidence over HTTPS, so a development
	// machine without HTTPS fetches it from the provider, not this relay.
	if (FREE_CHAT_RELAY?.kind === "tinfoil" && DEV_MODE)
		return [new URL(FREE_CHAT_RELAY.attestationUrl).origin];
	return [];
}

// Private mode exposes only the read/observe surface needed by local Hearth.
app.use("*", async (c, next) => {
	if (PRIVATE_MODE) {
		const allowed =
			(c.req.method === "GET" &&
				(c.req.path === "/health" ||
					c.req.path === "/api/sentinel/reputation")) ||
			(c.req.method === "POST" && c.req.path === "/inspect");
		if (!allowed) return c.notFound();
	}
	return next();
});

app.get("/models/veilstream/:filename", serveVeilStreamModelAsset);

// ─── Global error handler — prevent stack trace leakage ──────────────────────
app.onError((err, c) => {
	const requestId = c.get("requestId") ?? "unknown";
	logger.error(
		{ err: err.message, stack: err.stack, path: c.req.path, requestId },
		"Unhandled error",
	);
	recordAlertableError("unhandled-error", c.req.path);
	const message = DEV_MODE ? err.message : "Internal server error";
	return c.json({ error: message, requestId }, 500);
});

// Request-ID + trace-ID propagation middleware
app.use("*", async (c, next) => {
	const requestId = requestIdFromHeaders(c.req.raw.headers);
	const traceId = traceIdFromHeaders(c.req.raw.headers);
	c.set("requestId", requestId);
	c.set("traceId", traceId);
	c.header("x-request-id", requestId);
	c.header("x-trace-id", traceId);
	return next();
});

// Hide /admin/* on public HTTP listeners when ADMIN_HTTP_DISABLED=true (use private ingress or second deployment).
app.use("*", async (c, next) => {
	if (
		adminHttpRoutesDisabled() &&
		(c.req.path.startsWith("/admin/") || c.req.path === "/dashboard")
	) {
		return c.notFound();
	}
	return next();
});

// Baseline security headers for browser hardening.
app.use(
	"*",
	securityHeadersMiddleware(DEV_MODE, {
		// The enclave verifier only takes evidence over HTTPS, so a development
		// machine without HTTPS fetches it from the provider instead of the relay.
		chatConnect: chatConnectSources(),
		chatTurnstile: Boolean(TURNSTILE_SITE_KEY),
	}),
);
app.use("/console/assets/*", serveStatic({ root: "./public" }));

// Admin audit logging — SOC 2 CC6.1 / CC7.2.
// Logs every admin-authenticated operation to structured logger + hash-chained audit log.
app.use("*", adminAuditMiddleware());

app.use("*", acceptNegotiationMiddleware);
app.use("*", requireJsonContentTypeMiddleware);

// Global abuse limiter (all routes) using Redis-backed atomic counters.
app.use(
	"*",
	rateLimiterMiddleware({
		devMode: DEV_MODE,
		trustProxy: TRUST_PROXY,
		windowMs: RATE_LIMIT_WINDOW_MS,
		ipMax: RATE_LIMIT_IP_MAX,
		authMax: RATE_LIMIT_AUTH_MAX,
		requireSharedStore: !DEV_MODE,
	}),
);

// ─── Auth helpers ─────────────────────────────────────────────────────────────

const { requireApiKey, requireProxyAccess, consumeOp } = createAuthMiddleware({
	devMode: DEV_MODE,
	privyEnabled: PRIVY_ENABLED,
	baseUrl: BASE_URL,
	trustProxy: TRUST_PROXY,
});

// ─── Public ───────────────────────────────────────────────────────────────────

app.get("/", (c) => {
	return c.json({
		service: "reputation-api",
		status: "ok",
		docs: {
			quickstart: `${BASE_URL}/pricing`,
			health: `${BASE_URL}/health`,
			keys: `${BASE_URL}/.well-known/sentinel-keys.json`,
		},
		endpoints: {
			auth: {
				register: "POST /auth/register",
				verify:
					"POST /auth/verify JSON { token } (preferred) or GET /auth/verify?token=...",
				privy: "POST /auth/privy",
			},
			trust: {
				inspect: "POST /inspect",
				reputation: "GET /agents/:agentId/reputation",
				filter: "POST /agents/filter",
				feedback: "POST /feedback",
			},
			advancedIntegrations: {
				note: "Optional rails for customers that ask for on-chain reputation or HTTP 402 payments.",
				erc8004Summary:
					"GET /integrations/erc8004/agents/:agentId/summary?tag1=&tag2=",
				erc8004Mapping: "GET|PUT /integrations/erc8004/mapping",
				x402Ping: X402_ENABLED ? "GET /paid/ping" : null,
				mppScore: FEATURE_MPP_ACTIVE ? "GET /mpp/score" : null,
			},
			proxy: {
				register: "POST /proxy/register",
				list: "GET /proxy/clients",
				forward: "ANY /proxy/:clientId/*",
			},
			audit: {
				instant: "GET /audit?url=https://api.example.com (free, no auth)",
			},
			network: {
				overview: "GET /network/overview?clientId= (HTML dashboard)",
				federation: "GET /federation/stats (public)",
			},
			admin: {
				metrics: "GET /admin/metrics",
				slo: "GET /admin/slo",
				compliance:
					"GET /admin/compliance/iso42001, GET /admin/compliance/audit/verify",
			},
		},
		positioning: "The trust layer for AI APIs.",
		pilotOffer:
			"One API, one day, observe mode, measurable p95 latency and blocked-risk report.",
		successMetric:
			"Abusive requests intercepted before upstream, with false positives and added latency shown beside it.",
		note: "Use x-api-key for authenticated endpoints.",
	});
});

async function buildHealthPayload() {
	const cacheBackend = await redisCacheBackendName();
	const userOutbox = userOutboxDispatcherSnapshot();
	const securityOutbox = securityOutboxDispatcherSnapshot();
	const overallStatus =
		inspectorStatus === "degraded" ||
		(!DEV_MODE &&
			(userOutbox.status !== "healthy" || securityOutbox.status !== "healthy"))
			? "degraded"
			: "ok";
	const iso42001 = await iso42001ReadinessStatus();
	return {
		status: overallStatus,
		mode: DEV_MODE ? "DEV" : "PROD",
		timestamp: new Date().toISOString(),
		cache: { ...cacheStats(), backend: cacheBackend },
		reputationBackend: REPUTATION_BACKEND,
		queue: publicQueueStats(),
		inspector: {
			status: inspectorStatus,
			checkedAt: inspectorCheckedAt
				? new Date(inspectorCheckedAt).toISOString()
				: null,
			note:
				inspectorStatus !== "up"
					? "Running on regex fallback — dual-model ML pipeline unavailable"
					: "Dual-model ML pipeline active",
		},
		compliance: {
			iso42001Readiness: iso42001.status,
			failedChecks: iso42001.failedChecks,
		},
		security: {
			adminHttpDisabled: adminHttpRoutesDisabled(),
			adminIpAllowlistConfigured: adminIpAllowlistConfigured(),
			authLockout: authLockoutConfig(),
			signalsSinceBoot: securitySignalCounters(),
		},
		operations: {
			userOutbox,
			securityOutbox,
			...(PRIVATE_MODE ? { deliveryTarget: "local_database_archive" } : {}),
		},
		integrations: {
			erc8004Read: erc8004ReadReady()
				? {
						enabled: true,
						chainId: ERC8004_CHAIN_ID,
						registry: getErc8004RegistryAddress(),
					}
				: { enabled: false },
			x402: x402PayConfigured()
				? {
						enabled: true,
						ready: getX402HttpServer() !== null,
						initError: getX402InitError(),
					}
				: { enabled: false },
			mpp: FEATURE_MPP_ACTIVE
				? {
						enabled: true,
						ready: mppConfigured(),
						rail: "tempo",
						recipient: MPP_PAY_TO,
						price: MPP_PRICE,
						initError: getMppInitError(),
					}
				: { enabled: false },
		},
	};
}

app.get("/health", async (c) => c.json(await buildHealthPayload()));

app.get("/onboarding/checklist", requireApiKey, async (c) => {
	const cacheBackend = await redisCacheBackendName();
	const iso42001 = await iso42001ReadinessStatus();
	const baseUrlIsHttps = BASE_URL.startsWith("https://");
	const checks = [
		{
			id: "auth_key_provided",
			pass: true,
			detail: "Authenticated with API key or Privy token",
		},
		{
			id: "trusted_proxy_enabled",
			pass: TRUST_PROXY,
			detail: TRUST_PROXY
				? "TRUST_PROXY=true"
				: "Set TRUST_PROXY=true when running behind ingress/CDN to trust forwarded IP headers",
		},
		{
			id: "global_rate_limits_configured",
			pass:
				RATE_LIMIT_WINDOW_MS > 0 &&
				RATE_LIMIT_IP_MAX > 0 &&
				RATE_LIMIT_AUTH_MAX > 0,
			detail: `windowMs=${RATE_LIMIT_WINDOW_MS}, ipMax=${RATE_LIMIT_IP_MAX}, authMax=${RATE_LIMIT_AUTH_MAX}`,
		},
		{
			id: "redis_backing_for_shared_limits",
			pass: cacheBackend === "redis" || DEV_MODE,
			detail:
				cacheBackend === "redis"
					? "Redis connected"
					: DEV_MODE
						? "DEV_MODE uses memory cache by default"
						: "Configure REDIS_URL for multi-instance consistency",
		},
		{
			id: "inspector_dual_model_up",
			pass: inspectorStatus === "up" || DEV_MODE,
			detail:
				inspectorStatus === "up"
					? "Dual-model inspector healthy"
					: DEV_MODE
						? "Inspector degraded in DEV_MODE; fallback scanner is active"
						: "Inspector degraded; run/repair src/inspector.py for full ML coverage",
		},
		{
			id: "public_base_url_https",
			pass: DEV_MODE || baseUrlIsHttps,
			detail: baseUrlIsHttps
				? `BASE_URL=${BASE_URL}`
				: `Set BASE_URL to your public https:// host (current: ${BASE_URL})`,
		},
		{
			id: "iso42001_readiness",
			pass: iso42001.status === "pass",
			detail:
				iso42001.status === "pass"
					? "ISO readiness checks pass"
					: `Failed checks: ${iso42001.failedChecks.join(", ")}`,
		},
	];

	const failed = checks.filter((c0) => !c0.pass).map((c0) => c0.id);
	return c.json({
		status: failed.length === 0 ? "ready" : "needs-attention",
		mode: DEV_MODE ? "DEV" : "PROD",
		timestamp: new Date().toISOString(),
		checks,
		failedChecks: failed,
		docs: {
			health: `${BASE_URL}/health`,
			compliance: `${BASE_URL}/admin/compliance/iso42001`,
			pricing: `${BASE_URL}/pricing`,
		},
	});
});

app.get("/robots.txt", (c) => c.text("User-agent: *\nDisallow: /\n"));

app.get("/.well-known/sentinel-keys.json", (c) =>
	c.json(getReceiptPublicKeys()),
);

app.get("/openapi.json", (c) => c.json(buildOpenApiDocument(BASE_URL)));

app.get("/.well-known/api-security.json", async (c) =>
	c.json(await buildSecurityManifest(BASE_URL)),
);

app.get("/.well-known/agent-security.json", async (c) =>
	c.json(await buildSecurityManifest(BASE_URL)),
);

app.get("/identity", requireApiKey, (c) => {
	const { callerId, source } = resolveCallerId(c);
	const agentId = callerToAgentId(callerId);
	const user = c.get("user") as User | undefined;
	const sourceDescriptions: Record<Exclude<IdSource, "portable">, string> = {
		declared:
			"Admin supplied X-Agent-ID header — identity was declared by an administrator",
		"api-key":
			"Derived from x-api-key header — API key is the reputation identity",
		fingerprint:
			"Derived from IP + User-Agent — anonymous fallback fingerprint",
	};
	const identityRecord = upsertIdentityRecord(
		buildIdentityRecord({
			agentId,
			subjectType: "agent",
			resolver: source,
			externalRef:
				source === "declared" ? c.req.header("x-agent-id")?.trim() : undefined,
			walletAddress: user?.walletAddress,
			metadata: {
				authMethod: user?.authMethod,
				apiKeyPresent: Boolean(user?.apiKey),
			},
		}),
	);
	return c.json({
		agentId,
		source,
		description: sourceDescriptions[source],
		hint:
			source === "fingerprint"
				? "For stable identity, send your API key via x-api-key"
				: undefined,
		identityRecord,
		_links: { reputation: `${BASE_URL}/agents/${agentId}/reputation` },
	});
});

app.get("/agents/:agentId/identity", requireApiKey, (c) => {
	const agentId = parsePathAgentId(c.req.param("agentId"));
	if (agentId === null) return errorResponse(c, 400, "Invalid agentId");
	return c.json({ agentId, identities: listIdentityRecords(agentId) });
});

app.get("/pricing", (c) =>
	c.json({
		note: USE_EVM_BACKEND
			? "Assumes L2 deployment (Base/Arbitrum). Mainnet write costs are significantly higher."
			: "Running in off-chain reputation mode — no wallet or blockchain integration required.",
		// Chat plans are sold on the chat page, not with the API.
		subscription: Object.entries(PLANS)
			.filter(([id]) => !isChatPlan(id))
			.map(([id, p]) => ({
				id,
				name: p.name,
				description: p.description,
				price:
					p.monthlyPrice === null
						? "Contact sales"
						: p.monthlyPrice === 0
							? "Free"
							: `$${p.monthlyPrice}/month`,
				reads: p.reads === Infinity ? "Unlimited" : p.reads.toLocaleString(),
				writes: p.writes === Infinity ? "Unlimited" : p.writes.toLocaleString(),
				cryptoDiscount:
					PRIVY_ENABLED && p.cryptoDiscount
						? `${CRYPTO_DISCOUNT * 100}% off via Privy`
						: null,
			})),
		payAsYouGo: {
			description:
				"Top up credits, pay only for what you use. Credits never expire.",
			rates: {
				reputationRead: `$${PAYG.read}     /call`,
				feedbackWrite: USE_EVM_BACKEND
					? `$${PAYG.write}    /call   (includes L2 gas)`
					: `$${PAYG.write}    /call`,
				agentFilter: `$${PAYG.filter}   /agent  (batch — cheapest per-check option)`,
				recommendCall: `$${PAYG.recommend}/call`,
			},
			volumeTopupBonus: {
				"$25+": "+10% bonus reads",
				"$100+": "+20% bonus reads",
			},
			example:
				"$10 = 2,000 reads  OR  125 writes  OR  5,000 agent filter checks",
		},
		costComparison: {
			"100 agents checked one-by-one": `$${(100 * PAYG.read).toFixed(2)} (100 read calls)`,
			"100 agents via /filter": `$${(100 * PAYG.filter).toFixed(2)} (1 batch call — 2.5× cheaper)`,
		},
		inferenceGateway: INFERENCE_ENABLED
			? {
					endpoint: `${BASE_URL}/v1/chat/completions`,
					centsPer1kTokens: INFERENCE_CENTS_PER_1K_TOKENS,
					clientId: INFERENCE_CLIENT_ID,
				}
			: null,
		productToggles: {
			sentinelProductTier: PRODUCT_TIER_PRESET,
			strictSecurityMode: STRICT_SECURITY_MODE_ENABLED,
			presets: {
				insight: "Visibility-first (observe, low friction)",
				enforcement: "Active prevention (policy block/challenge enabled)",
			},
		},
	}),
);

// ─── Auth helpers ────────────────────────────────────────────────────────────

const RESEND_API_KEY = process.env.RESEND_API_KEY;
const REPORTS_FROM =
	process.env.REPORTS_FROM_EMAIL ?? "noreply@reputation-api.io";

async function sendVerifyEmail(to: string, token: string): Promise<void> {
	if (!RESEND_API_KEY) return; // silently skip when not configured
	const verifyUrl = `${BASE_URL}/auth/verify?token=${token}`;
	await fetch("https://api.resend.com/emails", {
		method: "POST",
		headers: {
			Authorization: `Bearer ${RESEND_API_KEY}`,
			"Content-Type": "application/json",
		},
		body: JSON.stringify({
			from: REPORTS_FROM,
			to: [to],
			subject: "Verify your Reputation API account",
			html: `<p>Click the link below to activate your API key:</p>
                <p><a href="${verifyUrl}">${verifyUrl}</a></p>
                <p>This link expires in 72 hours. If you did not register, ignore this email.</p>`,
		}),
	});
}

// ─── Auth ─────────────────────────────────────────────────────────────────────

app.post("/auth/register", async (c) => {
	const ip = extractClientIp(c, TRUST_PROXY);
	const locked = await authLockoutRejectIfLocked(c, () => ip);
	if (locked) return locked;

	const body = await c.req.json().catch(() => ({}));
	const parsed = z
		.object({
			email: z.string().email(),
			captchaToken: z.string().optional(),
		})
		.safeParse(body);
	if (!parsed.success) {
		await authLockoutRecordFailure(ip);
		return errorResponse(c, 400, "Valid email required");
	}

	const captcha = await verifyTurnstileIfConfigured(parsed.data.captchaToken);
	if (!captcha.ok) {
		await authLockoutRecordFailure(ip);
		return errorResponse(c, 400, captcha.error);
	}

	// Rate-limit by caller IP to block key-rotation abuse
	const limit = await checkRegistrationLimit(ip);
	if (!limit.allowed) {
		return errorResponse(
			c,
			429,
			"Too many registrations from this IP — try again later",
			{ retryAfterSecs: limit.retryAfterSecs },
		);
	}

	try {
		const user = await createEmailUserAuthoritative(parsed.data.email);

		// Record registration IP for cross-identity clustering (24-hour window)
		if (ip !== "unknown") {
			const now = Date.now();
			Promise.all([
				redisSet(`reg-apikey:${user.apiKey}`, ip, 86_400_000),
				redisZadd(`regip:${ip}`, now, user.apiKey),
			]).catch(() => {
				/* non-fatal */
			});
		}

		// Send verification email in production when Resend is configured
		if (!DEV_MODE && user.emailVerifyToken) {
			await sendVerifyEmail(parsed.data.email, user.emailVerifyToken).catch(
				(err) => logger.warn({ err: err.message }, "Verify email not sent"),
			);
		}

		const response: Record<string, unknown> = {
			plan: user.plan,
			quota: {
				reads: { limit: PLANS.free.reads, used: 0 },
				writes: { limit: PLANS.free.writes, used: 0 },
			},
			credits: "$0.00",
			links: {
				pricing: `${BASE_URL}/pricing`,
				upgrade: `${BASE_URL}/billing/checkout/subscription`,
			},
		};

		if (DEV_MODE || user.emailVerified) {
			// Dev or immediately-verified accounts get the key right away
			response.message = "Account created — save your API key";
			response.apiKey = user.apiKey;
		} else {
			response.message =
				"Account created — check your email to verify and activate your API key";
			response.nextStep = `POST ${BASE_URL}/auth/verify with {"token":"<from-email>"} (or GET with ?token=)`;
		}

		await authLockoutClear(ip);
		return c.json(response, 201);
	} catch (e: unknown) {
		await authLockoutRecordFailure(ip);
		if (getErrorMessage(e).includes("already registered")) {
			return errorResponse(
				c,
				400,
				"Unable to complete registration for this email address",
			);
		}
		return errorResponse(c, 400, "Registration failed");
	}
});

app.post("/auth/privy", async (c) => {
	const ip = extractClientIp(c, TRUST_PROXY);
	const locked = await authLockoutRejectIfLocked(c, () => ip);
	if (locked) return locked;

	if (!PRIVY_ENABLED)
		return errorResponse(c, 404, "Wallet auth is disabled for this deployment");
	const bearer = c.req.header("authorization")?.replace(/^Bearer\s+/i, "");
	if (!bearer) {
		await authLockoutRecordFailure(ip);
		return errorResponse(
			c,
			400,
			"Authorization: Bearer <privy-token> required",
		);
	}
	try {
		const user = await verifyPrivyToken(bearer);
		const plan = PLANS[user.plan];
		let dashboardSessionCreated = false;
		let nextStep: string | undefined;
		if (c.req.query("session") === "true") {
			const issued = await issueAuthSession({
				userId: user.id,
				authMethod: "privy",
				ip,
				userAgent: c.req.header("user-agent"),
			});
			setCookie(c, DASHBOARD_COOKIE, issued.token, {
				httpOnly: true,
				secure: !DEV_MODE,
				sameSite: "Strict",
				path: "/",
				maxAge: Math.floor(DASHBOARD_SESSION_TTL_MS / 1_000),
			});
			dashboardSessionCreated = true;
			nextStep =
				process.env.DATABASE_URL?.trim() && (await hasActiveMfaFactor(user.id))
					? "/console/mfa"
					: "/console/credit";
		}
		await authLockoutClear(ip);
		return c.json({
			message: "Privy account linked",
			apiKey: user.apiKey,
			walletAddress: user.walletAddress,
			plan: user.plan,
			quota: {
				reads: {
					limit: plan.reads === Infinity ? null : plan.reads,
					used: user.readsUsed,
				},
				writes: {
					limit: plan.writes === Infinity ? null : plan.writes,
					used: user.writesUsed,
				},
			},
			creditsCents: user.creditsCents,
			cryptoDiscount: `${CRYPTO_DISCOUNT * 100}% off paid plans`,
			dashboardSessionCreated,
			nextStep,
		});
	} catch (e: unknown) {
		await authLockoutRecordFailure(ip);
		logger.warn(
			{ err: getErrorMessage(e), path: "/auth/privy" },
			"Privy auth failed",
		);
		return errorResponse(c, 401, safeErrorMessage(e, "Invalid Privy token"));
	}
});

app.post("/auth/privy/link", requireApiKey, async (c) => {
	if (!PRIVY_ENABLED)
		return errorResponse(c, 404, "Wallet auth is disabled for this deployment");
	const user = c.get("user") as User | undefined;
	if (!user) return errorResponse(c, 401, "Authenticated user required");
	const bearer = c.req.header("authorization")?.replace(/^Bearer\s+/i, "");
	if (!bearer)
		return errorResponse(
			c,
			400,
			"Authorization: Bearer <privy-token> required",
		);
	try {
		const identity = await resolvePrivyIdentity(bearer);
		const linked = await linkPrivyIdentityAuthoritative({
			userId: user.id,
			...identity,
		});
		const revokedSessions = await revokeUserSessions({
			userId: user.id,
			actorRef: `user:${user.id}`,
			reason: "Privy identity linked; reauthentication required",
		});
		return c.json({
			status: "linked",
			userId: linked.id,
			walletAddress: linked.walletAddress,
			privyUserId: linked.privyUserId,
			revokedSessions,
			nextStep: "Authenticate again through Privy to create a new session",
		});
	} catch (error) {
		return errorResponse(
			c,
			409,
			safeErrorMessage(error, "Privy linking failed"),
		);
	}
});

async function verifyEmailTokenHandler(
	c: Context<HonoEnv>,
	token: string | undefined,
	badRequestDetail: string,
) {
	const ip = extractClientIp(c, TRUST_PROXY);
	const locked = await authLockoutRejectIfLocked(c, () => ip);
	if (locked) return locked;

	if (!token) {
		await authLockoutRecordFailure(ip);
		return errorResponse(c, 400, badRequestDetail);
	}
	const user = await verifyEmailAuthoritative(token);
	if (!user) {
		await authLockoutRecordFailure(ip);
		return errorResponse(c, 404, "Invalid or already-used verification token");
	}
	await authLockoutClear(ip);
	return c.json({
		message: "Email verified — your API key is now active",
		apiKey: user.apiKey,
		plan: user.plan,
	});
}

app.get("/auth/verify", async (c) => {
	const token = c.req.query("token") ?? undefined;
	return verifyEmailTokenHandler(c, token, "token query param required");
});

app.post("/auth/verify", async (c) => {
	const body = await c.req.json().catch(() => null);
	const token =
		body && typeof body === "object" && "token" in body
			? String((body as Record<string, unknown>).token ?? "")
			: "";
	return verifyEmailTokenHandler(
		c,
		token || undefined,
		'JSON body must include { "token": "..." }',
	);
});

app.post("/auth/resend-verify", async (c) => {
	const body = await c.req.json().catch(() => ({}));
	const parsed = z.object({ email: z.string().email() }).safeParse(body);
	if (!parsed.success) return errorResponse(c, 400, "Valid email required");

	const verification = await emailVerificationForResendAuthoritative(
		parsed.data.email,
	);

	// Always return 200 to avoid email enumeration
	if (verification) {
		await sendVerifyEmail(parsed.data.email, verification.token).catch((err) =>
			logger.warn({ err: err.message }, "Resend verify email failed"),
		);
	}

	return c.json({
		message:
			"If that email is registered and unverified, a new link has been sent.",
	});
});

// ─── Billing ──────────────────────────────────────────────────────────────────

app.get("/billing/usage", requireApiKey, (c) => {
	if (c.get("isAdmin"))
		return errorResponse(
			c,
			403,
			"Billing is for user accounts — use a user API key",
		);
	const user = requireUserFromContext(c);
	const plan = PLANS[user.plan];
	return c.json({
		plan: user.plan,
		price: plan.monthlyPrice === 0 ? "Free" : `$${plan.monthlyPrice}/month`,
		authMethod: user.authMethod,
		reads: {
			used: user.readsUsed,
			limit: plan.reads === Infinity ? null : plan.reads,
		},
		writes: {
			used: user.writesUsed,
			limit: plan.writes === Infinity ? null : plan.writes,
		},
		credits: `$${(user.creditsCents / 100).toFixed(2)}`,
		cycleStart: user.billingCycleStart,
		links: {
			upgrade: `${BASE_URL}/billing/checkout/subscription`,
			topup: `${BASE_URL}/billing/checkout/credits`,
		},
	});
});

app.post("/billing/checkout/subscription", requireApiKey, async (c) => {
	if (c.get("isAdmin"))
		return errorResponse(
			c,
			403,
			"Billing is for user accounts — use a user API key",
		);
	const user = requireUserFromContext(c);
	const body = await c.req.json().catch(() => null);
	if (!body || typeof body !== "object")
		return errorResponse(c, 400, "Invalid JSON body");
	const planRaw = (body as Record<string, unknown>).plan;
	if (typeof planRaw !== "string" || !(planRaw in PLANS))
		return errorResponse(
			c,
			400,
			`plan must be one of: ${Object.keys(PLANS)
				.filter((p) => p !== "free")
				.join(", ")}`,
		);
	const planId = planRaw as PlanId;
	if (planId === "free")
		return errorResponse(c, 400, "Cannot checkout to free plan");
	if (planId === "enterprise")
		return c.json({
			message: "Contact sales@reputation.api for enterprise pricing",
		});
	try {
		const session = await createSubscriptionCheckout(
			user.apiKey,
			planId,
			`${BASE_URL}/billing/success`,
			`${BASE_URL}/billing/cancel`,
			{ tenantId: user.id },
		);
		return c.json({
			checkoutUrl: session.url,
			sessionId: session.sessionId,
			discount:
				PRIVY_ENABLED && user.authMethod === "privy"
					? `${CRYPTO_DISCOUNT * 100}% Privy discount applied`
					: null,
		});
	} catch (e: unknown) {
		logger.error(
			{ err: getErrorMessage(e), path: "/billing/checkout" },
			"Checkout failed",
		);
		return errorResponse(c, 500, safeErrorMessage(e, "Checkout failed"));
	}
});

app.post("/billing/checkout/credits", requireApiKey, async (c) => {
	if (c.get("isAdmin"))
		return errorResponse(
			c,
			403,
			"Billing is for user accounts — use a user API key",
		);
	const user = requireUserFromContext(c);
	const body = await c.req.json().catch(() => ({}));
	const amount = Number(body.amount);
	if (!amount || amount < 5)
		return errorResponse(c, 400, "amount must be ≥ 5 (USD)");
	try {
		const session = await createCreditTopupCheckout(
			user.apiKey,
			amount,
			`${BASE_URL}/billing/success`,
			`${BASE_URL}/billing/cancel`,
			{ tenantId: user.id },
		);
		return c.json({
			checkoutUrl: session.url,
			sessionId: session.sessionId,
			willCredit: `$${amount}.00`,
			...(DEV_MODE && { credited: true, creditsCents: session.creditsCents }),
		});
	} catch (e: unknown) {
		return errorResponse(c, 400, getErrorMessage(e));
	}
});

app.post("/billing/webhook", async (c) => {
	try {
		return c.json(
			await handleWebhook(
				await c.req.text(),
				c.req.header("stripe-signature") ?? "",
				checkoutFulfilmentHooks,
			),
		);
	} catch (e: unknown) {
		logger.error({ err: getErrorMessage(e) }, "Stripe webhook failed");
		const msg = DEV_MODE ? getErrorMessage(e) : "Webhook processing failed";
		return errorResponse(c, 400, msg);
	}
});

app.get("/billing/success", (c) =>
	c.text("Payment successful — your account has been updated."),
);
app.get("/billing/cancel", (c) =>
	c.text("Payment cancelled — no charge made."),
);

// ─── ERC-8004 (read-only on-chain summary) ─────────────────────────────────────
// agentId is the on-chain ERC-8004 id (uint256 as decimal), not the API internal agentId.

app.get("/integrations/erc8004/agents/:agentId/summary", async (c) => {
	if (!erc8004ReadReady()) {
		return errorResponse(
			c,
			404,
			"ERC-8004 read is disabled or misconfigured — set ERC8004_READ_ENABLED=true, ERC8004_RPC_URL, and ERC8004_REPUTATION_REGISTRY (or REPUTATION_REGISTRY)",
		);
	}
	let agentId: bigint;
	try {
		agentId = parseErc8004AgentId(c.req.param("agentId"));
	} catch (e: unknown) {
		return errorResponse(c, 400, getErrorMessage(e));
	}
	const tag1 = c.req.query("tag1") ?? "";
	const tag2 = c.req.query("tag2") ?? "";
	const reg = getErc8004RegistryAddress();
	if (!reg) {
		return errorResponse(c, 500, "ERC-8004 registry address is not configured");
	}
	const clientOverride = parseSummaryClientAddresses(
		ERC8004_SUMMARY_CLIENT_ADDRESSES,
	);
	try {
		const summary = await readErc8004Summary({
			rpcUrl: ERC8004_RPC_URL,
			registry: reg,
			chainId: ERC8004_CHAIN_ID,
			agentId,
			tag1,
			tag2,
			clientAddressesOverride: clientOverride,
		});
		return c.json({
			schema: "erc8004-on-chain-summary-v1",
			registry: reg,
			chainId: ERC8004_CHAIN_ID,
			note: "On-chain summary only. `agentId` is the ERC-8004 registry agent id (uint256), not necessarily this API’s internal numeric agentId from headers.",
			...summary,
		});
	} catch (e: unknown) {
		logger.error(
			{ err: getErrorMessage(e), path: c.req.path },
			"ERC-8004 read failed",
		);
		return errorResponse(c, 502, safeErrorMessage(e, "On-chain read failed"));
	}
});

// Map API identity (same internal agentId as /identity) ↔ ERC-8004 on-chain agent id.

app.get("/integrations/erc8004/mapping", requireApiKey, async (c) => {
	if (c.get("isAdmin"))
		return errorResponse(c, 403, "Use a user API key, not admin");
	const { callerId } = resolveCallerId(c);
	const internalAgentId = callerToAgentId(callerId);
	const snap = await getMappingSnapshot(internalAgentId);
	return c.json({
		internalAgentId,
		erc8004AgentId: snap.erc8004AgentId,
		note: "Only an active provider-verified ERC-8004 portable identity binding is returned. Stale Redis or file claims fail closed.",
	});
});

app.put("/integrations/erc8004/mapping", requireApiKey, async (c) => {
	if (!FEATURE_ERC8004_ACTIVE) {
		return errorResponse(
			c,
			503,
			"ERC-8004 write endpoints are dormant. Set FEATURE_ERC8004_ACTIVE=true to enable.",
			{
				hint: "ERC-8004 is paused while the federation flywheel is the priority. Read-only lookups remain available.",
			},
		);
	}
	if (c.get("isAdmin"))
		return errorResponse(c, 403, "Use a user API key, not admin");
	const body = await c.req.json().catch(() => null);
	const rawId = body?.erc8004AgentId;
	if (typeof rawId !== "string" || !/^\d+$/.test(rawId.trim())) {
		return errorResponse(
			c,
			400,
			"erc8004AgentId must be a decimal uint256 string",
		);
	}
	const { callerId } = resolveCallerId(c);
	const internalAgentId = callerToAgentId(callerId);
	try {
		const chainAgent = parseErc8004AgentId(rawId);
		await setMappedErc8004AgentId(internalAgentId, chainAgent);
	} catch (e: unknown) {
		return errorResponse(c, 403, getErrorMessage(e), {
			hint: "Have an approved identity provider submit this ERC-8004 binding, then obtain independent security-officer approval before activating the cache mapping.",
		});
	}
	return c.json({
		ok: true,
		verified: true,
		internalAgentId,
		erc8004AgentId: rawId.trim(),
	});
});

// ─── x402 demo route (dormant — re-enable with FEATURE_X402_ACTIVE=true) ─────

app.get("/paid/ping", async (c) => {
	if (!FEATURE_X402_ACTIVE) {
		return errorResponse(
			c,
			503,
			"x402 payment endpoints are dormant. Set FEATURE_X402_ACTIVE=true to enable.",
			{
				hint: "x402 is paused while the federation flywheel is the priority. Existing settlement records remain queryable.",
			},
		);
	}
	return handlePaidPing(c);
});

// ─── MPP demo route (dormant — re-enable with FEATURE_MPP_ACTIVE=true) ───────
// Implements the MPP server quickstart: https://mpp.dev/quickstart/server
// Charged via the Tempo USDC rail. Agent side (https://mpp.dev/quickstart/agent):
//   npx mppx account create
//   npx mppx <server>/mpp/score
// Isolated demo resource — does NOT touch the live /v1 billing path.

app.get(
	"/mpp/score",
	(c, next) => {
		if (!FEATURE_MPP_ACTIVE) {
			return errorResponse(
				c,
				503,
				"MPP payment endpoints are dormant. Set FEATURE_MPP_ACTIVE=true to enable.",
				{
					hint: "MPP (mpp.dev) is paused while the federation flywheel is the priority.",
				},
			);
		}
		return next();
	},
	mppCharge(MPP_PRICE),
	(c) =>
		c.json({
			resource: "reputation.score",
			agentId: c.req.query("agentId") ?? "sample-agent",
			score: { combined: 92, honesty: 95, capability: 90, compliance: 88 },
			tier: "trusted",
			pricing: { rail: "mpp", recipient: MPP_PAY_TO, amount: MPP_PRICE },
			_meta: { sample: true, docs: "https://mpp.dev/quickstart/server" },
		}),
);

// ─── Reputation: single read ──────────────────────────────────────────────────

app.get("/agents/:agentId/reputation", requireApiKey, async (c) => {
	const t0 = Date.now();
	const agentId = parsePathAgentId(c.req.param("agentId"));
	if (agentId === null) return errorResponse(c, 400, "Invalid agentId");
	const tag1 = c.req.query("tag1") ?? "";
	const tag2 = c.req.query("tag2") ?? "";

	const { fromCache, ...score } = await resolveScore(agentId, tag1, tag2);
	const isTrap = (TRAP_TAGS as readonly string[]).includes(tag1);
	const repTier = getRepTier(score.combinedScore, isTrap);

	if (!c.get("isAdmin")) {
		const user = requireUserFromContext(c);
		const result = await consumeRequestAuthoritative(
			user.apiKey,
			"read",
			repTier.multiplier,
			repTier.tier,
		);
		if (!result.allowed) {
			return errorResponse(c, 429, result.reason, {
				repTier: repTier.tier,
				topup: `${BASE_URL}/billing/checkout/credits`,
				upgrade: `${BASE_URL}/billing/checkout/subscription`,
			});
		}
		c.set("quota", result);
	}

	return c.json({
		agentId,
		...score,
		_pricing:
			repTier.multiplier > 1
				? {
						surcharge: repTier.label,
						multiplier: repTier.multiplier,
						units: Math.ceil(repTier.multiplier),
					}
				: undefined,
		_meta: { fromCache, latencyMs: Date.now() - t0 },
		_quota: c.get("quota"),
	});
});

app.get("/api/sentinel/reputation", requireApiKey, async (c) => {
	const t0 = Date.now();
	const rawQuery = c.req.query("query")?.trim();
	if (!rawQuery) {
		return errorResponse(c, 400, "query is required", {
			hint: "Use ?query=<agentId-or-stable-caller-identity>",
		});
	}

	const parsedAgentId = parsePathAgentId(rawQuery);
	const agentId = parsedAgentId ?? callerToAgentId(rawQuery);
	const tag1 = c.req.query("tag1") ?? "";
	const tag2 = c.req.query("tag2") ?? "";

	const { fromCache, ...score } = await resolveScore(agentId, tag1, tag2);
	const isTrap = (TRAP_TAGS as readonly string[]).includes(tag1);
	const repTier = getRepTier(score.combinedScore, isTrap);

	if (!c.get("isAdmin")) {
		const user = requireUserFromContext(c);
		const result = await consumeRequestAuthoritative(
			user.apiKey,
			"read",
			repTier.multiplier,
			repTier.tier,
		);
		if (!result.allowed) {
			return errorResponse(c, 429, result.reason, {
				repTier: repTier.tier,
				topup: `${BASE_URL}/billing/checkout/credits`,
				upgrade: `${BASE_URL}/billing/checkout/subscription`,
			});
		}
		c.set("quota", result);
	}

	return c.json({
		query: rawQuery,
		agentId,
		queryType: parsedAgentId === null ? "stable-identity" : "agent-id",
		...score,
		_pricing:
			repTier.multiplier > 1
				? {
						surcharge: repTier.label,
						multiplier: repTier.multiplier,
						units: Math.ceil(repTier.multiplier),
					}
				: undefined,
		_meta: { fromCache, latencyMs: Date.now() - t0 },
		_quota: c.get("quota"),
		_links: { canonical: `${BASE_URL}/agents/${agentId}/reputation` },
	});
});

app.all("/api/sentinel/reputation", (c) =>
	c.json(
		{
			error: "Method not allowed",
			allow: ["GET"],
		},
		405,
		{ Allow: "GET" },
	),
);

/** Verifier-backed Company OS outcomes only; no file fallback is authoritative here. */
app.post("/v1/verified-outcomes", requireApiKey, async (c) => {
	const adminOnly = requireAdminRole(c);
	if (adminOnly) return adminOnly;
	const body = await c.req.json().catch(() => null);
	const parsed = VerifiedOutcomeSchema.safeParse(body);
	if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());
	const headerKey = c.req.header("idempotency-key")?.trim();
	if (!headerKey || headerKey !== parsed.data.idempotencyKey)
		return errorResponse(
			c,
			400,
			"Idempotency-Key must match body idempotencyKey",
		);
	if (
		!parsed.data.subject.startsWith(`company:${parsed.data.companyId}:agent:`)
	)
		return errorResponse(c, 422, "subject company does not match companyId");
	if (
		parsed.data.outcome === "human_corrected" &&
		parsed.data.humanCorrectionIds.length === 0
	)
		return errorResponse(
			c,
			422,
			"human_corrected requires correction receipts",
		);
	const pool = await getPgPool();
	if (!pool)
		return errorResponse(
			c,
			503,
			"Verified outcome ingestion requires durable PostgreSQL storage",
		);
	const receiptId = randomUUID();
	const agentId = callerToAgentId(parsed.data.subject);
	const reputationValue =
		parsed.data.outcome === "verified_success"
			? 10
			: parsed.data.outcome === "verified_failure"
				? -20
				: -10;
	const recorded = await pgRecordVerifiedOutcome(pool, {
		receiptId,
		idempotencyKey: parsed.data.idempotencyKey,
		companyId: parsed.data.companyId,
		subject: parsed.data.subject,
		taskId: parsed.data.taskId,
		runId: parsed.data.runId,
		terminalReceiptId: parsed.data.terminalReceiptId,
		terminalReceiptHash: parsed.data.terminalReceiptHash,
		evidenceHash: parsed.data.evidenceHash,
		humanCorrectionIds: parsed.data.humanCorrectionIds,
		outcome: parsed.data.outcome,
		agentId,
		reputationValue,
		payload: parsed.data,
	});
	await cacheInvalidate(agentId);
	return c.json({
		schema: "reputation_api.verified_outcome_receipt.v1",
		receiptId: recorded.receiptId,
		duplicate: recorded.duplicate,
		agentId,
	});
});

/**
 * GET /reputation/:actorId — Canonical cross-tenant reputation lookup.
 *
 * Accepts any of: numeric agentId, stable caller identity string (handle, key fingerprint,
 * caller-defined). Returns the existing reputation score + threat tags PLUS the network-effect
 * velocity: block counts in 1h/24h/7d windows and distinct tenants who blocked this actor in the
 * last 24h. This is the artifact every integration calls — the canonical source of truth.
 *
 * Auth: API key required. Quota consumed per call, reputation-tier surcharge applies (bad actors
 * pay more to look up bad actors). Low-volume callers stay inside the free tier.
 */
app.get("/reputation/:actorId", requireApiKey, async (c) => {
	const t0 = Date.now();
	const raw = c.req.param("actorId");
	if (!raw || raw.length > 256) {
		return errorResponse(c, 400, "actorId is required (max 256 chars)");
	}
	const parsedAgentId = parsePathAgentId(raw);
	const agentId = parsedAgentId ?? callerToAgentId(raw);
	const queryType: "agent-id" | "stable-identity" =
		parsedAgentId === null ? "stable-identity" : "agent-id";
	const tag1 = c.req.query("tag1") ?? "";
	const tag2 = c.req.query("tag2") ?? "";

	const [{ fromCache, ...score }, velocity] = await Promise.all([
		resolveScore(agentId, tag1, tag2),
		getBlockVelocity(agentId),
	]);

	const isTrap = (TRAP_TAGS as readonly string[]).includes(tag1);
	const repTier = getRepTier(score.combinedScore, isTrap);

	if (!c.get("isAdmin")) {
		const user = requireUserFromContext(c);
		const result = await consumeRequestAuthoritative(
			user.apiKey,
			"read",
			repTier.multiplier,
			repTier.tier,
		);
		if (!result.allowed) {
			return errorResponse(c, 429, result.reason, {
				repTier: repTier.tier,
				topup: `${BASE_URL}/billing/checkout/credits`,
				upgrade: `${BASE_URL}/billing/checkout/subscription`,
			});
		}
		c.set("quota", result);
	}

	return c.json({
		actor_id: raw,
		resolved_agent_id: agentId,
		query_type: queryType,
		...score,
		network_effect: velocity,
		_pricing:
			repTier.multiplier > 1
				? {
						surcharge: repTier.label,
						multiplier: repTier.multiplier,
						units: Math.ceil(repTier.multiplier),
					}
				: undefined,
		_meta: { fromCache, latencyMs: Date.now() - t0 },
		_quota: c.get("quota"),
		_links: {
			per_agent: `${BASE_URL}/agents/${agentId}/reputation`,
			canonical: `${BASE_URL}/reputation/${encodeURIComponent(raw)}`,
		},
	});
});

app.all("/reputation/:actorId", (c) =>
	c.json({ error: "Method not allowed", allow: ["GET"] }, 405, {
		Allow: "GET",
	}),
);

// ─── Content inspector ────────────────────────────────────────────────────────

app.post("/inspect", requireApiKey, consumeOp("read"), async (c) => {
	const t0 = Date.now();
	const body = await c.req.json().catch(() => null);
	if (!body) return errorResponse(c, 400, "Invalid JSON");
	const parsed = InspectSchema.safeParse(body);
	if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());

	const { prompt, routePath, method } = parsed.data;
	let clientId = parsed.data.clientId;
	let policyMode: PolicyMode = parsed.data.mode;
	let shadowMode = parsed.data.shadowMode || policyMode === "observe";
	let requireSecureMode = parsed.data.requireSecureMode;
	let actionBoundary = classifyActionBoundary(routePath);
	let policyVersion =
		parsed.data.policyVersion ??
		`inspect:${policyMode}|route:${routePath}|boundary:${actionBoundary.class}`;
	let routePolicyRef: string | null = null;
	let clientPolicy: TenantPolicy | null = null;
	let inspectClient: Awaited<ReturnType<typeof getProxyClient>>;

	if (clientId) {
		const client = await getProxyClient(clientId);
		if (!client) return errorResponse(c, 404, "Proxy client not found");
		inspectClient = client;
		const deny = await requireClientOwnership(c, clientId);
		if (deny) return deny;
		const resolvedRoutePolicy = resolveRoutePolicy(client, routePath);
		clientPolicy = resolvedRoutePolicy.policy;
		policyMode = resolvedRoutePolicy.policy.mode;
		shadowMode =
			parsed.data.shadowMode ||
			resolvedRoutePolicy.shadowMode ||
			policyMode === "observe";
		requireSecureMode =
			parsed.data.requireSecureMode || resolvedRoutePolicy.requireSecureMode;
		actionBoundary = resolvedRoutePolicy.actionBoundary;
		policyVersion =
			parsed.data.policyVersion ?? resolvedRoutePolicy.policyVersion;
		routePolicyRef =
			resolvedRoutePolicy.rule?.id ?? resolvedRoutePolicy.rule?.path ?? null;
	}

	const explicitId = parsed.data.agentId >= 0 ? parsed.data.agentId : null;
	const { callerId, source: idSource } = resolveCallerId(c);
	const agentId = explicitId ?? callerToAgentId(callerId);
	const agentIdResolved = explicitId === null;
	const tenantId =
		clientId ?? (c.get("user") as User | undefined)?.id ?? "inspect";
	clientId = clientId ?? undefined;
	const requestId = c.get("requestId") as string;
	const traceId = c.get("traceId") as string;
	const secureModeCfg = inspectClient?.secureMode as
		| { enabled?: boolean; secret?: string }
		| undefined;
	const secureModeVerified = (() => {
		const userId = c.req.header("x-secure-user-id") ?? "";
		const userTs = c.req.header("x-secure-user-ts") ?? "";
		const userHash = c.req.header("x-secure-user-hash") ?? "";
		const secret = secureModeCfg?.secret ?? "";
		if (!secureModeCfg?.enabled || !secret) return false;
		return (
			!!userId &&
			!!userTs &&
			!!userHash &&
			verifySecureUserHash(secret, method, routePath, userId, userTs, userHash)
		);
	})();

	const [{ inspection, degraded, fromFpCache }, velocity, networkContext] =
		await Promise.all([
			inspectPromptWithFallback(prompt, agentId),
			getBlockVelocity(agentId),
			networkBlockContext(agentId),
		]);
	const networkContributors24h =
		typeof networkContext.networkContributors24h === "number"
			? networkContext.networkContributors24h
			: undefined;
	const identityConfidence = assessIdentityConfidence({
		idSource,
		hasApiKey: !!c.req.header("x-api-key"),
		hasProxyToken: false,
		secureModeVerified,
		hasDeclaredAgentId: explicitId !== null || !!c.req.header("x-agent-id"),
		trustedDeclaredAgentId: idSource === "declared",
		hasSignedIdentityHint: !!c.req.header("x-secure-user-hash"),
		userAgent: (c.req.header("user-agent") ?? "").slice(0, 128),
		ip: extractClientIp(c, TRUST_PROXY),
		blockVelocity: velocity,
		networkContributors24h,
	});
	const injectionAdaptive = deriveAdaptive(
		velocity,
		MIN_BLOCKED_INJECTION_CONFIDENCE,
		INJECTION_AUTO_FLAG_BASE_PENALTY,
	);
	const injectionWouldBlock = shouldBlockInspection(
		inspection,
		injectionAdaptive.threshold,
	);
	const injectionEnforcedByPolicy = clientPolicy
		? shouldBlockInjection(clientPolicy)
		: policyMode === "block";
	const secureModeTriggered = requireSecureMode && !secureModeVerified;
	const actionBoundaryTriggered =
		actionBoundary.requireSecureModeOnPromptInfluence && !secureModeVerified;
	const injectionTriggered = injectionWouldBlock && injectionEnforcedByPolicy;
	const wouldBlock =
		secureModeTriggered || actionBoundaryTriggered || injectionTriggered;
	const enforceDecision = !shadowMode && policyMode !== "observe";
	const blocked = wouldBlock && enforceDecision;
	const decision =
		secureModeTriggered || actionBoundaryTriggered
			? blocked
				? "blocked-reputation"
				: "observe-reputation"
			: injectionWouldBlock
				? blocked
					? "blocked-injection"
					: "observe-injection"
				: "allowed";
	const reason = secureModeTriggered
		? "secure-mode"
		: actionBoundaryTriggered
			? "action-boundary-secure-mode"
			: injectionWouldBlock
				? "prompt-injection"
				: "allowed";
	const influenceProvenance = buildInfluenceProvenance({
		route: routePath,
		method,
		policyVersion,
		policyMode,
		shadowMode,
		secureModeRequired: requireSecureMode,
		outputScan: actionBoundary.forceOutputScan,
		agentId,
		agentIdSource: agentIdResolved ? idSource : "explicit",
		inspectionPrompt: prompt,
		callerApiKey: apiKeyFromCallerId(callerId),
		trafficLabel: null,
		routePolicyId: routePolicyRef,
		actionBoundary,
	});
	const decisionEvent = await recordDecision({
		requestId,
		traceId,
		tenantId,
		clientId,
		agentId,
		decision,
		latencyMs: Date.now() - t0,
		trustDecisionLatencyMs: Date.now() - t0,
		threatTag: inspection.threatTag || undefined,
		details: {
			policyVersion,
			path: routePath,
			method,
			reason,
			enforcementMode: policyMode,
			shadowMode,
			wouldHaveBlocked: wouldBlock && !blocked,
			routePolicy: routePolicyRef,
			secureModeRequired: requireSecureMode,
			secureModeVerified,
			secureModeClaimedInBody:
				typeof body === "object" &&
				body !== null &&
				(body as Record<string, unknown>).secureModeVerified === true,
			actionBoundary,
			identityConfidence: identityConfidence.level,
			identityConfidenceScore: identityConfidence.score,
			identityConfidenceSummary: identityConfidence.summary,
			identityConfidenceEvidence: identityConfidence.evidence,
			identityConfidenceNegativeSignals: identityConfidence.negativeSignals,
			stableActorRef: identityConfidence.stableActorRef,
			injection_adaptive: injectionAdaptiveReceiptFields(
				velocity,
				injectionAdaptive,
				MIN_BLOCKED_INJECTION_CONFIDENCE,
			),
			influence_provenance: influenceProvenance,
			...networkContext,
		},
	});
	const review =
		wouldBlock || inspection.isInjection
			? await createDecisionReview({
					clientId: tenantId,
					requestId,
					decision,
					status: "pending",
					routePath,
					notes:
						"Sentinel inspect enforcement created this review without storing raw prompt content.",
					reviewer: "sentinel-auto",
				})
			: null;

	if (injectionTriggered && blocked) {
		enqueueJob(
			"autoFlag",
			() =>
				autoFlagAgent(
					agentId,
					inspection.threatTag,
					undefined,
					injectionAdaptive.penalty,
				),
			{ priority: "high" },
		);
		// Fire-and-forget cross-tenant velocity counter — feeds GET /reputation/:actorId
		recordBlock(agentId, tenantId, requestId).catch(() => {
			/* non-fatal */
		});
	}

	return c.json({
		blocked,
		suspicious:
			inspection.isInjection || secureModeTriggered || actionBoundaryTriggered,
		wouldHaveBlocked: wouldBlock && !blocked,
		decision,
		reason,
		threatTag: inspection.threatTag || null,
		confidence: inspection.confidence,
		agentId,
		agentIdSource: agentIdResolved ? idSource : "explicit",
		routePath,
		method,
		policyVersion,
		actionBoundary,
		identityConfidence,
		networkContext,
		models: {
			deberta: inspection.models.deberta,
			llama_pg: inspection.models.llama_pg,
		},
		...(blocked &&
			injectionTriggered && {
				action: `agent auto-flagged — score ${injectionAdaptive.penalty}, tag '${inspection.threatTag}'`,
			}),
		receipt: decisionEvent.receipt,
		review: review
			? {
					reviewId: review.reviewId,
					status: review.status,
					clientId: review.clientId,
					routePath: review.routePath,
				}
			: null,
		...(inspection.normalised && {
			warning: "unicode normalisation applied — possible evasion attempt",
		}),
		_meta: {
			latencyMs: inspection.latencyMs,
			trustDecisionLatencyMs: Date.now() - t0,
			degraded,
			fromFpCache,
			inspector: degraded ? "fallback-heuristic" : "dual-model",
			enforcement: {
				mode: policyMode,
				shadowMode,
				requireSecureMode,
				secureModeVerified,
				injectionWouldBlock,
				actionBoundaryTriggered,
				secureModeTriggered,
			},
			_quota: c.get("quota"),
			injection_adaptive: injectionAdaptiveReceiptFields(
				velocity,
				injectionAdaptive,
				MIN_BLOCKED_INJECTION_CONFIDENCE,
			),
		},
	});
});

// ─── Agent filter ─────────────────────────────────────────────────────────────

app.post("/agents/filter", requireApiKey, async (c) => {
	const body = await c.req.json().catch(() => null);
	if (!body) return errorResponse(c, 400, "Invalid JSON");
	const parsed = FilterSchema.safeParse(body);
	if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());

	const { agentIds, minScore, tag1, tag2, prompt, verbose } = parsed.data;
	const t0 = Date.now();

	let contentScan: InspectResult | null = null;
	let degradedInspect = false;
	if (prompt) {
		const scanAgentId = agentIds[0] ?? -1;
		const [res, velocity] = await Promise.all([
			inspectPromptWithFallback(prompt, scanAgentId),
			getBlockVelocity(scanAgentId),
		]);
		const injectionAdaptive = deriveAdaptive(
			velocity,
			MIN_BLOCKED_INJECTION_CONFIDENCE,
			INJECTION_AUTO_FLAG_BASE_PENALTY,
		);
		contentScan = res.inspection;
		degradedInspect = res.degraded;
		if (shouldBlockInspection(contentScan, injectionAdaptive.threshold)) {
			const blockedScan = contentScan;
			for (const id of agentIds) {
				enqueueJob(
					"autoFlag",
					() =>
						autoFlagAgent(
							id,
							blockedScan.threatTag,
							undefined,
							injectionAdaptive.penalty,
						),
					{ priority: "high" },
				);
			}
			return c.json(
				{
					blocked: true,
					reason: "prompt content flagged before reputation check",
					threatTag: contentScan.threatTag,
					confidence: contentScan.confidence,
					models: contentScan.models,
					agentsFlagged: agentIds,
					...(contentScan.normalised && {
						warning: "unicode normalisation applied",
					}),
					_meta: {
						latencyMs: Date.now() - t0,
						degraded: degradedInspect,
						injection_adaptive: injectionAdaptiveReceiptFields(
							velocity,
							injectionAdaptive,
							MIN_BLOCKED_INJECTION_CONFIDENCE,
						),
					},
				},
				400,
			);
		}
	}

	let cacheHits = 0,
		totalCostUsd = 0;
	const results = await Promise.all(
		agentIds.map(async (id) => {
			const { fromCache, ...score } = await resolveScore(id, tag1, tag2);
			if (fromCache) cacheHits++;
			const isTrap = (TRAP_TAGS as readonly string[]).includes(tag1);
			const repTier = getRepTier(score.combinedScore, isTrap);
			const agentCost = PAYG.filter * repTier.multiplier;
			totalCostUsd += agentCost;
			return {
				agentId: id,
				score: score.combinedScore,
				fromCache,
				dimensions: score.dimensions,
				repTier,
				agentCost,
			};
		}),
	);

	if (!c.get("isAdmin")) {
		const user = requireUserFromContext(c);
		for (const r of results) {
			const result = await consumeRequestAuthoritative(
				user.apiKey,
				"filter",
				r.repTier.multiplier,
				r.repTier.tier,
			);
			if (!result.allowed) {
				return errorResponse(c, 429, result.reason, {
					charged: `${results.indexOf(r)} of ${agentIds.length} agents before quota hit`,
					topup: `${BASE_URL}/billing/checkout/credits`,
				});
			}
		}
	}

	const allowed = results
		.filter((r) => r.score >= minScore)
		.map((r) => r.agentId);
	const blocked = results
		.filter((r) => r.score < minScore)
		.map((r) => r.agentId);
	const surcharged = results
		.filter((r) => r.repTier.multiplier > 1)
		.map((r) => ({
			agentId: r.agentId,
			tier: r.repTier.tier,
			multiplier: r.repTier.multiplier,
			costUsd: r.agentCost.toFixed(4),
		}));

	const response: Record<string, unknown> = {
		summary: {
			checked: agentIds.length,
			allowed: allowed.length,
			blocked: blocked.length,
			surchargedAgents: surcharged.length,
			minScore,
			...(contentScan && { contentScan: "clean" }),
		},
		allowed,
		blocked,
		...(surcharged.length > 0 && { surcharges: surcharged }),
		_meta: {
			latencyMs: Date.now() - t0,
			degradedInspect,
			cacheHits,
			cacheMisses: agentIds.length - cacheHits,
			hitRate: `${Math.round((cacheHits / agentIds.length) * 100)}%`,
			costUsd: `$${totalCostUsd.toFixed(4)}`,
			note:
				surcharged.length > 0
					? `${surcharged.length} agent(s) surcharged for bad reputation`
					: "All agents at standard rate",
		},
	};

	if (verbose) {
		response.scores = Object.fromEntries(
			results.map((r) => [
				r.agentId,
				{
					score: r.score,
					tier: r.repTier.tier,
					multiplier: r.repTier.multiplier,
					dimensions: r.dimensions,
				},
			]),
		);
	}

	return c.json(response);
});

// ─── Feedback (write) ─────────────────────────────────────────────────────────

app.post("/feedback", requireApiKey, consumeOp("write"), async (c) => {
	const body = await c.req.json().catch(() => null);
	if (!body) return errorResponse(c, 400, "Invalid JSON");
	const parsed = FeedbackSchema.safeParse(body);
	if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());

	const { callerId, source: idSource } = resolveCallerId(c);
	const selfAgentId = callerToAgentId(callerId);
	if (
		!c.get("isAdmin") &&
		parsed.data.agentId !== undefined &&
		parsed.data.agentId !== selfAgentId
	) {
		return errorResponse(
			c,
			403,
			"Tenants may only submit feedback for their own resolved agent identity",
			{ resolvedAgentId: selfAgentId },
		);
	}
	const agentId = parsed.data.agentId ?? selfAgentId;
	const idResolved = parsed.data.agentId === undefined;
	const reviewerWeight = await buildReviewerWeight(c);
	const weightedValue = clamp(
		Math.round(parsed.data.value * reviewerWeight.computedWeight),
		-100,
		100,
	);
	const economics = resolveEconomics(parsed.data.economics);
	const data = { ...parsed.data, agentId };
	const feedbackRecord = createFeedbackRecord({
		agentId,
		reviewerRef: makeReviewerRef(callerId),
		source: parsed.data.endpoint || "feedback",
		value: parsed.data.value,
		weightedValue,
		confidence: parsed.data.confidence,
		reason: parsed.data.comment,
		tag1: parsed.data.tag1,
		tag2: parsed.data.tag2,
		validationRef: parsed.data.validationRef,
		evidenceUri: parsed.data.feedbackURI || undefined,
		evidenceHash:
			parsed.data.feedbackHash === `0x${"00".repeat(32)}`
				? undefined
				: parsed.data.feedbackHash,
		reviewer: {
			reviewerAgentId: reviewerWeight.reviewerAgentId,
			reviewerQuality: reviewerWeight.reviewerQuality,
			historicalAccuracy: reviewerWeight.historicalAccuracy,
			stakeCents: reviewerWeight.stakeCents,
			tenantTrust: reviewerWeight.tenantTrust,
			authStrength: reviewerWeight.authStrength,
			computedWeight: reviewerWeight.computedWeight,
			rawValue: parsed.data.value,
			weightedValue,
		},
		economics,
		metadata: {
			idSource,
			endpoint: parsed.data.endpoint,
		},
	});

	// Feedback write is moved off the request path; return a pending txHash
	// immediately and let the queue worker persist it.
	let txHash: string;
	if (DEV_MODE) {
		txHash = await mockWrite(data.agentId, weightedValue);
		await cacheInvalidate(data.agentId);
		await addNetworkEvent(data.agentId, weightedValue);
	} else {
		// In production, we commit synchronously for data integrity (required for EVM)
		// then cache-invalidate and netCache updates happen immediately after.
		txHash = await writeFeedback(
			data.agentId,
			weightedValue,
			data.tag1,
			undefined,
			{
				feedbackId: feedbackRecord.feedbackId,
				rawValue: parsed.data.value,
				weightedValue,
				reviewerWeight: reviewerWeight.computedWeight,
				validationRef: parsed.data.validationRef,
				economics,
			},
		);
	}

	const isTrap = (TRAP_TAGS as readonly string[]).includes(data.tag1);
	return c.json({
		status: "success",
		txHash,
		agentId,
		agentIdSource: idResolved ? idSource : "explicit",
		trapFlagged: isTrap,
		weighting: {
			rawValue: parsed.data.value,
			weightedValue,
			reviewerWeight: reviewerWeight.computedWeight,
			requestSuppliedReviewerSignalsUsed: false,
		},
		feedbackRecord: stripReviewerSecrets(feedbackRecord),
		message: `Feedback recorded${isTrap ? " ⚠️  TRAP TAG" : ""} — cache invalidated`,
		_quota: c.get("quota"),
	});
});

app.get("/agents/:agentId/feedback", requireApiKey, (c) => {
	const agentId = parsePathAgentId(c.req.param("agentId"));
	if (agentId === null) return errorResponse(c, 400, "Invalid agentId");
	const limit = Math.max(1, Math.min(200, Number(c.req.query("limit") ?? 50)));
	return c.json({
		agentId,
		feedback: listFeedbackRecords(agentId, limit).map(stripReviewerSecrets),
	});
});

app.post("/validations", requireApiKey, async (c) => {
	const body = await c.req.json().catch(() => null);
	if (!body) return errorResponse(c, 400, "Invalid JSON");
	const parsed = ValidationSchema.safeParse(body);
	if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());

	const { callerId } = resolveCallerId(c);
	const resolvedAgentId = callerToAgentId(callerId);
	if (!c.get("isAdmin") && parsed.data.agentId !== resolvedAgentId)
		return errorResponse(
			c,
			403,
			"Tenants may only submit validation evidence for their own resolved identity",
			{ resolvedAgentId },
		);
	if (!c.get("isAdmin") && parsed.data.status !== "pending")
		return errorResponse(
			c,
			403,
			"Only an authorized verifier may finalize validation status; tenant submissions must remain pending",
		);
	const record = createValidationRecord({
		agentId: parsed.data.agentId,
		validatorType: parsed.data.validatorType,
		validatorId: parsed.data.validatorId,
		evidenceUri: parsed.data.evidenceUri,
		evidenceHash: parsed.data.evidenceHash,
		codeHash: parsed.data.codeHash,
		confidence: parsed.data.confidence,
		status: parsed.data.status,
		completedAt: parsed.data.completedAt,
		economics: resolveEconomics(parsed.data.economics),
		metadata: parsed.data.metadata,
	});

	return c.json({ status: "recorded", validation: record }, 201);
});

app.get("/agents/:agentId/validations", requireApiKey, (c) => {
	const agentId = parsePathAgentId(c.req.param("agentId"));
	if (agentId === null) return errorResponse(c, 400, "Invalid agentId");
	const limit = Math.max(1, Math.min(200, Number(c.req.query("limit") ?? 50)));
	return c.json({
		agentId,
		validations: listValidationRecords(agentId, limit),
	});
});

// ─── Reputation evidence and portable identity authority ───────────────────

app.get("/reputation/governance/model", requireApiKey, (c) =>
	c.json({
		...SECURITY_REPUTATION_MODEL_ARTIFACT,
		note: "This is a versioned deterministic evidence policy, not an AI prediction or autonomous credit decision.",
	}),
);

app.post("/reputation/providers", requireApiKey, async (c) => {
	if (c.get("isAdmin"))
		return errorResponse(c, 403, "Use an organization principal, not admin");
	const parsed = ReputationProviderSchema.safeParse(
		await c.req.json().catch(() => null),
	);
	if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());
	const user = requireUserFromContext(c);
	try {
		const provider = await submitReputationProvider({
			...parsed.data,
			actorRef: `user:${user.id}`,
		});
		return c.json(
			{
				provider,
				nextStep:
					"A different authenticated security_officer must approve this provider before it can attest identity or behavior.",
			},
			201,
		);
	} catch (error) {
		return errorResponse(c, 403, getErrorMessage(error));
	}
});

app.post(
	"/reputation/providers/:providerId/approve",
	requireApiKey,
	async (c) => {
		if (c.get("isAdmin"))
			return errorResponse(c, 403, "Use an organization principal, not admin");
		const body = await c.req.json().catch(() => null);
		const organizationId =
			typeof body?.organizationId === "string"
				? body.organizationId.trim()
				: "";
		if (!organizationId)
			return errorResponse(c, 422, "organizationId is required");
		const user = requireUserFromContext(c);
		try {
			return c.json({
				provider: await approveReputationProvider({
					organizationId,
					providerId: c.req.param("providerId"),
					actorRef: `user:${user.id}`,
				}),
			});
		} catch (error) {
			return errorResponse(c, 403, getErrorMessage(error));
		}
	},
);

app.post(
	"/reputation/providers/:providerId/revoke",
	requireApiKey,
	async (c) => {
		if (c.get("isAdmin"))
			return errorResponse(c, 403, "Use an organization principal, not admin");
		const parsed = z
			.object({
				organizationId: z.string().trim().min(3).max(160),
				reason: z.string().trim().min(8).max(1_000),
			})
			.safeParse(await c.req.json().catch(() => null));
		if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());
		const user = requireUserFromContext(c);
		try {
			return c.json(
				await revokeReputationProvider({
					...parsed.data,
					providerId: c.req.param("providerId"),
					actorRef: `user:${user.id}`,
				}),
			);
		} catch (error) {
			return errorResponse(c, 403, getErrorMessage(error));
		}
	},
);

app.post("/reputation/identity-bindings/payload", requireApiKey, async (c) => {
	const parsed = PortableIdentityBindingSchema.omit({
		providerSignature: true,
	}).safeParse(await c.req.json().catch(() => null));
	if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());
	const denied = await requireCustodyOrganizationAccess(
		c,
		parsed.data.organizationId,
	);
	if (denied) return denied;
	try {
		const payload = canonicalIdentityBindingPayload(parsed.data);
		return c.json({
			payload,
			payloadHash: createHash("sha256").update(payload).digest("hex"),
			note: "The active identity provider signs these exact UTF-8 bytes with its registered Ed25519 key.",
		});
	} catch (error) {
		return errorResponse(c, 422, getErrorMessage(error));
	}
});

app.post("/reputation/identity-bindings", requireApiKey, async (c) => {
	if (c.get("isAdmin"))
		return errorResponse(c, 403, "Use an organization principal, not admin");
	const parsed = PortableIdentityBindingSchema.required({
		providerSignature: true,
	}).safeParse(await c.req.json().catch(() => null));
	if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());
	const user = requireUserFromContext(c);
	try {
		return c.json(
			{
				binding: await submitPortableIdentityBinding({
					...parsed.data,
					actorRef: `user:${user.id}`,
				}),
				nextStep:
					"A different security_officer must approve the provider-signed mapping.",
			},
			201,
		);
	} catch (error) {
		return errorResponse(c, 403, getErrorMessage(error));
	}
});

app.post(
	"/reputation/identity-bindings/:bindingId/approve",
	requireApiKey,
	async (c) => {
		if (c.get("isAdmin"))
			return errorResponse(c, 403, "Use an organization principal, not admin");
		const body = await c.req.json().catch(() => null);
		const organizationId =
			typeof body?.organizationId === "string"
				? body.organizationId.trim()
				: "";
		if (!organizationId)
			return errorResponse(c, 422, "organizationId is required");
		const user = requireUserFromContext(c);
		try {
			return c.json({
				binding: await approvePortableIdentityBinding({
					organizationId,
					bindingId: c.req.param("bindingId"),
					actorRef: `user:${user.id}`,
				}),
			});
		} catch (error) {
			return errorResponse(c, 403, getErrorMessage(error));
		}
	},
);

app.post("/reputation/identity/resolve", requireApiKey, async (c) => {
	const parsed = z
		.object({
			namespace: z.enum(PORTABLE_IDENTITY_NAMESPACES),
			identifier: z.string().trim().min(1).max(512),
		})
		.safeParse(await c.req.json().catch(() => null));
	if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());
	try {
		const binding = await resolvePortableIdentity(parsed.data);
		if (!binding) return errorResponse(c, 404, "Verified identity not found");
		return c.json({
			canonicalAgentId: binding.canonicalAgentId,
			namespace: binding.namespace,
			providerTrustTier: binding.providerTrustTier,
			bindingStatus: binding.status,
			expiresAt: binding.expiresAt,
			reputation: `${BASE_URL}/agents/${binding.canonicalAgentId}/reputation`,
		});
	} catch (error) {
		return errorResponse(c, 422, getErrorMessage(error));
	}
});

app.post(
	"/reputation/identity/request-proof/payload",
	requireApiKey,
	async (c) => {
		const parsed = PortableIdentityRequestSchema.omit({
			providerSignature: true,
		}).safeParse(await c.req.json().catch(() => null));
		if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());
		const denied = await requireCustodyOrganizationAccess(
			c,
			parsed.data.organizationId,
		);
		if (denied) return denied;
		try {
			const payload = canonicalPortableIdentityRequestPayload(parsed.data);
			return c.json({
				payload,
				payloadHash: createHash("sha256").update(payload).digest("hex"),
				note: "The active identity provider signs these exact UTF-8 bytes. The signed assertion is valid for five minutes and its nonce may be used only once.",
			});
		} catch (error) {
			return errorResponse(c, 422, getErrorMessage(error));
		}
	},
);

app.post(
	"/reputation/identity/request-proof/verify",
	requireApiKey,
	async (c) => {
		const parsed = PortableIdentityRequestSchema.required({
			providerSignature: true,
		}).safeParse(await c.req.json().catch(() => null));
		if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());
		const denied = await requireCustodyOrganizationAccess(
			c,
			parsed.data.organizationId,
		);
		if (denied) return denied;
		try {
			return c.json({
				identity: await verifyPortableIdentityRequest({
					...parsed.data,
					expectedOrganizationId: parsed.data.organizationId,
				}),
			});
		} catch (error) {
			return errorResponse(c, 401, getErrorMessage(error));
		}
	},
);

app.get(
	"/reputation/agents/:agentId/identity-bindings",
	requireApiKey,
	async (c) => {
		const canonicalAgentId = parsePathAgentId(c.req.param("agentId"));
		if (canonicalAgentId === null)
			return errorResponse(c, 422, "Invalid canonical agentId");
		const organizationId = c.req.query("organizationId")?.trim();
		if (!organizationId)
			return errorResponse(c, 422, "organizationId is required");
		const denied = await requireCustodyOrganizationAccess(c, organizationId);
		if (denied) return denied;
		return c.json({
			bindings: await listPortableIdentityBindings({
				organizationId,
				canonicalAgentId,
			}),
		});
	},
);

app.post("/reputation/provider-evidence/payload", requireApiKey, async (c) => {
	const parsed = ProviderReputationEvidenceSchema.omit({
		providerSignature: true,
	}).safeParse(await c.req.json().catch(() => null));
	if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());
	const denied = await requireCustodyOrganizationAccess(
		c,
		parsed.data.organizationId,
	);
	if (denied) return denied;
	try {
		const payload = canonicalProviderEvidencePayload(parsed.data);
		return c.json({
			payload,
			payloadHash: createHash("sha256").update(payload).digest("hex"),
			note: "The active behavior-attestation provider signs these exact UTF-8 bytes.",
		});
	} catch (error) {
		return errorResponse(c, 422, getErrorMessage(error));
	}
});

app.post("/reputation/provider-evidence", requireApiKey, async (c) => {
	if (c.get("isAdmin"))
		return errorResponse(c, 403, "Use an organization principal, not admin");
	const parsed = ProviderReputationEvidenceSchema.required({
		providerSignature: true,
	}).safeParse(await c.req.json().catch(() => null));
	if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());
	const user = requireUserFromContext(c);
	try {
		return c.json(
			{
				evidence: await recordSignedProviderEvidence({
					...parsed.data,
					actorRef: `user:${user.id}`,
				}),
			},
			201,
		);
	} catch (error) {
		return errorResponse(c, 403, getErrorMessage(error));
	}
});

app.get(
	"/reputation/agents/:agentId/provider-evidence",
	requireApiKey,
	async (c) => {
		const canonicalAgentId = parsePathAgentId(c.req.param("agentId"));
		if (canonicalAgentId === null)
			return errorResponse(c, 422, "Invalid canonical agentId");
		const organizationId = c.req.query("organizationId")?.trim();
		if (!organizationId)
			return errorResponse(c, 422, "organizationId is required");
		const denied = await requireCustodyOrganizationAccess(c, organizationId);
		if (denied) return denied;
		return c.json({
			evidence: await listProviderEvidence({
				organizationId,
				canonicalAgentId,
			}),
		});
	},
);

// ─── Agent credit decision support ──────────────────────────────────────────

app.post("/credit/events", requireApiKey, async (c) => {
	const body = await c.req.json().catch(() => null);
	if (!body) return errorResponse(c, 400, "Invalid JSON");
	const parsed = CreditEventSchema.safeParse(body);
	if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());

	const { callerId } = resolveCallerId(c);
	const selfAgentId = callerToAgentId(callerId);
	if (
		!c.get("isAdmin") &&
		parsed.data.agentId !== undefined &&
		parsed.data.agentId !== selfAgentId
	) {
		return errorResponse(
			c,
			403,
			"Tenants may only submit credit events for their own resolved agent identity",
			{ resolvedAgentId: selfAgentId },
		);
	}
	if (!c.get("isAdmin") && parsed.data.verified) {
		return errorResponse(
			c,
			403,
			"Only an authorized verifier may mark a credit event as verified",
		);
	}

	if (
		parsed.data.occurredAt &&
		Date.parse(parsed.data.occurredAt) > Date.now() + 5 * 60 * 1000
	) {
		return errorResponse(c, 422, "occurredAt cannot be in the future");
	}
	const agentId = parsed.data.agentId ?? selfAgentId;
	try {
		const result = await recordCreditEvent({
			idempotencyKey: parsed.data.idempotencyKey,
			agentId,
			reporterRef: makeReviewerRef(
				c.get("isAdmin") ? "sentinel:admin-verifier" : callerId,
			),
			type: parsed.data.type,
			amountCents: parsed.data.amountCents,
			currency: parsed.data.currency,
			facilityId: parsed.data.facilityId,
			counterpartyRef: parsed.data.counterpartyRef,
			occurredAt: parsed.data.occurredAt,
			verification: {
				status: parsed.data.verified ? "verified" : "pending",
				source: parsed.data.verificationSource,
				validatorRef: parsed.data.validatorRef,
				evidenceHash: parsed.data.evidenceHash,
				evidenceUri: parsed.data.evidenceUri,
			},
			metadata: parsed.data.metadata,
		});
		return c.json(
			{
				status: result.created ? "recorded" : "duplicate",
				event: result.event,
				scoreImpact:
					result.event.verification.status === "verified"
						? "included"
						: "pending-verification",
			},
			result.created ? 201 : 200,
		);
	} catch (error) {
		if (error instanceof CreditEventConflictError) {
			return errorResponse(c, 409, error.message);
		}
		throw error;
	}
});

app.post("/credit/events/:eventId/verification", requireApiKey, async (c) => {
	if (!c.get("isAdmin")) {
		return errorResponse(
			c,
			403,
			"Only an authorized verifier may finalize a credit event",
		);
	}
	const eventId = c.req.param("eventId").trim();
	if (!/^ce_[0-9a-f-]{36}$/i.test(eventId)) {
		return errorResponse(c, 400, "Invalid credit eventId");
	}
	const body = await c.req.json().catch(() => null);
	if (!body) return errorResponse(c, 400, "Invalid JSON");
	const parsed = CreditVerificationSchema.safeParse(body);
	if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());

	try {
		const result = await setCreditEventVerification(eventId, {
			status: parsed.data.status,
			source: parsed.data.verificationSource,
			validatorRef: parsed.data.validatorRef,
			evidenceHash: parsed.data.evidenceHash,
			evidenceUri: parsed.data.evidenceUri,
		});
		if (!result) return errorResponse(c, 404, "Credit event not found");
		return c.json({
			status: result.changed ? "updated" : "unchanged",
			event: result.event,
			scoreImpact:
				result.event.verification.status === "verified"
					? "included"
					: "excluded",
		});
	} catch (error) {
		if (error instanceof CreditEventStateError) {
			return errorResponse(c, 409, error.message);
		}
		throw error;
	}
});

app.get("/agents/:agentId/credit/events", requireApiKey, (c) => {
	const agentId = parsePathAgentId(c.req.param("agentId"));
	if (agentId === null) return errorResponse(c, 400, "Invalid agentId");
	const { callerId } = resolveCallerId(c);
	const selfAgentId = callerToAgentId(callerId);
	if (!c.get("isAdmin") && agentId !== selfAgentId) {
		return errorResponse(c, 403, "Credit history is private to its subject", {
			resolvedAgentId: selfAgentId,
		});
	}
	const limit = Math.max(1, Math.min(200, Number(c.req.query("limit") ?? 50)));
	return c.json({ agentId, events: listCreditEvents(agentId, limit) });
});

app.get("/agents/:agentId/credit/profile", requireApiKey, (c) => {
	const agentId = parsePathAgentId(c.req.param("agentId"));
	if (agentId === null) return errorResponse(c, 400, "Invalid agentId");
	const { callerId } = resolveCallerId(c);
	const selfAgentId = callerToAgentId(callerId);
	if (!c.get("isAdmin") && agentId !== selfAgentId) {
		return errorResponse(c, 403, "Credit profile is private to its subject", {
			resolvedAgentId: selfAgentId,
		});
	}
	return c.json(getCreditProfile(agentId));
});

app.post("/credit/decisions", requireApiKey, async (c) => {
	const body = await c.req.json().catch(() => null);
	if (!body) return errorResponse(c, 400, "Invalid JSON");
	const parsed = CreditDecisionSchema.safeParse(body);
	if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());

	const { callerId } = resolveCallerId(c);
	const selfAgentId = callerToAgentId(callerId);
	if (
		!c.get("isAdmin") &&
		parsed.data.agentId !== undefined &&
		parsed.data.agentId !== selfAgentId
	) {
		return errorResponse(
			c,
			403,
			"Tenants may only request decisions for their own credit profile",
			{ resolvedAgentId: selfAgentId },
		);
	}
	const agentId = parsed.data.agentId ?? selfAgentId;
	const profile = getCreditProfile(agentId);

	// Rules-based underwriting only. Behavioral reputation remains a capped,
	// static advisory signal; learned policies may recommend alternatives only
	// in the separately governed custody shadow workflow.
	const { combinedScore, feedbackCount } = await resolveScore(agentId, "", "");
	const decision = makeCreditDecision(
		profile,
		{
			requestedPrincipalCents: parsed.data.requestedPrincipalCents,
			durationDays: parsed.data.durationDays,
			collateralValueCents: parsed.data.collateralValueCents,
		},
		new Date(),
		{
			reputation: { combinedScore, feedbackCount },
		},
	);
	return c.json({ ...decision, optimizationMode: "rules_with_shadow_only" });
});

app.get("/credit/learning", requireApiKey, async (c) => {
	const { callerId } = resolveCallerId(c);
	const requested = c.req.query("clientId");
	if (requested && requested !== callerId && !c.get("isAdmin")) {
		return errorResponse(
			c,
			403,
			"Tenants may only inspect their own credit learning state",
		);
	}
	return c.json({
		clientId: requested ?? callerId,
		advisoryOnly: true,
		retired: true,
		optimizationMode: "rules_with_shadow_only",
		fundingAuthority: "none",
		note: "Legacy per-event credit-bandit state is retired and is not used for underwriting, terms, or funding.",
	});
});

app.post("/credit/learning/backfill", requireApiKey, async (c) => {
	if (!c.get("isAdmin")) {
		return errorResponse(
			c,
			403,
			"Only an administrator may backfill the network credit baseline",
		);
	}
	return errorResponse(
		c,
		409,
		"Legacy credit-bandit backfill is retired; only terminal facility outcomes may enter the governed shadow evaluation log.",
	);
});

// ─── Custody-first credit pilot ─────────────────────────────────────────────

function custodyPrincipalId(c: Context<HonoEnv>): string | null {
	const user = c.get("user");
	if (user) return `user:${user.id}`;
	if (c.get("isAdmin")) return "system:admin";
	return null;
}

async function custodyPilotOnly(c: Context<HonoEnv>): Promise<Response | null> {
	const principalId = custodyPrincipalId(c);
	return principalId &&
		(c.get("isAdmin") || (await activeCustodyMembership(principalId)))
		? null
		: errorResponse(
				c,
				403,
				"Custody-first credit requires an active organization membership",
			);
}

async function requireCustodyRequestRole(
	c: Context<HonoEnv>,
	organizationId: string,
	role: CustodyAuthorityRole,
): Promise<Response | null> {
	const principalId = custodyPrincipalId(c);
	if (!principalId)
		return errorResponse(c, 401, "Authenticated custody principal required");
	if (c.get("isAdmin") && process.env.CUSTODY_ALLOW_ADMIN_OPERATIONS === "true")
		return null;
	try {
		await requireCustodyAuthority(principalId, organizationId, role);
		return null;
	} catch (error) {
		return errorResponse(
			c,
			403,
			error instanceof Error ? error.message : "Custody role denied",
		);
	}
}

async function requireCustodyOrganizationAccess(
	c: Context<HonoEnv>,
	organizationId: string,
): Promise<Response | null> {
	const principalId = custodyPrincipalId(c);
	if (!principalId)
		return errorResponse(c, 401, "Authenticated custody principal required");
	if (c.get("isAdmin") && process.env.CUSTODY_ALLOW_ADMIN_OPERATIONS === "true")
		return null;
	if (!(await activeCustodyMembership(principalId, organizationId)))
		return errorResponse(c, 403, "Organization membership access denied");
	return null;
}

async function custodyOrganizationQuery(
	c: Context<HonoEnv>,
): Promise<{ organizationId: string } | { error: Response }> {
	const organizationId = c.req.query("organizationId")?.trim();
	if (!organizationId)
		return {
			error: errorResponse(
				c,
				422,
				"organizationId query parameter is required",
			),
		};
	const denied = await requireCustodyOrganizationAccess(c, organizationId);
	return denied ? { error: denied } : { organizationId };
}

function custodyFailure(c: Context<HonoEnv>, error: unknown): Response {
	if (error instanceof PassportGateError) {
		return errorResponse(c, 422, error.message, {
			eligibility: error.decision,
		});
	}
	if (error instanceof PassportConflictError)
		return errorResponse(c, 409, error.message);
	if (error instanceof ComplianceCaseConflictError)
		return errorResponse(c, 409, error.message);
	if (error instanceof CustodyAuthorityError)
		return errorResponse(c, 403, error.message);
	if (error instanceof GovernanceConflictError)
		return errorResponse(c, 409, error.message);
	if (error instanceof CustodyPolicyConflictError)
		return errorResponse(c, 409, error.message);
	if (error instanceof CreditShadowConflictError)
		return errorResponse(c, 409, error.message);
	throw error;
}

function custodyPilotFundingEnabled(): boolean {
	return (
		process.env.CUSTODY_PILOT_FUNDING_ENABLED === "true" &&
		process.env.CUSTODY_SIMULATION_MODE === "true"
	);
}

function requiredLaunchEvidenceFor(
	jurisdiction: string,
): LaunchEvidenceKind[] | null {
	const laneLegalOpinion =
		jurisdiction === "DE"
			? ("german_art_legal_opinion" as const)
			: jurisdiction === "US-FL"
				? ("florida_vehicle_legal_opinion" as const)
				: null;
	if (!laneLegalOpinion) return null;
	return [
		laneLegalOpinion,
		"custodian_entitlement_acknowledgement",
		"application_security_audit",
		"smart_contract_audit",
		"operational_controls_audit",
		"penetration_test",
		"backup_restore_drill",
		"default_delivery_rehearsal",
		...PRIVACY_LAUNCH_EVIDENCE_KINDS,
	];
}

app.use("/custody/*", async (c, next) => {
	if (
		process.env.CUSTODY_LIVE_MODE === "true" &&
		!["GET", "HEAD", "OPTIONS"].includes(c.req.method)
	)
		return errorResponse(
			c,
			503,
			"Live custody mutations are fail-closed until every authoritative command is PostgreSQL-transactional, outbox-backed, and independently audited.",
		);
	await next();
});

app.post("/custody/authority/organizations", requireApiKey, async (c) => {
	const parsed = CustodyOrganizationSchema.safeParse(
		await c.req.json().catch(() => null),
	);
	if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());
	const principalId = custodyPrincipalId(c);
	if (!principalId)
		return errorResponse(c, 401, "Authenticated organization owner required");
	try {
		return c.json(
			{
				membership: await grantCustodyMembership({
					organizationId: parsed.data.organizationId,
					principalId,
					roles: parsed.data.roles ?? ["organization_admin"],
					grantedByPrincipalId: principalId,
					bootstrap: true,
				}),
			},
			201,
		);
	} catch (error) {
		return custodyFailure(c, error);
	}
});

app.get("/custody/authority/memberships", requireApiKey, async (c) => {
	const denied = await custodyPilotOnly(c);
	if (denied) return denied;
	const organizationId = c.req.query("organizationId");
	if (!organizationId)
		return errorResponse(c, 422, "organizationId query parameter is required");
	if (!c.get("isAdmin")) {
		const principalId = custodyPrincipalId(c);
		if (
			!principalId ||
			!organizationId ||
			!(await activeCustodyMembership(principalId, organizationId))
		)
			return errorResponse(c, 403, "Organization membership access denied");
	}
	const principalId = custodyPrincipalId(c);
	if (!principalId)
		return errorResponse(c, 401, "Authenticated custody principal required");
	return c.json({
		memberships: await listCustodyMemberships(
			organizationId,
			c.get("isAdmin") ? "system:admin" : principalId,
		),
	});
});

app.post("/custody/authority/memberships", requireApiKey, async (c) => {
	const parsed = CustodyMembershipSchema.safeParse(
		await c.req.json().catch(() => null),
	);
	if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());
	const grantedByPrincipalId = custodyPrincipalId(c);
	if (!grantedByPrincipalId)
		return errorResponse(c, 401, "Authenticated grantor required");
	if (!c.get("isAdmin")) {
		const denied = await requireCustodyRequestRole(
			c,
			parsed.data.organizationId,
			"organization_admin",
		);
		if (denied) return denied;
	}
	try {
		return c.json(
			{
				membership: await grantCustodyMembership({
					...parsed.data,
					grantedByPrincipalId,
					bootstrap: false,
				}),
			},
			201,
		);
	} catch (error) {
		return custodyFailure(c, error);
	}
});

app.patch(
	"/custody/authority/memberships/:membershipId",
	requireApiKey,
	async (c) => {
		const parsed = CustodyMembershipUpdateSchema.safeParse(
			await c.req.json().catch(() => null),
		);
		if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());
		const changedByPrincipalId = custodyPrincipalId(c);
		if (!changedByPrincipalId)
			return errorResponse(c, 401, "Authenticated organization admin required");
		if (!c.get("isAdmin")) {
			const denied = await requireCustodyRequestRole(
				c,
				parsed.data.organizationId,
				"organization_admin",
			);
			if (denied) return denied;
		}
		try {
			return c.json({
				membership: await updateCustodyMembership({
					organizationId: parsed.data.organizationId,
					membershipId: c.req.param("membershipId"),
					roles: parsed.data.roles,
					status: parsed.data.status,
					changedByPrincipalId,
				}),
			});
		} catch (error) {
			return custodyFailure(c, error);
		}
	},
);

app.get("/custody/workspace", requireApiKey, async (c) => {
	const denied = await custodyPilotOnly(c);
	if (denied) return denied;
	const scope = await custodyOrganizationQuery(c);
	if ("error" in scope) return scope.error;
	return c.json(await getCustodyWorkspaceSnapshot(scope.organizationId));
});

app.get("/custody/workspace/reports/:kind", requireApiKey, async (c) => {
	const denied = await custodyPilotOnly(c);
	if (denied) return denied;
	const parsed = WorkspaceReportKindSchema.safeParse(c.req.param("kind"));
	if (!parsed.success)
		return errorResponse(c, 400, "Unknown custody report kind");
	const scope = await custodyOrganizationQuery(c);
	if ("error" in scope) return scope.error;
	c.header("content-type", "text/csv; charset=utf-8");
	c.header(
		"content-disposition",
		`attachment; filename="custody-${parsed.data}-${new Date().toISOString().slice(0, 10)}.csv"`,
	);
	return c.body(
		await renderCustodyWorkspaceReport(parsed.data, scope.organizationId),
	);
});

app.get("/custody/providers", requireApiKey, async (c) => {
	const denied = await custodyPilotOnly(c);
	if (denied) return denied;
	const scope = await custodyOrganizationQuery(c);
	if ("error" in scope) return scope.error;
	return c.json({ providers: listProviders(scope.organizationId) });
});

app.post("/custody/providers", requireApiKey, async (c) => {
	const denied = await custodyPilotOnly(c);
	if (denied) return denied;
	const body = await c.req.json().catch(() => null);
	const parsed = ProviderSchema.safeParse(body);
	if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());
	const roleDenied = await requireCustodyRequestRole(
		c,
		parsed.data.organizationId,
		"provider_admin",
	);
	if (roleDenied) return roleDenied;
	try {
		return c.json({ provider: await registerProvider(parsed.data) }, 201);
	} catch (error) {
		return custodyFailure(c, error);
	}
});

app.post("/custody/assets", requireApiKey, async (c) => {
	const denied = await custodyPilotOnly(c);
	if (denied) return denied;
	const body = await c.req.json().catch(() => null);
	const parsed = AssetPassportSchema.safeParse(body);
	if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());
	const roleDenied = await requireCustodyRequestRole(
		c,
		parsed.data.organizationId,
		"asset_operator",
	);
	if (roleDenied) return roleDenied;
	try {
		const asset = await createAssetPassport({
			...parsed.data,
			createdBy: custodyPrincipalId(c) as string,
		});
		return c.json(
			{ asset, state: "DRAFT", policyVersion: ASSET_PASSPORT_POLICY_VERSION },
			201,
		);
	} catch (error) {
		return custodyFailure(c, error);
	}
});

app.get("/custody/assets/:assetId", requireApiKey, async (c) => {
	const denied = await custodyPilotOnly(c);
	if (denied) return denied;
	const passport = getAssetPassport(c.req.param("assetId"));
	if (!passport) return errorResponse(c, 404, "Asset passport not found");
	const accessDenied = await requireCustodyOrganizationAccess(
		c,
		passport.asset.organizationId,
	);
	return accessDenied ?? c.json(passport);
});

app.get("/custody/assets/:assetId/history", requireApiKey, async (c) => {
	const denied = await custodyPilotOnly(c);
	if (denied) return denied;
	const assetId = c.req.param("assetId");
	const passport = getAssetPassport(assetId);
	if (!passport) return errorResponse(c, 404, "Asset passport not found");
	const accessDenied = await requireCustodyOrganizationAccess(
		c,
		passport.asset.organizationId,
	);
	if (accessDenied) return accessDenied;
	return c.json({
		assetId,
		authorityHierarchy: AUTHORITY_HIERARCHY,
		events: getPassportHistory(assetId),
	});
});

app.post("/custody/assets/:assetId/attestations", requireApiKey, async (c) => {
	const denied = await custodyPilotOnly(c);
	if (denied) return denied;
	const body = await c.req.json().catch(() => null);
	const parsed = AttestationSchema.safeParse(body);
	if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());
	const passport = getAssetPassport(c.req.param("assetId"));
	if (!passport) return errorResponse(c, 404, "Asset passport not found");
	const roleDenied = await requireCustodyRequestRole(
		c,
		passport.asset.organizationId,
		"asset_operator",
	);
	if (roleDenied) return roleDenied;
	try {
		return c.json(
			{
				attestation: await recordAttestation(
					c.req.param("assetId"),
					parsed.data,
				),
			},
			201,
		);
	} catch (error) {
		return custodyFailure(c, error);
	}
});

app.post(
	"/custody/attestations/:attestationId/revoke",
	requireApiKey,
	async (c) => {
		const denied = await custodyPilotOnly(c);
		if (denied) return denied;
		const body = await c.req.json().catch(() => null);
		const parsed = RevocationSchema.safeParse(body);
		if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());
		const passport = listAssetPassports().find((candidate) =>
			candidate.attestations.some(
				(attestation) =>
					attestation.attestationId === c.req.param("attestationId"),
			),
		);
		if (!passport) return errorResponse(c, 404, "Attestation not found");
		const revokeDenied = await requireCustodyRequestRole(
			c,
			passport.asset.organizationId,
			"asset_operator",
		);
		if (revokeDenied) return revokeDenied;
		try {
			return c.json({
				revocation: await revokeAttestation(
					c.req.param("attestationId"),
					parsed.data.reason,
					custodyPrincipalId(c) as string,
				),
			});
		} catch (error) {
			return custodyFailure(c, error);
		}
	},
);

app.post("/custody/assets/:assetId/entitlement", requireApiKey, async (c) => {
	const denied = await custodyPilotOnly(c);
	if (denied) return denied;
	const body = await c.req.json().catch(() => null);
	const parsed = EntitlementSchema.safeParse(body);
	if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());
	const entitlementPassport = getAssetPassport(c.req.param("assetId"));
	if (!entitlementPassport)
		return errorResponse(c, 404, "Asset passport not found");
	const entitlementDenied = await requireCustodyRequestRole(
		c,
		entitlementPassport.asset.organizationId,
		"asset_operator",
	);
	if (entitlementDenied) return entitlementDenied;
	try {
		return c.json(
			{ binding: await bindEntitlement(c.req.param("assetId"), parsed.data) },
			201,
		);
	} catch (error) {
		return custodyFailure(c, error);
	}
});

app.post("/custody/assets/:assetId/tokenization", requireApiKey, async (c) => {
	const denied = await custodyPilotOnly(c);
	if (denied) return denied;
	const body = await c.req.json().catch(() => null);
	const parsed = TokenizationSchema.safeParse(body);
	if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());
	const tokenPassport = getAssetPassport(c.req.param("assetId"));
	if (!tokenPassport) return errorResponse(c, 404, "Asset passport not found");
	const tokenDenied = await requireCustodyRequestRole(
		c,
		tokenPassport.asset.organizationId,
		"asset_operator",
	);
	if (tokenDenied) return tokenDenied;
	try {
		return c.json({
			binding: await updateEntitlementToken(
				c.req.param("assetId"),
				parsed.data,
			),
		});
	} catch (error) {
		return custodyFailure(c, error);
	}
});

app.post("/custody/assets/:assetId/transitions", requireApiKey, async (c) => {
	const denied = await custodyPilotOnly(c);
	if (denied) return denied;
	const body = await c.req.json().catch(() => null);
	const parsed = TransitionSchema.safeParse(body);
	if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());
	const transitionPassport = getAssetPassport(c.req.param("assetId"));
	if (!transitionPassport)
		return errorResponse(c, 404, "Asset passport not found");
	const transitionDenied = await requireCustodyRequestRole(
		c,
		transitionPassport.asset.organizationId,
		"asset_operator",
	);
	if (transitionDenied) return transitionDenied;
	try {
		return c.json(
			{
				event: await transitionAsset(
					c.req.param("assetId"),
					parsed.data.toState,
					{
						actorRef: custodyPrincipalId(c) as string,
						reason: parsed.data.reason,
						evidenceRefs: parsed.data.evidenceRefs,
					},
				),
			},
			201,
		);
	} catch (error) {
		return custodyFailure(c, error);
	}
});

app.get("/custody/governance/proposals", requireApiKey, async (c) => {
	const denied = await custodyPilotOnly(c);
	if (denied) return denied;
	const scope = await custodyOrganizationQuery(c);
	if ("error" in scope) return scope.error;
	return c.json({ proposals: listCreditProposals(scope.organizationId) });
});

app.get("/custody/policies", requireApiKey, async (c) => {
	const denied = await custodyPilotOnly(c);
	if (denied) return denied;
	const scope = await custodyOrganizationQuery(c);
	if ("error" in scope) return scope.error;
	return c.json({ policies: listCustodyPolicies(scope.organizationId) });
});

app.post("/custody/policies", requireApiKey, async (c) => {
	const denied = await custodyPilotOnly(c);
	if (denied) return denied;
	const body = await c.req.json().catch(() => null);
	const parsed = CustodyPolicySchema.safeParse(body);
	if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());
	const policyDenied = await requireCustodyRequestRole(
		c,
		parsed.data.organizationId,
		"policy_approver",
	);
	if (policyDenied) return policyDenied;
	try {
		return c.json(
			{
				policy: await createCustodyPolicyDraft({
					...parsed.data,
					createdBy: custodyPrincipalId(c) as string,
				}),
			},
			201,
		);
	} catch (error) {
		return custodyFailure(c, error);
	}
});

app.post("/custody/policies/:policyId/approve", requireApiKey, async (c) => {
	const denied = await custodyPilotOnly(c);
	if (denied) return denied;
	const policy = listCustodyPolicies().find(
		(candidate) => candidate.policyId === c.req.param("policyId"),
	);
	if (!policy) return errorResponse(c, 404, "Policy not found");
	const roleDenied = await requireCustodyRequestRole(
		c,
		policy.organizationId,
		"policy_approver",
	);
	if (roleDenied) return roleDenied;
	try {
		return c.json({
			policy: await approveCustodyPolicy(
				policy.policyId,
				custodyPrincipalId(c) as string,
			),
		});
	} catch (error) {
		return custodyFailure(c, error);
	}
});

app.get("/custody/shadow", requireApiKey, async (c) => {
	const denied = await custodyPilotOnly(c);
	if (denied) return denied;
	const scope = await custodyOrganizationQuery(c);
	if ("error" in scope) return scope.error;
	return c.json(getCreditShadowDashboard(scope.organizationId));
});

app.get("/custody/shadow/evaluation", requireApiKey, async (c) => {
	const denied = await custodyPilotOnly(c);
	if (denied) return denied;
	const scope = await custodyOrganizationQuery(c);
	if ("error" in scope) return scope.error;
	return c.json(evaluateShadowPolicy(scope.organizationId));
});

app.get("/custody/shadow/ope", requireApiKey, async (c) => {
	const denied = await custodyPilotOnly(c);
	if (denied) return denied;
	const trainFraction = Number(c.req.query("trainFraction") ?? 0.7);
	const scope = await custodyOrganizationQuery(c);
	if ("error" in scope) return scope.error;
	return c.json(
		evaluateLinUcbOnShadowLog(
			Number.isFinite(trainFraction)
				? { trainFraction, organizationId: scope.organizationId }
				: { organizationId: scope.organizationId },
		),
	);
});

app.get("/custody/shadow/contexts", requireApiKey, async (c) => {
	const denied = await custodyPilotOnly(c);
	if (denied) return denied;
	const limit = Number(c.req.query("limit") ?? 100);
	const scope = await custodyOrganizationQuery(c);
	if ("error" in scope) return scope.error;
	return c.json({
		contexts: listShadowContexts(limit, scope.organizationId),
	});
});

app.get("/custody/shadow/fairness", requireApiKey, async (c) => {
	const denied = await custodyPilotOnly(c);
	if (denied) return denied;
	const scope = await custodyOrganizationQuery(c);
	if ("error" in scope) return scope.error;
	return c.json(getShadowFairnessReport(30, scope.organizationId));
});

app.get("/custody/shadow/models", requireApiKey, async (c) => {
	const denied = await custodyPilotOnly(c);
	if (denied) return denied;
	const scope = await custodyOrganizationQuery(c);
	if ("error" in scope) return scope.error;
	return c.json({ models: listShadowModels(scope.organizationId) });
});

app.post("/custody/shadow/models", requireApiKey, async (c) => {
	const denied = await custodyPilotOnly(c);
	if (denied) return denied;
	const parsed = ShadowModelSchema.safeParse(
		await c.req.json().catch(() => null),
	);
	if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());
	const modelCreatorDenied = await requireCustodyRequestRole(
		c,
		parsed.data.organizationId,
		"model_creator",
	);
	if (modelCreatorDenied) return modelCreatorDenied;
	try {
		return c.json(
			{
				model: await registerShadowModel({
					...parsed.data,
					createdBy: custodyPrincipalId(c) as string,
				}),
			},
			201,
		);
	} catch (error) {
		return custodyFailure(c, error);
	}
});

app.post(
	"/custody/shadow/models/:modelId/:action",
	requireApiKey,
	async (c) => {
		const denied = await custodyPilotOnly(c);
		if (denied) return denied;
		const action = c.req.param("action");
		if (action !== "approve" && action !== "promote")
			return errorResponse(c, 400, "action must be approve or promote");
		const parsed = ShadowModelActionSchema.safeParse(
			await c.req.json().catch(() => null),
		);
		if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());
		const existingModel = listShadowModels().find(
			(model) => model.modelId === c.req.param("modelId"),
		);
		if (!existingModel) return errorResponse(c, 404, "Shadow model not found");
		const modelRoleDenied = await requireCustodyRequestRole(
			c,
			existingModel.organizationId,
			action === "approve" ? "model_approver" : "model_promoter",
		);
		if (modelRoleDenied) return modelRoleDenied;
		try {
			const model =
				action === "approve"
					? await approveShadowModel(
							c.req.param("modelId"),
							custodyPrincipalId(c) as string,
						)
					: await promoteShadowModel(
							c.req.param("modelId"),
							custodyPrincipalId(c) as string,
						);
			return c.json({ model });
		} catch (error) {
			return custodyFailure(c, error);
		}
	},
);

app.post(
	"/custody/governance/proposals/:proposalId/shadow-recommendations",
	requireApiKey,
	async (c) => {
		const denied = await custodyPilotOnly(c);
		if (denied) return denied;
		const parsed = ShadowRecommendationSchema.safeParse(
			await c.req.json().catch(() => ({})),
		);
		if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());
		const shadowProposal = getCreditProposal(c.req.param("proposalId"));
		if (!shadowProposal)
			return errorResponse(c, 404, "Credit proposal not found");
		const shadowDenied = await requireCustodyRequestRole(
			c,
			shadowProposal.organizationId,
			"credit_officer",
		);
		if (shadowDenied) return shadowDenied;
		try {
			return c.json(
				await createShadowRecommendation({
					proposalId: c.req.param("proposalId"),
					fairnessCohorts: parsed.data.fairnessCohorts,
				}),
				201,
			);
		} catch (error) {
			return custodyFailure(c, error);
		}
	},
);

app.post(
	"/custody/shadow/recommendations/:recommendationId/actual-decision",
	requireApiKey,
	async (c) => {
		const denied = await custodyPilotOnly(c);
		if (denied) return denied;
		const parsed = ShadowActualDecisionSchema.safeParse(
			await c.req.json().catch(() => null),
		);
		if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());
		const shadowRecommendation = getShadowRecommendation(
			c.req.param("recommendationId"),
		);
		if (!shadowRecommendation)
			return errorResponse(c, 404, "Shadow recommendation not found");
		const shadowProposal = getCreditProposal(shadowRecommendation.proposalId);
		if (!shadowProposal)
			return errorResponse(c, 404, "Credit proposal not found");
		const shadowDecisionDenied = await requireCustodyRequestRole(
			c,
			shadowProposal.organizationId,
			"credit_officer",
		);
		if (shadowDecisionDenied) return shadowDecisionDenied;
		try {
			return c.json(
				{
					decision: await recordShadowActualDecision(
						c.req.param("recommendationId"),
						{
							...parsed.data,
							decidedBy: custodyPrincipalId(c) as string,
						},
					),
				},
				201,
			);
		} catch (error) {
			return custodyFailure(c, error);
		}
	},
);

app.post("/custody/assets/:assetId/proposals", requireApiKey, async (c) => {
	const denied = await custodyPilotOnly(c);
	if (denied) return denied;
	const body = await c.req.json().catch(() => null);
	const parsed = CreditProposalSchema.safeParse(body);
	if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());
	const assetId = c.req.param("assetId");
	const passport = getAssetPassport(assetId);
	if (!passport) return errorResponse(c, 404, "Asset passport not found");
	if (passport.asset.organizationId !== parsed.data.organizationId)
		return errorResponse(
			c,
			422,
			"Proposal organization must match the asset passport",
		);
	const originatorDenied = await requireCustodyRequestRole(
		c,
		parsed.data.organizationId,
		"credit_originator",
	);
	if (originatorDenied) return originatorDenied;
	if (passport.asset.jurisdiction !== parsed.data.jurisdiction)
		return errorResponse(
			c,
			422,
			"Proposal jurisdiction must match the asset passport",
		);
	const policy = getActiveCustodyPolicy(
		passport.asset.assetClass,
		passport.asset.jurisdiction,
		passport.asset.organizationId,
	);
	if (parsed.data.durationDays > policy.maxDurationDays)
		return errorResponse(
			c,
			422,
			`Proposal duration exceeds active policy ${policy.version} maximum of ${policy.maxDurationDays} days`,
		);
	if (parsed.data.requestedPrincipalCents > policy.maxPrincipalCents)
		return errorResponse(
			c,
			422,
			`Proposal principal exceeds active policy ${policy.version} maximum of ${policy.maxPrincipalCents} cents`,
		);
	const policyMinAprBps = policy.minAprBps ?? 1_200;
	const policyMaxAprBps = policy.maxAprBps ?? 2_400;
	if (
		parsed.data.aprBps < policyMinAprBps ||
		parsed.data.aprBps > policyMaxAprBps
	)
		return errorResponse(
			c,
			422,
			`Proposal APR must be within active policy ${policy.version} range ${policyMinAprBps}-${policyMaxAprBps} bps`,
		);
	try {
		const securityAssessment =
			parsed.data.borrowerType === "agent" &&
			parsed.data.borrowerAgentId !== undefined
				? await assessAgentCreditSecurity(
						parsed.data.borrowerAgentId,
						parsed.data.securityClientId,
					)
				: undefined;
		return c.json(
			{
				proposal: await createCreditProposal({
					assetId,
					...parsed.data,
					proposedBy: custodyPrincipalId(c) as string,
					underwritingPolicyId: policy.policyId,
					underwritingPolicyVersion: policy.version,
					securityAssessment,
				}),
			},
			201,
		);
	} catch (error) {
		return custodyFailure(c, error);
	}
});

app.post(
	"/custody/governance/proposals/:proposalId/decisions",
	requireApiKey,
	async (c) => {
		const denied = await custodyPilotOnly(c);
		if (denied) return denied;
		const body = await c.req.json().catch(() => null);
		const parsed = CommitteeDecisionSchema.safeParse(body);
		if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());
		const proposal = getCreditProposal(c.req.param("proposalId"));
		if (!proposal) return errorResponse(c, 404, "Credit proposal not found");
		const committeeDenied = await requireCustodyRequestRole(
			c,
			proposal.organizationId,
			parsed.data.role,
		);
		if (committeeDenied) return committeeDenied;
		try {
			return c.json({
				proposal: await decideCreditProposal(c.req.param("proposalId"), {
					...parsed.data,
					actorRef: custodyPrincipalId(c) as string,
				}),
			});
		} catch (error) {
			return custodyFailure(c, error);
		}
	},
);

app.get("/custody/assets/:assetId/eligibility", requireApiKey, async (c) => {
	const denied = await custodyPilotOnly(c);
	if (denied) return denied;
	try {
		const passport = getAssetPassport(c.req.param("assetId"));
		if (!passport) return errorResponse(c, 404, "Asset passport not found");
		const accessDenied = await requireCustodyOrganizationAccess(
			c,
			passport.asset.organizationId,
		);
		if (accessDenied) return accessDenied;
		return c.json(getEligibility(c.req.param("assetId")));
	} catch (error) {
		return custodyFailure(c, error);
	}
});

app.post("/custody/assets/:assetId/fund", requireApiKey, async (c) => {
	const denied = await custodyPilotOnly(c);
	if (denied) return denied;
	if (process.env.CUSTODY_LIVE_MODE === "true") {
		return errorResponse(
			c,
			503,
			"Live funding remains blocked until the PostgreSQL command path, external providers, legal opinions, and audits are accepted through the launch gate.",
		);
	}
	if (!custodyPilotFundingEnabled()) {
		return errorResponse(
			c,
			403,
			"Funding is disabled. Both CUSTODY_PILOT_FUNDING_ENABLED=true and CUSTODY_SIMULATION_MODE=true are required for a no-real-capital simulation.",
		);
	}
	const body = await c.req.json().catch(() => null);
	if (
		body &&
		typeof body === "object" &&
		("shadowRecommendationId" in body || "banditRecommendationId" in body)
	)
		return errorResponse(
			c,
			422,
			"Shadow or bandit recommendations have no funding authority; submit only an approved committee proposal",
		);
	const parsed = FundingSchema.safeParse(body);
	if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());
	try {
		const proposal = getCreditProposal(parsed.data.committeeProposalId);
		if (!proposal)
			throw new GovernanceConflictError("Credit proposal not found");
		const fundingDenied = await requireCustodyRequestRole(
			c,
			proposal.organizationId,
			"funding_officer",
		);
		if (fundingDenied) return fundingDenied;
		const passport = getAssetPassport(c.req.param("assetId"));
		if (!passport) throw new PassportConflictError("Asset passport not found");
		const activePolicy = getActiveCustodyPolicy(
			passport.asset.assetClass,
			passport.asset.jurisdiction,
			passport.asset.organizationId,
		);
		if (
			proposal.durationDays > activePolicy.maxDurationDays ||
			proposal.requestedPrincipalCents > activePolicy.maxPrincipalCents ||
			proposal.aprBps < (activePolicy.minAprBps ?? 1_200) ||
			proposal.aprBps > (activePolicy.maxAprBps ?? 2_400)
		)
			return errorResponse(
				c,
				422,
				`Approved proposal no longer satisfies active policy ${activePolicy.version}; return it to committee`,
				{
					approvedPolicyVersion: proposal.underwritingPolicyVersion,
					activePolicyVersion: activePolicy.version,
				},
			);
		if (
			proposal.borrowerType === "agent" &&
			proposal.borrowerAgentId !== undefined
		) {
			const freshSecurity = await assessAgentCreditSecurity(
				proposal.borrowerAgentId,
				proposal.securityClientId,
			);
			if (freshSecurity.decision === "block")
				return errorResponse(c, 422, "Agent security posture blocks funding", {
					securityAssessment: freshSecurity,
				});
			if (
				freshSecurity.decision === "review" &&
				(proposal.securityAssessment?.decision !== "review" ||
					proposal.securityAssessment.unresolvedSecurityBlocks !==
						freshSecurity.unresolvedSecurityBlocks ||
					proposal.securityAssessment.directSecurityScore !==
						freshSecurity.directSecurityScore)
			)
				return errorResponse(
					c,
					422,
					"Agent security posture changed and requires renewed security-officer approval",
					{ securityAssessment: freshSecurity },
				);
		}
		const funded = await fundLoan({
			assetId: c.req.param("assetId"),
			...parsed.data,
			borrowerType: proposal.borrowerType,
			borrowerAgentId: proposal.borrowerAgentId,
			securityClientId: proposal.securityClientId,
			actorRef: custodyPrincipalId(c) as string,
		});
		try {
			await linkFundedLoanToShadow(proposal.proposalId, funded.loan);
			await recordShadowLoanOutcome(funded.loan);
		} catch (error) {
			logger.warn(
				{ error, loanId: funded.loan.loanId },
				"Shadow credit observation failed after funding",
			);
		}
		return c.json(funded, 201);
	} catch (error) {
		return custodyFailure(c, error);
	}
});

app.get("/custody/loans/:loanId", requireApiKey, async (c) => {
	const denied = await custodyPilotOnly(c);
	if (denied) return denied;
	const loan = getLoan(c.req.param("loanId"));
	if (!loan) return errorResponse(c, 404, "Loan not found");
	const accessDenied = await requireCustodyOrganizationAccess(
		c,
		loan.loan.organizationId,
	);
	return accessDenied ?? c.json(loan);
});

app.post(
	"/custody/loans/:loanId/service/:command",
	requireApiKey,
	async (c) => {
		const denied = await custodyPilotOnly(c);
		if (denied) return denied;
		const command = c.req.param("command");
		if (
			![
				"accrue_interest",
				"assess_fee",
				"repay",
				"default",
				"recover",
				"expense",
				"write_off",
			].includes(command)
		)
			return errorResponse(c, 400, "Unknown loan servicing command");
		const body = await c.req.json().catch(() => null);
		const parsed = LoanServicingSchema.safeParse(body);
		if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());
		const existingLoan = getLoan(c.req.param("loanId"));
		if (!existingLoan) return errorResponse(c, 404, "Loan not found");
		const servicingDenied = await requireCustodyRequestRole(
			c,
			existingLoan.loan.organizationId,
			"servicer",
		);
		if (servicingDenied) return servicingDenied;
		try {
			const serviced = await serviceLoan({
				loanId: c.req.param("loanId"),
				command: command as LoanServicingCommand["command"],
				...parsed.data,
				actorRef: custodyPrincipalId(c) as string,
			});
			try {
				await recordShadowLoanOutcome(serviced.loan);
			} catch (error) {
				logger.warn(
					{ error, loanId: serviced.loan.loanId },
					"Shadow credit outcome observation failed after servicing",
				);
			}
			return c.json(serviced, 201);
		} catch (error) {
			return custodyFailure(c, error);
		}
	},
);

app.get("/custody/compliance/cases", requireApiKey, async (c) => {
	const denied = await custodyPilotOnly(c);
	if (denied) return denied;
	const scope = await custodyOrganizationQuery(c);
	if ("error" in scope) return scope.error;
	return c.json({
		cases: listComplianceCases(
			c.req.query("subjectRefHash"),
			scope.organizationId,
		),
	});
});

app.post("/custody/compliance/cases", requireApiKey, async (c) => {
	const denied = await custodyPilotOnly(c);
	if (denied) return denied;
	const body = await c.req.json().catch(() => null);
	const parsed = ComplianceCaseSchema.safeParse(body);
	if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());
	const complianceDenied = await requireCustodyRequestRole(
		c,
		parsed.data.organizationId,
		"compliance_officer",
	);
	if (complianceDenied) return complianceDenied;
	try {
		return c.json({ case: await openComplianceCase(parsed.data) }, 201);
	} catch (error) {
		return custodyFailure(c, error);
	}
});

app.post(
	"/custody/compliance/cases/:caseId/review",
	requireApiKey,
	async (c) => {
		const denied = await custodyPilotOnly(c);
		if (denied) return denied;
		const body = await c.req.json().catch(() => null);
		const parsed = ComplianceReviewSchema.safeParse(body);
		if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());
		const complianceCase = listComplianceCases().find(
			(candidate) => candidate.caseId === c.req.param("caseId"),
		);
		if (!complianceCase)
			return errorResponse(c, 404, "Compliance case not found");
		const reviewDenied = await requireCustodyRequestRole(
			c,
			complianceCase.organizationId,
			"compliance_officer",
		);
		if (reviewDenied) return reviewDenied;
		try {
			return c.json({
				case: await reviewComplianceCase(c.req.param("caseId"), {
					...parsed.data,
					reviewerRef: custodyPrincipalId(c) as string,
				}),
			});
		} catch (error) {
			return custodyFailure(c, error);
		}
	},
);

app.get("/custody/launch/readiness/:jurisdiction", requireApiKey, async (c) => {
	const denied = await custodyPilotOnly(c);
	if (denied) return denied;
	const jurisdiction = c.req.param("jurisdiction").toUpperCase();
	if (!JurisdictionSchema.safeParse(jurisdiction).success)
		return errorResponse(c, 400, "Invalid jurisdiction");
	const requiredEvidence = requiredLaunchEvidenceFor(jurisdiction);
	if (!requiredEvidence)
		return errorResponse(
			c,
			422,
			"No approved live-lending legal lane exists for this jurisdiction",
		);
	const scope = await custodyOrganizationQuery(c);
	if ("error" in scope) return scope.error;
	const pool = await getPgPool();
	if (!pool)
		return errorResponse(c, 503, "PostgreSQL is required for launch evidence");
	const repository = new CustodyPgRepository(pool);
	await repository.initialize();
	return c.json(
		await repository.launchReadiness(
			scope.organizationId,
			custodyPrincipalId(c) as string,
			jurisdiction,
			requiredEvidence,
		),
	);
});

app.post("/custody/live/providers", requireApiKey, async (c) => {
	const denied = await custodyPilotOnly(c);
	if (denied) return denied;
	const body = await c.req.json().catch(() => null);
	const parsed = LiveProviderSchema.safeParse(body);
	if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());
	const providerDenied = await requireCustodyRequestRole(
		c,
		parsed.data.organizationId,
		"provider_admin",
	);
	if (providerDenied) return providerDenied;
	const pool = await getPgPool();
	if (!pool)
		return errorResponse(c, 503, "PostgreSQL is required for live providers");
	try {
		const repository = new CustodyPgRepository(pool);
		await repository.initialize();
		return c.json(
			{
				provider: await repository.createProviderDraft({
					...parsed.data,
					approvedBy: custodyPrincipalId(c) as string,
				}),
			},
			201,
		);
	} catch (error) {
		return errorResponse(
			c,
			409,
			error instanceof Error ? error.message : "Provider activation rejected",
		);
	}
});

app.post(
	"/custody/live/providers/:providerId/approve",
	requireApiKey,
	async (c) => {
		const denied = await custodyPilotOnly(c);
		if (denied) return denied;
		const parsed = OrganizationApprovalSchema.safeParse(
			await c.req.json().catch(() => null),
		);
		if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());
		const roleDenied = await requireCustodyRequestRole(
			c,
			parsed.data.organizationId,
			"provider_admin",
		);
		if (roleDenied) return roleDenied;
		const pool = await getPgPool();
		if (!pool)
			return errorResponse(c, 503, "PostgreSQL is required for live providers");
		try {
			const repository = new CustodyPgRepository(pool);
			await repository.initialize();
			return c.json({
				provider: await repository.approveProvider({
					providerId: c.req.param("providerId"),
					organizationId: parsed.data.organizationId,
					approvedBySecond: custodyPrincipalId(c) as string,
				}),
			});
		} catch (error) {
			return errorResponse(
				c,
				409,
				error instanceof Error ? error.message : "Provider approval rejected",
			);
		}
	},
);

app.post("/custody/launch/evidence", requireApiKey, async (c) => {
	const denied = await custodyPilotOnly(c);
	if (denied) return denied;
	const body = await c.req.json().catch(() => null);
	const parsed = LaunchEvidenceSchema.safeParse(body);
	if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());
	const evidenceDenied = await requireCustodyRequestRole(
		c,
		parsed.data.organizationId,
		"auditor",
	);
	if (evidenceDenied) return evidenceDenied;
	const pool = await getPgPool();
	if (!pool)
		return errorResponse(c, 503, "PostgreSQL is required for launch evidence");
	try {
		const repository = new CustodyPgRepository(pool);
		await repository.initialize();
		return c.json(
			{
				evidence: await repository.recordLaunchEvidence({
					...parsed.data,
					acceptedBy: custodyPrincipalId(c) as string,
				}),
			},
			201,
		);
	} catch (error) {
		return errorResponse(
			c,
			409,
			error instanceof Error ? error.message : "Launch evidence rejected",
		);
	}
});

app.post(
	"/custody/launch/evidence/:evidenceId/approve",
	requireApiKey,
	async (c) => {
		const denied = await custodyPilotOnly(c);
		if (denied) return denied;
		const parsed = OrganizationApprovalSchema.safeParse(
			await c.req.json().catch(() => null),
		);
		if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());
		const roleDenied = await requireCustodyRequestRole(
			c,
			parsed.data.organizationId,
			"auditor",
		);
		if (roleDenied) return roleDenied;
		const pool = await getPgPool();
		if (!pool)
			return errorResponse(
				c,
				503,
				"PostgreSQL is required for launch evidence",
			);
		try {
			const repository = new CustodyPgRepository(pool);
			await repository.initialize();
			return c.json({
				evidence: await repository.approveLaunchEvidence({
					evidenceId: c.req.param("evidenceId"),
					organizationId: parsed.data.organizationId,
					acceptedBySecond: custodyPrincipalId(c) as string,
				}),
			});
		} catch (error) {
			return errorResponse(
				c,
				409,
				error instanceof Error ? error.message : "Evidence approval rejected",
			);
		}
	},
);

const PrivacySubjectBindingSchema = z.object({
	organizationId: z.string().trim().min(3).max(120),
	subjectRef: z.string().regex(/^psr1_[0-9]+_[A-Za-z0-9_-]{43}$/),
	subjectPrincipalId: z.string().trim().min(3).max(256),
	verificationClaimId: z.string().uuid(),
	authorizationRefHash: z.string().regex(/^sha256:[a-f0-9]{64}$/),
});

app.post("/privacy/subject-bindings", requireApiKey, async (c) => {
	const parsed = PrivacySubjectBindingSchema.safeParse(
		await c.req.json().catch(() => null),
	);
	if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());
	const denied = await requireCustodyRequestRole(
		c,
		parsed.data.organizationId,
		"compliance_officer",
	);
	if (denied) return denied;
	const pool = await getPgPool();
	if (!pool) return errorResponse(c, 503, "PostgreSQL is required");
	try {
		const repository = new PostgresSubjectRightsRepository(pool);
		await repository.initialize();
		return c.json(
			{
				binding: await repository.createBinding({
					...parsed.data,
					issuedBy: custodyPrincipalId(c) as string,
				}),
			},
			201,
		);
	} catch (error) {
		return errorResponse(c, 409, getErrorMessage(error));
	}
});

app.post(
	"/privacy/subject-bindings/:bindingId/approve",
	requireApiKey,
	async (c) => {
		const parsed = z
			.object({ organizationId: z.string().trim().min(3).max(120) })
			.safeParse(await c.req.json().catch(() => null));
		if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());
		const denied = await requireCustodyRequestRole(
			c,
			parsed.data.organizationId,
			"compliance_officer",
		);
		if (denied) return denied;
		const pool = await getPgPool();
		if (!pool) return errorResponse(c, 503, "PostgreSQL is required");
		try {
			const repository = new PostgresSubjectRightsRepository(pool);
			await repository.initialize();
			return c.json({
				binding: await repository.approveBinding({
					organizationId: parsed.data.organizationId,
					bindingId: c.req.param("bindingId"),
					approvedBy: custodyPrincipalId(c) as string,
				}),
			});
		} catch (error) {
			return errorResponse(c, 409, getErrorMessage(error));
		}
	},
);

app.post(
	"/privacy/requests/:requestId/transition",
	requireApiKey,
	async (c) => {
		const parsed = z
			.object({
				organizationId: z.string().trim().min(3).max(120),
				toStatus: z.enum(PRIVACY_REQUEST_STATUSES),
				reasonCode: z.string().trim().min(3).max(120),
				responseEvidenceId: z
					.string()
					.regex(/^ev1_[0-9a-f-]{36}$/i)
					.optional(),
			})
			.safeParse(await c.req.json().catch(() => null));
		if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());
		const denied = await requireCustodyRequestRole(
			c,
			parsed.data.organizationId,
			"compliance_officer",
		);
		if (denied) return denied;
		const pool = await getPgPool();
		if (!pool) return errorResponse(c, 503, "PostgreSQL is required");
		try {
			const repository = new PostgresSubjectRightsRepository(pool);
			await repository.initialize();
			return c.json({
				request: await repository.transitionRequest({
					...parsed.data,
					requestId: c.req.param("requestId"),
					operatorPrincipalId: custodyPrincipalId(c) as string,
				}),
			});
		} catch (error) {
			return errorResponse(c, 409, getErrorMessage(error));
		}
	},
);

app.post(
	"/custody/assets/:assetId/default/delivery",
	requireApiKey,
	async (c) => {
		const denied = await custodyPilotOnly(c);
		if (denied) return denied;
		const body = await c.req.json().catch(() => null);
		const parsed = z
			.object({
				reason: z.string().min(3).max(1_000),
				evidenceRefs: z.array(EvidenceRefSchema).min(1).max(20),
			})
			.safeParse(body);
		if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());
		const passport = getAssetPassport(c.req.param("assetId"));
		if (!passport) return errorResponse(c, 404, "Asset passport not found");
		const deliveryDenied = await requireCustodyRequestRole(
			c,
			passport.asset.organizationId,
			"servicer",
		);
		if (deliveryDenied) return deliveryDenied;
		try {
			return c.json(
				{
					event: await transitionAsset(
						c.req.param("assetId"),
						"DELIVERY_OR_LIQUIDATION",
						{
							actorRef: custodyPrincipalId(c) as string,
							...parsed.data,
						},
					),
				},
				201,
			);
		} catch (error) {
			return custodyFailure(c, error);
		}
	},
);

// ─── Recommend ────────────────────────────────────────────────────────────────

app.get(
	"/agents/recommend",
	requireApiKey,
	consumeOp("recommend"),
	async (c) => {
		const limit = Math.max(1, parseInt(c.req.query("limit") ?? "10", 10));
		const rawCands = c.req.query("candidates");
		if (!rawCands) {
			return c.json({
				recommendedAgents: [],
				strategy: "DRF-UCB",
				note: "Provide ?candidates=id1,id2,… to rank specific agents",
				_quota: c.get("quota"),
			});
		}
		const candidates = rawCands
			.split(",")
			.map((s) => parseInt(s.trim(), 10))
			.filter((n) => !Number.isNaN(n));
		const N = candidates.length;

		const ranked = (
			await Promise.all(
				candidates.map(async (id) => {
					const netScore = await readNetworkScore(id);
					const rawUcb = ucb(netScore, 1, N);
					return {
						agentId: id,
						mean: netScore,
						ucbScore: Number.isFinite(rawUcb) ? rawUcb : "∞",
						_rawUcb: rawUcb,
					};
				}),
			)
		)
			.sort((a, b) => b._rawUcb - a._rawUcb)
			.map((entry) => {
				const { _rawUcb, ...rest } = entry;
				void _rawUcb;
				return rest;
			})
			.slice(0, limit);

		return c.json({
			recommendedAgents: ranked,
			strategy: "DRF-UCB",
			_quota: c.get("quota"),
		});
	},
);

// ─── Entity reputation: domains / IPs / packages ─────────────────────────────

const VALID_ENTITY_TYPES = new Set<EntityType>(["domain", "ip", "package"]);

function parseEntityType(raw: string | undefined): EntityType | null {
	if (!raw || !VALID_ENTITY_TYPES.has(raw as EntityType)) return null;
	return raw as EntityType;
}

/** GET /entities/:type/:value/reputation — fetch a single entity score */
app.get("/entities/:type/:value/reputation", requireApiKey, async (c) => {
	const type = parseEntityType(c.req.param("type"));
	if (!type) return errorResponse(c, 400, "type must be domain | ip | package");
	const rawValue = decodeURIComponent(c.req.param("value"));
	const score = await getEntityScore(type, rawValue);
	if (!score)
		return errorResponse(c, 404, "Entity not found", {
			type,
			value: normaliseEntity(type, rawValue),
		});
	return c.json({ entity: score });
});

/** GET /entities — list entity scores (optionally filter by ?type=) */
app.get("/entities", requireApiKey, (c) => {
	const type = parseEntityType(c.req.query("type") ?? "") ?? undefined;
	const limit = Math.min(
		1000,
		Math.max(1, parseInt(c.req.query("limit") ?? "200", 10)),
	);
	return c.json({ entities: listEntityScores(type, limit) });
});

/** POST /entities/inspect — bulk lookup for multiple entities */
app.post("/entities/inspect", requireApiKey, async (c) => {
	const body = (await c.req.json().catch(() => null)) as unknown;
	if (!body || !Array.isArray((body as Record<string, unknown>).entities)) {
		return errorResponse(
			c,
			400,
			"Body must be { entities: [{ type, value }, …] }",
		);
	}
	type EntityInput = { type?: unknown; value?: unknown };
	const raw = (body as { entities: EntityInput[] }).entities;
	const entities: Array<{ type: EntityType; value: string }> = [];
	for (const item of raw) {
		const t = parseEntityType(String(item.type ?? ""));
		if (!t || typeof item.value !== "string") {
			return errorResponse(
				c,
				400,
				"Each entity needs a valid type and string value",
			);
		}
		entities.push({ type: t, value: item.value });
	}
	if (entities.length > 100)
		return errorResponse(c, 400, "Max 100 entities per request");
	const results = await inspectEntities(entities);
	const summary = entityRiskSummary(results.map((r) => r.score));
	return c.json({ results, summary });
});

/** POST /entities/feedback — submit a reputation event for an entity (admin or automated pipeline) */
app.post("/entities/feedback", requireApiKey, async (c) => {
	const adminOnly = requireAdminRole(c);
	if (adminOnly) return adminOnly;
	const body = (await c.req.json().catch(() => null)) as Record<
		string,
		unknown
	> | null;
	if (!body) return errorResponse(c, 400, "Invalid JSON");
	const type = parseEntityType(String(body.type ?? ""));
	if (!type) return errorResponse(c, 400, "type must be domain | ip | package");
	if (typeof body.value !== "string" || !body.value)
		return errorResponse(c, 400, "value required");
	const delta = Number(body.delta ?? 0);
	const reason = String(body.reason ?? "manual");
	if (!Number.isFinite(delta) || delta === 0)
		return errorResponse(c, 400, "delta must be a non-zero finite number");
	const score = await writeEntityFeedback({
		type,
		value: body.value,
		delta,
		reason,
	});
	return c.json({ entity: score });
});

/** PATCH /entities/:type/:value/tags — add / remove tags on an entity record */
app.patch("/entities/:type/:value/tags", requireApiKey, async (c) => {
	const adminOnly = requireAdminRole(c);
	if (adminOnly) return adminOnly;
	const type = parseEntityType(c.req.param("type"));
	if (!type) return errorResponse(c, 400, "type must be domain | ip | package");
	const rawValue = decodeURIComponent(c.req.param("value"));
	const body = (await c.req.json().catch(() => null)) as Record<
		string,
		unknown
	> | null;
	if (!body) return errorResponse(c, 400, "Invalid JSON");
	const addTags = Array.isArray(body.add)
		? (body.add as unknown[]).map(String)
		: [];
	const removeTags = Array.isArray(body.remove)
		? (body.remove as unknown[]).map(String)
		: [];
	const score = await tagEntity(type, rawValue, addTags, removeTags);
	return c.json({ entity: score });
});

/** DELETE /entities/:type/:value — remove an entity record */
app.delete("/entities/:type/:value", requireApiKey, async (c) => {
	const adminOnly = requireAdminRole(c);
	if (adminOnly) return adminOnly;
	const type = parseEntityType(c.req.param("type"));
	if (!type) return errorResponse(c, 400, "type must be domain | ip | package");
	const rawValue = decodeURIComponent(c.req.param("value"));
	await deleteEntityScore(type, rawValue);
	return c.json({ deleted: true });
});

// ─── Proxy: register + list ───────────────────────────────────────────────────

// Stored secrets are encrypted as `enc:<iv>:<tag>:<ciphertext>`, and the proxy
// store passes values already in that form through unchanged. Accepting that
// form from a request would let a caller register another tenant's stored
// ciphertext and have the proxy decrypt and forward it, so request secrets
// must be plain.
const STORED_CIPHERTEXT_MESSAGE =
	"must be the plain secret, not a stored 'enc:' value";
const notStoredCiphertext = (value: string) => !value.startsWith("enc:");
const plainSecret = (minLength: number) =>
	z
		.string()
		.min(minLength)
		.refine(notStoredCiphertext, STORED_CIPHERTEXT_MESSAGE);

const ProxyRegisterSchema = z.object({
	organizationId: z
		.string()
		.regex(/^[a-zA-Z0-9][a-zA-Z0-9:_-]{1,159}$/)
		.optional(),
	clientId: z
		.string()
		.regex(
			/^[a-z0-9-]{3,64}$/,
			"clientId must be 3-64 chars, lowercase letters / digits / hyphens",
		),
	name: z.string().min(1).max(100),
	targetBaseUrl: z
		.string()
		.url()
		.transform((u) => u.replace(/\/$/, "")),
	authHeader: z.string().default("Authorization"),
	authValue: plainSecret(1),
	adapter: z.enum(PROVIDER_ADAPTER_IDS).default("generic-json"),
	promptFields: z.array(z.string()).optional(),
	blockOnFlag: z.boolean().default(true),
	contacts: z
		.array(
			z.object({
				type: z.enum(["email", "webhook"]),
				target: z.string().min(3),
				label: z.string().optional(),
			}),
		)
		.default([]),
	// Optional per-tenant policy overrides
	policy: PolicyOverrideSchema.optional(),
	routePolicies: z.array(RoutePolicyRuleSchema).max(100).optional(),
	contentPolicy: z
		.object({
			rules: z.array(
				z.object({
					category: z.string(),
					action: z.enum([
						"block",
						"flag",
						"allow",
						"require-disclaimer",
						"rewrite",
					]),
					priority: z.number(),
					customPatterns: z.array(z.string()).optional(),
					rewritePreset: z
						.enum([
							"tone-soften",
							"insult-strip",
							"harassment-neutralize",
							"support-civil",
						])
						.optional(),
				}),
			),
			enabledCategories: z.array(z.string()),
			defaultAction: z.enum([
				"block",
				"flag",
				"allow",
				"require-disclaimer",
				"rewrite",
			]),
		})
		.optional(),
	escalateWebhook: z.string().url().optional(),
	siemExport: z
		.object({
			enabled: z.boolean(),
			destinations: z.array(
				z.discriminatedUnion("type", [
					z.object({
						type: z.literal("splunk-hec"),
						url: z.string().url(),
						token: plainSecret(1),
						index: z.string().optional(),
						sourcetype: z.string().optional(),
					}),
					z.object({
						type: z.literal("datadog"),
						apiKey: plainSecret(1),
						site: z.string().optional(),
						service: z.string().optional(),
					}),
					z.object({
						type: z.literal("s3-batch"),
						localDir: z.string().optional(),
						webhookUrl: z
							.string()
							.url()
							.refine(notStoredCiphertext, STORED_CIPHERTEXT_MESSAGE)
							.optional(),
						prefix: z.string().optional(),
					}),
					z.object({
						type: z.literal("elastic"),
						url: z.string().url(),
						apiKey: plainSecret(1),
						index: z.string().optional(),
					}),
					z.object({
						type: z.literal("azure-monitor"),
						workspaceId: z.string().min(1),
						sharedKey: plainSecret(1),
						logType: z.string().optional(),
					}),
				]),
			),
			batchSize: z.number().int().min(1).max(500).optional(),
			flushIntervalMs: z.number().int().min(1000).max(300_000).optional(),
		})
		.optional(),
	secureMode: z
		.object({
			enabled: z.boolean().default(false),
			secret: plainSecret(16).optional(),
			requiredForClient: z.boolean().default(true),
		})
		.optional(),
});

app.post("/proxy/register", requireApiKey, async (c) => {
	const body = await c.req.json().catch(() => null);
	if (!body) return errorResponse(c, 400, "Invalid JSON");
	const parsed = ProxyRegisterSchema.safeParse(body);
	if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());
	let safeTargetBaseUrl: string;
	try {
		safeTargetBaseUrl = (await assertSafeProxyTarget(parsed.data.targetBaseUrl))
			.toString()
			.replace(/\/$/, "");
	} catch (e: unknown) {
		return errorResponse(c, 400, getErrorMessage(e));
	}

	// ── Test webhook contacts before committing registration ──────────────────
	// A typo in a webhook URL means alerts silently disappear; fail early here
	// so the operator discovers the issue at registration time, not on first incident.
	const webhookContacts = parsed.data.contacts.filter(
		(c) => c.type === "webhook",
	);
	const testPayload = JSON.stringify({
		test: true,
		source: "reputation-api",
		clientId: parsed.data.clientId,
		timestamp: new Date().toISOString(),
	});
	for (const contact of webhookContacts) {
		try {
			const safeTarget = await assertSafeWebhookTarget(contact.target);
			const r = await fetchPinnedUrl(safeTarget, {
				kind: "webhook",
				method: "POST",
				headers: { "Content-Type": "application/json" },
				body: testPayload,
				timeoutMs: 5_000,
				maxBytes: 64 * 1024,
			});
			if (!r.ok) {
				return errorResponse(
					c,
					400,
					`Webhook test failed for ${contact.target}: upstream returned HTTP ${r.status}`,
					{ hint: "Ensure the endpoint accepts POST requests and returns 2xx" },
				);
			}
		} catch (e: unknown) {
			logger.warn(
				{ err: getErrorMessage(e), target: contact.target },
				"Webhook validation failed",
			);
			return errorResponse(
				c,
				400,
				`Webhook validation/delivery failed: ${safeErrorMessage(e, "connection failed")}`,
				{
					hint: "Use a public HTTPS endpoint and ensure DNS resolves to public IPs only",
				},
			);
		}
	}

	const user = c.get("user") as User | undefined;
	const authority = await proxyOrganizationForRequest(
		c,
		parsed.data.organizationId,
	);
	if (authority instanceof Response) return authority;
	if (!authority.organizationId.startsWith("dev-")) {
		const denied = await requireProxyPolicyAuthority(
			c,
			authority.organizationId,
		);
		if (denied) return denied;
	}
	try {
		const client = await registerProxyClient(
			{
				...parsed.data,
				organizationId: authority.organizationId,
				adapter: parsed.data.adapter,
				targetBaseUrl: safeTargetBaseUrl,
				policy: parsed.data.policy,
				routePolicies: parsed.data.routePolicies,
				contentPolicy: parsed.data.contentPolicy as
					| ContentPolicyConfig
					| undefined,
				siemExport: parsed.data.siemExport,
				registeredBy:
					authority.actor.principalRef ??
					(user ? `user:${user.id}` : "system:admin"),
			},
			authority.actor,
		);
		const adapter = providerAdapterInfo(
			normalizeProviderAdapter(client.adapter),
		);
		return c.json(
			{
				status: "registered",
				clientId: client.clientId,
				adapter: adapter.id,
				adapterLabel: adapter.label,
				proxyUrl: `${BASE_URL}/proxy/${client.clientId}`,
				note: `Point your customers to ${BASE_URL}/proxy/${client.clientId} instead of ${client.targetBaseUrl}`,
				contactsConfigured: client.contacts.length,
				webhooksTested: webhookContacts.length,
				authValue: "[stored encrypted — never returned after registration]",
				policy: client.policy ?? "default",
				routePolicies: client.routePolicies ?? [],
			},
			201,
		);
	} catch (e: unknown) {
		return errorResponse(c, 409, getErrorMessage(e));
	}
});

app.get("/proxy/:clientId/escalations", requireApiKey, async (c) => {
	const clientIdParam = c.req.param("clientId");
	const client = await getProxyClient(clientIdParam);
	if (!client) return errorResponse(c, 404, "Unknown clientId");
	{
		const deny = await requireClientOwnership(c, clientIdParam);
		if (deny) return deny;
	}
	return c.json({ escalations: listEscalations(clientIdParam) });
});

app.post(
	"/proxy/:clientId/escalations/:reviewId/resolve",
	requireApiKey,
	async (c) => {
		const clientIdParam = c.req.param("clientId");
		const client = await getProxyClient(clientIdParam);
		if (!client) return errorResponse(c, 404, "Unknown clientId");
		{
			const deny = await requireClientOwnership(c, clientIdParam);
			if (deny) return deny;
		}
		const body = await c.req.json().catch(() => ({}));
		const status = body?.status === "approved" ? "approved" : "denied";
		const ticket = await resolveEscalation(c.req.param("reviewId"), status);
		if (!ticket)
			return errorResponse(c, 404, "Escalation not found or already resolved");
		return c.json({ ok: true, ticket });
	},
);

app.get("/proxy/clients", requireApiKey, async (c) => {
	const authority = await proxyOrganizationForRequest(
		c,
		c.req.query("organizationId"),
	);
	if (authority instanceof Response) return authority;
	return c.json({
		organizationId: authority.organizationId,
		clients: await listProxyClients(authority.actor),
	});
});

app.post("/admin/proxy/:clientId/policy", requireApiKey, async (c) => {
	if (!c.get("isAdmin")) return errorResponse(c, 403, "Admin only");
	const body = await c.req.json().catch(() => null);
	if (!body) return errorResponse(c, 400, "Invalid JSON");
	const parsed = AdminPolicyUpdateSchema.safeParse(body);
	if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());

	try {
		const clientIdParam = c.req.param("clientId");

		// Capture before-state for HSM-II diff — read before the write.
		const existing = await getProxyClient(clientIdParam);
		const policyBefore = existing?.policy ?? null;
		if (!existing) return errorResponse(c, 404, "Proxy client not found");
		const authority = await proxyOrganizationForRequest(
			c,
			existing.organizationId,
		);
		if (authority instanceof Response) return authority;
		const reason =
			parsed.data.reason ?? (DEV_MODE ? "development policy update" : "");
		if (!reason)
			return errorResponse(c, 422, "A policy-change reason is required");
		const updated = await updateProxyClientPolicy(
			clientIdParam,
			parsed.data.policy,
			authority.actor,
			reason,
		);
		const actor = c.get("user")?.email ?? "admin-key";
		await appendComplianceAuditEvent({
			type: "policy-update",
			actor,
			clientId: updated.clientId,
			summary: `Tenant policy updated (${parsed.data.reason ?? "unspecified"})`,
			details: {
				reason: parsed.data.reason ?? null,
				policy: updated.policy ?? null,
			},
		});
		logger.info(
			{
				type: "sentinel.policy.update",
				clientId: updated.clientId,
				reason: parsed.data.reason ?? "unspecified",
			},
			"Tenant policy updated",
		);

		// Emit policy_changed to HSM-II so it can audit, diff, and block
		// do-not-revert regressions. Fire-and-forget — never awaited.
		const policyDiff = diffPolicy(
			policyBefore as Record<string, unknown> | null,
			(updated.policy ?? null) as Record<string, unknown> | null,
		);
		if (policyDiff.length > 0) {
			emitHsmEvent({
				event_type: "policy_changed",
				company_id: resolveCompanyId(updated.clientId),
				diff: policyDiff,
				changed_by: actor,
				policy_before: {},
				policy_after: {},
				rationale: parsed.data.reason ?? undefined,
			});
		}

		return c.json({
			status: "updated",
			clientId: updated.clientId,
			policy: updated.policy ?? null,
		});
	} catch (e: unknown) {
		return errorResponse(c, 404, getErrorMessage(e));
	}
});

const ProxyScopeZ = z.enum(
	ALL_PROXY_SCOPES as unknown as [string, ...string[]],
);
const ProxyTokenIssueSchema = z.object({
	environment: z.string().default("prod"),
	ttlSeconds: z
		.number()
		.int()
		.min(60)
		.max(30 * 24 * 3600)
		.default(24 * 3600),
	scopes: z
		.array(ProxyScopeZ)
		.min(1)
		.max(20)
		.default([...DEFAULT_PROXY_SCOPES]),
	label: z.string().max(80).optional(),
});

const AdminPolicyUpdateSchema = z.object({
	policy: PolicyOverrideSchema,
	reason: z.string().min(3).max(200).optional(),
});

const RoutePolicyUpdateSchema = z.object({
	routePolicies: z.array(RoutePolicyRuleSchema).max(100),
	reason: z.string().min(3).max(200).optional(),
});

const DecisionReviewSchema = z.object({
	status: z.enum(["pending", "false-positive", "valid-block"]),
	decision: z.string().min(1).max(100).optional(),
	routePath: z.string().min(1).max(200).optional(),
	notes: z.string().max(2000).optional(),
	reviewer: z.string().max(200).optional(),
	autoTune: z.boolean().optional(),
});

const PolicySimulationSchema = z.object({
	policy: PolicyOverrideSchema.optional(),
	routePolicies: z.array(RoutePolicyRuleSchema).max(100).optional(),
	days: z.number().int().min(1).max(30).optional(),
});

function routeFromEvent(event: { details?: Record<string, unknown> }): string {
	const detailPath = event.details?.path;
	return typeof detailPath === "string" && detailPath.length > 0
		? detailPath
		: "/";
}

function simulatedBlock(
	policy: TenantPolicy,
	event: { decision: string; repScore?: number },
): boolean {
	if (event.decision === "blocked-injection")
		return shouldBlockInjection(policy);
	if (event.decision === "observe-injection")
		return shouldBlockInjection(policy);
	if (
		event.decision === "blocked-reputation" ||
		event.decision === "observe-reputation"
	) {
		return (
			typeof event.repScore === "number" &&
			shouldBlockReputation(policy, event.repScore)
		);
	}
	return false;
}

async function simulatePolicyForClient(
	clientId: string,
	days: number,
	override?: z.infer<typeof PolicyOverrideSchema>,
	routePolicies?: z.infer<typeof RoutePolicyRuleSchema>[],
): Promise<Record<string, unknown>> {
	const client = await getProxyClient(clientId);
	if (!client) throw new Error("Unknown clientId");
	const sinceMs = Date.now() - days * 24 * 60 * 60 * 1000;
	const simulatedClient = {
		...client,
		policy: override ?? client.policy,
		routePolicies: routePolicies ?? client.routePolicies,
	};
	const events = recentEventsList(10_000).filter(
		(event) =>
			event.clientId === clientId && new Date(event.at).getTime() >= sinceMs,
	);
	let wouldBlock = 0;
	let wouldBlockInjection = 0;
	let wouldBlockReputation = 0;
	let currentlyBlocked = 0;
	const byRoute = new Map<string, { total: number; wouldBlock: number }>();
	for (const event of events) {
		const route = routeFromEvent(event);
		const resolved = resolveRoutePolicy(simulatedClient, route);
		const blocked = simulatedBlock(resolved.policy, event);
		const bucket = byRoute.get(route) ?? { total: 0, wouldBlock: 0 };
		bucket.total += 1;
		if (blocked) {
			wouldBlock += 1;
			bucket.wouldBlock += 1;
			if (event.decision.includes("injection")) wouldBlockInjection += 1;
			if (event.decision.includes("reputation")) wouldBlockReputation += 1;
		}
		if (event.decision.startsWith("blocked-")) currentlyBlocked += 1;
		byRoute.set(route, bucket);
	}
	const metrics = tenantMetricSnapshot(clientId);
	const reviews = reviewStats(clientId);
	return {
		clientId,
		windowDays: days,
		sampleSize: events.length,
		currentlyBlocked,
		wouldBlock,
		deltaBlocked: wouldBlock - currentlyBlocked,
		wouldBlockInjection,
		wouldBlockReputation,
		falsePositiveRate: reviews.falsePositiveRate,
		p95TrustDecisionLatencyMs: metrics?.p95TrustDecisionLatencyMs ?? 0,
		byRoute: [...byRoute.entries()]
			.map(([route, bucket]) => ({ route, ...bucket }))
			.sort((a, b) => b.wouldBlock - a.wouldBlock)
			.slice(0, 20),
		note: "Simulation uses recent decision metadata, reputation scores, and route rules; raw prompts are not retained.",
	};
}

app.get("/proxy/:clientId/route-policy", requireApiKey, async (c) => {
	const clientId = c.req.param("clientId");
	const client = await getProxyClient(clientId);
	if (!client) return errorResponse(c, 404, "Proxy client not found");
	{
		const deny = await requireClientOwnership(c, clientId);
		if (deny) return deny;
	}
	return c.json({ clientId, routePolicies: client.routePolicies ?? [] });
});

app.post("/proxy/:clientId/route-policy", requireApiKey, async (c) => {
	const clientId = c.req.param("clientId");
	const client = await getProxyClient(clientId);
	if (!client) return errorResponse(c, 404, "Proxy client not found");
	{
		const deny = await requireClientOwnership(c, clientId);
		if (deny) return deny;
	}
	const body = await c.req.json().catch(() => null);
	if (!body) return errorResponse(c, 400, "Invalid JSON");
	const parsed = RoutePolicyUpdateSchema.safeParse(body);
	if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());

	if (!client.organizationId)
		return errorResponse(c, 409, "Legacy proxy client must be migrated first");
	const authority = await proxyOrganizationForRequest(c, client.organizationId);
	if (authority instanceof Response) return authority;
	const denied = await requireProxyPolicyAuthority(c, client.organizationId);
	if (denied) return denied;
	const reason =
		parsed.data.reason ?? (DEV_MODE ? "development route-policy update" : "");
	if (!reason)
		return errorResponse(c, 422, "A route-policy change reason is required");
	const updated = await updateProxyClientRoutePolicies(
		clientId,
		parsed.data.routePolicies,
		authority.actor,
		reason,
	);
	await appendComplianceAuditEvent({
		type: "policy-update",
		actor: (c.get("user") as User | undefined)?.email ?? "proxy-owner",
		clientId,
		summary: `Route policies updated (${parsed.data.reason ?? "unspecified"})`,
		details: {
			reason: parsed.data.reason ?? null,
			routePolicies: updated.routePolicies ?? [],
		},
	});
	return c.json({
		status: "updated",
		clientId,
		routePolicies: updated.routePolicies ?? [],
	});
});

app.get("/proxy/:clientId/reviews", requireApiKey, async (c) => {
	const clientId = c.req.param("clientId");
	const client = await getProxyClient(clientId);
	if (!client) return errorResponse(c, 404, "Proxy client not found");
	{
		const deny = await requireClientOwnership(c, clientId);
		if (deny) return deny;
	}
	return c.json({
		clientId,
		reviews: listDecisionReviews(clientId),
		stats: reviewStats(clientId),
	});
});

app.post(
	"/proxy/:clientId/decisions/:requestId/review",
	requireApiKey,
	async (c) => {
		const clientId = c.req.param("clientId");
		const requestId = c.req.param("requestId");
		const client = await getProxyClient(clientId);
		if (!client) return errorResponse(c, 404, "Proxy client not found");
		{
			const deny = await requireClientOwnership(c, clientId);
			if (deny) return deny;
		}
		const body = await c.req.json().catch(() => null);
		if (!body) return errorResponse(c, 400, "Invalid JSON");
		const parsed = DecisionReviewSchema.safeParse(body);
		if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());

		const event = recentEventsList(10_000).find(
			(candidate) =>
				candidate.clientId === clientId && candidate.requestId === requestId,
		);
		const decision = parsed.data.decision ?? event?.decision ?? "unknown";
		const routePath =
			parsed.data.routePath ?? (event ? routeFromEvent(event) : undefined);
		if (
			parsed.data.status === "false-positive" &&
			parsed.data.autoTune &&
			!routePath
		) {
			return errorResponse(
				c,
				422,
				"autoTune requires routePath or a recent decision event with route metadata",
			);
		}
		let autoTuneApplied = false;
		let policySuggestion: Record<string, unknown> | undefined;
		if (
			parsed.data.status === "false-positive" &&
			parsed.data.autoTune &&
			routePath
		) {
			const autoTuneRule: RoutePolicyRule = {
				id: `fp-review-${requestId.slice(0, 12)}`,
				path: routePath,
				policy: { mode: "observe", observeOnly: true },
				shadowMode: true,
				outputScan: "default",
			};
			const nextRoutePolicies = [
				...(client.routePolicies ?? []).filter(
					(rule) => rule.path !== routePath,
				),
				autoTuneRule,
			];
			if (!client.organizationId)
				return errorResponse(
					c,
					409,
					"Legacy proxy client must be migrated first",
				);
			const authority = await proxyOrganizationForRequest(
				c,
				client.organizationId,
			);
			if (authority instanceof Response) return authority;
			await updateProxyClientRoutePolicies(
				clientId,
				nextRoutePolicies,
				authority.actor,
				`false-positive review for request ${requestId}`,
			);
			autoTuneApplied = true;
			policySuggestion = {
				action: "route-moved-to-shadow-observe",
				routePath,
				reason: "false-positive review",
			};
		}

		const review = await createDecisionReview({
			clientId,
			requestId,
			decision,
			status: parsed.data.status as ReviewStatus,
			routePath,
			notes: parsed.data.notes,
			reviewer:
				parsed.data.reviewer ??
				(c.get("user") as User | undefined)?.email ??
				"proxy-owner",
			policySuggestion,
			autoTuneApplied,
		});
		await appendComplianceAuditEvent({
			type: "policy-update",
			actor: review.reviewer ?? "proxy-owner",
			clientId,
			summary: `Decision reviewed as ${review.status}`,
			details: {
				requestId,
				decision,
				routePath: routePath ?? null,
				autoTuneApplied,
				notes: parsed.data.notes ?? null,
			},
		});
		return c.json({
			status: "recorded",
			review,
			stats: reviewStats(clientId),
		});
	},
);

app.get("/proxy/:clientId/policy/simulate", requireApiKey, async (c) => {
	const clientId = c.req.param("clientId");
	const client = await getProxyClient(clientId);
	if (!client) return errorResponse(c, 404, "Proxy client not found");
	{
		const deny = await requireClientOwnership(c, clientId);
		if (deny) return deny;
	}
	const days = clamp(Number(c.req.query("days") ?? 7), 1, 30);
	return c.json(await simulatePolicyForClient(clientId, Math.round(days)));
});

app.post("/proxy/:clientId/policy/simulate", requireApiKey, async (c) => {
	const clientId = c.req.param("clientId");
	const client = await getProxyClient(clientId);
	if (!client) return errorResponse(c, 404, "Proxy client not found");
	{
		const deny = await requireClientOwnership(c, clientId);
		if (deny) return deny;
	}
	const body = await c.req.json().catch(() => ({}));
	const parsed = PolicySimulationSchema.safeParse(body);
	if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());
	return c.json(
		await simulatePolicyForClient(
			clientId,
			parsed.data.days ?? 7,
			parsed.data.policy,
			parsed.data.routePolicies,
		),
	);
});

app.post(
	"/proxy/:clientId/incidents/:requestId/replay",
	requireApiKey,
	async (c) => {
		const clientId = c.req.param("clientId");
		const requestId = c.req.param("requestId");
		const client = await getProxyClient(clientId);
		if (!client) return errorResponse(c, 404, "Proxy client not found");
		{
			const deny = await requireClientOwnership(c, clientId);
			if (deny) return deny;
		}
		const event = recentEventsList(10_000).find(
			(candidate) =>
				candidate.clientId === clientId && candidate.requestId === requestId,
		);
		if (!event) return errorResponse(c, 404, "Recent decision event not found");
		const route = routeFromEvent(event);
		const resolved = resolveRoutePolicy(client, route);
		const currentWouldBlock = simulatedBlock(resolved.policy, event);
		const replayDecision = currentWouldBlock
			? event.decision.includes("reputation")
				? "blocked-reputation"
				: "blocked-injection"
			: "allowed";
		const replayEvent = await recordDecision({
			requestId: `${requestId}:replay`,
			traceId: event.traceId,
			tenantId: clientId,
			clientId,
			agentId: event.agentId,
			decision: replayDecision,
			latencyMs: 0,
			trustDecisionLatencyMs: 0,
			repScore: event.repScore,
			repTier: event.repTier,
			threatTag: event.threatTag,
			details: {
				replayOf: requestId,
				path: route,
				policyVersion: resolved.policyVersion,
				shadowMode: resolved.shadowMode,
				note: "Replay uses stored decision metadata only; raw request bodies are not retained.",
			},
		});
		return c.json({
			clientId,
			requestId,
			route,
			originalDecision: event.decision,
			replayDecision,
			currentPolicyVersion: resolved.policyVersion,
			wouldCatchNow: currentWouldBlock,
			receipt: replayEvent.receipt,
		});
	},
);

app.post("/proxy/:clientId/tokens", requireApiKey, async (c) => {
	if (c.get("isAdmin"))
		return errorResponse(
			c,
			403,
			"Use a tenant API key to issue scoped proxy tokens",
		);
	const owner = c.get("user") as User | undefined;
	if (!owner) return errorResponse(c, 401, "Auth required");

	const client = await getProxyClient(c.req.param("clientId"));
	if (!client) return errorResponse(c, 404, "Proxy client not found");
	{
		const deny = await requireClientOwnership(c, client.clientId);
		if (deny) return deny;
	}

	const body = await c.req.json().catch(() => ({}));
	const parsed = ProxyTokenIssueSchema.safeParse(body);
	if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());

	let issued: Awaited<ReturnType<typeof issueProxyToken>>;
	try {
		issued = await issueProxyToken({
			clientId: client.clientId,
			organizationId: client.organizationId ?? `dev-${owner.id}`.slice(0, 160),
			ownerUserId: owner.id,
			ownerPrincipalRef: `user:${owner.id}`,
			environment: parsed.data.environment,
			ttlSeconds: parsed.data.ttlSeconds,
			scopes: parsed.data.scopes,
			label: parsed.data.label,
		});
	} catch (e: unknown) {
		return errorResponse(c, 422, getErrorMessage(e));
	}
	return c.json(
		{
			token: issued.token,
			tokenId: issued.record.tokenId,
			clientId: issued.record.clientId,
			scopes: issued.record.scopes,
			environment: issued.record.environment,
			expiresAt: new Date(issued.record.expiresAt).toISOString(),
			note: "Store once. Raw token is shown only at issuance.",
		},
		201,
	);
});

app.get("/proxy/:clientId/tokens", requireApiKey, async (c) => {
	if (c.get("isAdmin")) return errorResponse(c, 403, "Use tenant API key");
	const owner = c.get("user") as User | undefined;
	if (!owner) return errorResponse(c, 401, "Auth required");
	const client = await getProxyClient(c.req.param("clientId"));
	if (!client) return errorResponse(c, 404, "Proxy client not found");
	{
		const deny = await requireClientOwnership(c, client.clientId);
		if (deny) return deny;
	}
	return c.json({
		tokens: await listProxyTokens({
			clientId: client.clientId,
			organizationId: client.organizationId ?? `dev-${owner.id}`.slice(0, 160),
			ownerUserId: owner.id,
		}),
	});
});

app.post("/proxy/:clientId/tokens/revoke", requireApiKey, async (c) => {
	if (c.get("isAdmin")) return errorResponse(c, 403, "Use tenant API key");
	const owner = c.get("user") as User | undefined;
	if (!owner) return errorResponse(c, 401, "Auth required");
	const client = await getProxyClient(c.req.param("clientId"));
	if (!client) return errorResponse(c, 404, "Proxy client not found");
	{
		const deny = await requireClientOwnership(c, client.clientId);
		if (deny) return deny;
	}

	const body = await c.req.json().catch(() => ({}));
	const tokenId = typeof body.tokenId === "string" ? body.tokenId : "";
	if (!tokenId) return errorResponse(c, 400, "tokenId is required");
	const ok = await revokeProxyToken({
		tokenId,
		clientId: client.clientId,
		organizationId: client.organizationId ?? `dev-${owner.id}`.slice(0, 160),
		ownerUserId: owner.id,
		actorRef: `user:${owner.id}`,
	});
	if (!ok) return errorResponse(c, 404, "Token not found");
	return c.json({ status: "revoked", tokenId });
});

app.get("/proxy/:clientId/reputation-feed", requireApiKey, async (c) => {
	const clientId = c.req.param("clientId");
	const client = await getProxyClient(clientId);
	if (!client) return errorResponse(c, 404, "Proxy client not found");
	const deny = await requireClientOwnership(c, clientId);
	if (deny) return deny;

	const events = recentEventsList(500).filter((e) => e.clientId === clientId);
	const suspicious = events.filter((e) =>
		["blocked-injection", "blocked-reputation", "observe-injection"].includes(
			e.decision,
		),
	);
	const byDecision: Record<string, number> = {};
	const byThreatTag: Record<string, number> = {};
	for (const e of suspicious) {
		byDecision[e.decision] = (byDecision[e.decision] ?? 0) + 1;
		if (e.threatTag)
			byThreatTag[e.threatTag] = (byThreatTag[e.threatTag] ?? 0) + 1;
	}

	return c.json({
		clientId,
		generatedAt: new Date().toISOString(),
		windowEvents: events.length,
		suspiciousEvents: suspicious.length,
		byDecision,
		byThreatTag,
		sample: suspicious.slice(-25).map((e) => ({
			at: e.at,
			decision: e.decision,
			repTier: e.repTier,
			threatTag: e.threatTag,
			latencyMs: e.latencyMs,
		})),
	});
});

// ─── Trust Center ─────────────────────────────────────────────────────────────

import {
	verificationInstructions,
	verifyDomainOwnership,
} from "./probe/domain-verification.js";
import {
	type ConversationFollowUpConfig,
	ProbeAuthorizationError,
	runProbe,
} from "./probe/index.js";
import { buildProtectedApiContract } from "./protected-api-contract.js";
import { createProxyTiming } from "./proxy-timing.js";
import {
	buildTrustCenterData,
	buildTrustCenterReport,
	renderTrustCenterHtml,
} from "./trust-center.js";

/**
 * Public trust center page for a proxy client.
 * Returns HTML when Accept: text/html, JSON otherwise.
 * No auth required — this is designed to be shared publicly.
 */
app.get("/trust/:clientId", async (c) => {
	const clientId = c.req.param("clientId");
	const data = await buildTrustCenterData(clientId);
	if (!data) return errorResponse(c, 404, "Not found");

	// Default to HTML (public shareable page). Add ?format=json for raw data.
	if (c.req.query("format") === "json") return c.json(data);
	return c.html(renderTrustCenterHtml(data));
});

app.get("/trust/:clientId/embed.json", async (c) => {
	const clientId = c.req.param("clientId");
	const data = await buildTrustCenterData(clientId);
	if (!data) return errorResponse(c, 404, "Not found");
	const activeControls = data.controls.filter(
		(control) => control.status === "active",
	).length;
	return c.json({
		clientId,
		companyName: data.companyName,
		poweredBy: data.poweredBy,
		overallStatus: data.overallStatus,
		controlsActive: activeControls,
		controlsTotal: data.controls.length,
		auditChainIntact: data.metrics.auditChainIntact,
		lastPolicyUpdate: data.metrics.policyLastUpdated,
		threatsBlocked30d: data.metrics.threatsBlockedLast30d,
		receiptsAvailable30d: data.metrics.auditEventsLast30d,
		badgeText: `${activeControls}/${data.controls.length} controls active, ${data.metrics.threatsBlockedLast30d} threats blocked, audit chain ${data.metrics.auditChainIntact ? "intact" : "requires review"}`,
	});
});

app.get("/trust/:clientId/agent-security.json", async (c) => {
	const manifest = await buildSecurityManifest(
		BASE_URL,
		c.req.param("clientId"),
	);
	if (!manifest) return errorResponse(c, 404, "Not found");
	return c.json(manifest);
});

app.get("/trust/:clientId/protected-api-contract.json", async (c) => {
	const clientId = c.req.param("clientId");
	const contract = await buildProtectedApiContract(clientId);
	if (!contract) return errorResponse(c, 404, "Not found");
	return c.json(contract);
});

/**
 * Full compliance report — gaps, remediation steps, ISO 42001 readiness.
 * Admin only.
 */
app.get("/admin/trust/:clientId/report", requireApiKey, async (c) => {
	if (!c.get("isAdmin")) return errorResponse(c, 403, "Admin only");
	const clientId = c.req.param("clientId");
	const report = await buildTrustCenterReport(clientId);
	if (!report) return errorResponse(c, 404, "Not found");
	return c.json(report);
});

// ─── Federation Protocol ──────────────────────────────────────────────────────

import { renderCreditWorkspace } from "./console/credit-workspace.js";
import { renderCustodyCapitalDemo } from "./console/custody-capital-demo.js";
import {
	renderAbuseEconomicsDashboard,
	renderConsoleDomains,
	renderConsoleHome,
	renderConsoleShell,
} from "./console/layout.js";
import { renderSubjectPrivacyPortal } from "./console/privacy-portal.js";
import {
	createPrivatePaymentOperationsSnapshot,
	renderPrivatePaymentWorkspace,
} from "./console/private-payments-workspace.js";
import { renderProxyWorkspace } from "./console/proxy-workspace.js";
import { renderConsoleReceipts } from "./console/receipts.js";
import { renderReputationWorkspace } from "./console/reputation-workspace.js";
import {
	ensureFederationSchema,
	getFederationMembership,
	getFederationStats,
	getNetworkReputation,
	getRecentFederationSignals,
	hasFederationAccess,
	joinFederation,
	leaveFederation,
	redactFederationSignal,
} from "./federation.js";
import {
	DASHBOARD_COOKIE,
	DASHBOARD_SESSION_TTL_MS,
} from "./helpers/dashboard-session.js";
import {
	beginTotpEnrollment,
	hasActiveMfaFactor,
	listMfaFactors,
	revokeMfaFactor,
	verifyMfaChallenge,
	verifyTotpEnrollment,
} from "./mfa-authority.js";
import {
	buildActorSpotlight,
	buildNetworkOverview,
	buildThreatFeed,
} from "./network-dashboard.js";
import { renderNetworkDashboardHtml } from "./network-dashboard-ui.js";
import { buildPrivatePaymentAuditPack } from "./private-payment-audit-pack.js";
import type { IndependentAuditEvidence } from "./private-payment-audits.js";
import { PrivatePaymentPgRepository } from "./private-payment-pg.js";

/**
 * GET /federation/stats — Network-wide federation statistics.
 * Public (unauthenticated) — this is marketing data showing network health.
 */
app.get("/federation/stats", async (c) => {
	if (!FEDERATION_ENABLED)
		return errorResponse(c, 503, "Federation is disabled");
	const stats = await getFederationStats();
	return c.json({
		...stats,
		headline: `${stats.actorsPreBlockedThisWeek.toLocaleString()} actors flagged by the network this week`,
	});
});

/**
 * GET /federation/reputation/:actorId — Network-wide reputation for an actor.
 * Requires API key. Full feed access requires Platform/Enterprise tier.
 */
app.get("/federation/reputation/:actorId", requireApiKey, async (c) => {
	if (!FEDERATION_ENABLED)
		return errorResponse(c, 503, "Federation is disabled");
	const raw = c.req.param("actorId");
	const actorId = parseInt(raw, 10);
	if (!Number.isFinite(actorId) || actorId < 0)
		return errorResponse(c, 400, "Invalid actorId");
	const rep = await getNetworkReputation(actorId);
	return c.json(rep);
});

/**
 * POST /federation/join — Join the federation (opt-in to data sharing).
 * Requires API key + clientId query param identifying the proxy tenant.
 */
app.post("/federation/join", requireApiKey, async (c) => {
	if (!FEDERATION_ENABLED)
		return errorResponse(c, 503, "Federation is disabled");
	const clientId = c.req.query("clientId");
	if (!clientId) return errorResponse(c, 400, "clientId query param required");
	const client = await getProxyClient(clientId);
	if (!client) return errorResponse(c, 404, "Unknown clientId");
	{
		const deny = await requireClientOwnership(c, clientId);
		if (deny) return deny;
	}
	const body = await c.req.json().catch(() => ({}));
	if (body?.dataShareConsent !== true)
		return errorResponse(
			c,
			422,
			"Explicit dataShareConsent=true is required to join the federation",
		);
	const tier =
		body?.tier === "consumer"
			? "consumer"
			: body?.tier === "contributor"
				? "contributor"
				: "full";
	const membership = await joinFederation(
		clientId,
		tier,
		body.dataShareConsent,
	);
	return c.json({ ok: true, membership });
});

/**
 * POST /federation/leave — Leave the federation. Signals purged within 24h.
 */
app.post("/federation/leave", requireApiKey, async (c) => {
	if (!FEDERATION_ENABLED)
		return errorResponse(c, 503, "Federation is disabled");
	const clientId = c.req.query("clientId");
	if (!clientId) return errorResponse(c, 400, "clientId query param required");
	{
		const deny = await requireClientOwnership(c, clientId);
		if (deny) return deny;
	}
	await leaveFederation(clientId);
	return c.json({
		ok: true,
		message: "Left federation. Contributed signals will expire within 24h.",
	});
});

/**
 * GET /federation/membership — Check a tenant's federation membership.
 */
app.get("/federation/membership", requireApiKey, async (c) => {
	if (!FEDERATION_ENABLED)
		return errorResponse(c, 503, "Federation is disabled");
	const clientId = c.req.query("clientId");
	if (!clientId) return errorResponse(c, 400, "clientId query param required");
	{
		const deny = await requireClientOwnership(c, clientId);
		if (deny) return deny;
	}
	const membership = await getFederationMembership(clientId);
	return c.json({ membership: membership ?? null });
});

/**
 * GET /federation/feed — Recent cross-tenant threat signals.
 * Requires Platform/Enterprise tier (federation consume access).
 */
app.get("/federation/feed", requireApiKey, async (c) => {
	if (!FEDERATION_ENABLED)
		return errorResponse(c, 503, "Federation is disabled");
	const clientId = c.req.query("clientId");
	if (!clientId) return errorResponse(c, 400, "clientId query param required");
	{
		const deny = await requireClientOwnership(c, clientId);
		if (deny) return deny;
	}
	const hasAccess = await hasFederationAccess(clientId);
	if (!hasAccess) {
		return errorResponse(
			c,
			403,
			"Federation feed requires Platform or Enterprise tier",
			{
				upgrade:
					"Upgrade to Platform ($749/mo) for full federation access including the cross-tenant threat feed.",
			},
		);
	}
	const limit = Math.min(parseInt(c.req.query("limit") ?? "25", 10), 100);
	const signals = await getRecentFederationSignals(limit);
	return c.json({
		signals: signals.map(redactFederationSignal),
		count: signals.length,
	});
});

// ─── Network Dashboard ───────────────────────────────────────────────────────

/**
 * GET /network/overview — Full network dashboard data for a tenant.
 * Requires API key + clientId query param. The "Network" tab in the dashboard.
 *
 * Shows: federation stats, tenant value metrics, economic narrative.
 * This is where the flywheel becomes visible — "what the network did for you."
 */
app.get(
	"/network/overview",
	async (c, next) => {
		if (DEV_MODE) return next();
		if ((await consoleAuthState(c)).authed) return next();
		return requireApiKey(c, next);
	},
	async (c) => {
		if (!FEDERATION_ENABLED)
			return errorResponse(c, 503, "Federation is disabled");
		const clientId =
			c.req.query("clientId") ?? (DEV_MODE ? "demo-api" : undefined);
		if (!clientId)
			return errorResponse(c, 400, "clientId query param required");
		{
			const deny = await requireClientOwnership(c, clientId);
			if (deny) return deny;
		}
		const overview = await buildNetworkOverview(clientId);

		// HTML dashboard view (default). Add ?format=json for raw data.
		if (c.req.query("format") === "json") return c.json(overview);
		let clientName = clientId;
		try {
			clientName = (await getProxyClient(clientId))?.name ?? clientId;
		} catch {
			/* use clientId as fallback */
		}
		const threats = await buildThreatFeed(clientId, 15).catch(() => []);
		const liveEvents = recentEventsList(100).filter(
			(event) => event.clientId === clientId,
		);
		const requestedView = c.req.query("view");
		const view = ["traffic", "network", "threats"].includes(requestedView ?? "")
			? (requestedView as "traffic" | "network" | "threats")
			: "traffic";
		const auth = await consoleAuthState(c);
		const title =
			view === "traffic"
				? "Live traffic"
				: view === "network"
					? "Network signal"
					: "Threat feed";
		const subtitle =
			view === "traffic"
				? "Actor decisions, reputation evidence, and receipts"
				: view === "network"
					? "Privacy-preserving cross-tenant reputation context"
					: "Actor deterioration backed by network evidence";
		return c.html(
			renderConsoleShell({
				active:
					view === "traffic"
						? "live"
						: view === "network"
							? "network"
							: "threats",
				authed: auth.authed,
				clientId,
				title,
				subtitle,
				body: renderNetworkDashboardHtml(overview, threats, clientName, {
					clientId,
					view,
					liveEvents,
				}),
				userLabel: auth.user?.email ?? auth.user?.id,
			}),
		);
	},
);

// ─── Client Console ───────────────────────────────────────────────────────────
// Unified shell. Public/anon shows the wedge (Probe/Domains); client-only
// sections lock behind a dashboard session. Deep surfaces keep their own
// rendering and are linked from the nav — no rewrite, security stays at the
// existing route guards.

async function consoleAuthState(c: Context<HonoEnv>): Promise<{
	authed: boolean;
	clientId?: string;
	principalId?: string;
	user?: User;
}> {
	const apiKey = c.req.header("x-api-key");
	const apiUser = apiKey ? await getUserByKeyAuthoritative(apiKey) : undefined;
	const session = await readAuthSession(getCookie(c, DASHBOARD_COOKIE));
	const user =
		apiUser ??
		(session ? await getUserByIdAuthoritative(session.userId) : undefined);
	if (user) c.set("user", user);
	const authed = Boolean(user);
	const requestedClientId = c.req.query("clientId");
	const clientId =
		authed &&
		requestedClientId &&
		(await callerOwnsClient(c, requestedClientId))
			? requestedClientId
			: undefined;
	return {
		authed,
		clientId,
		principalId: user ? `user:${user.id}` : undefined,
		user,
	};
}

function escapeConsoleHtml(value: unknown): string {
	return String(value ?? "").replace(
		/[&<>"']/g,
		(character) =>
			({
				"&": "&amp;",
				"<": "&lt;",
				">": "&gt;",
				'"': "&quot;",
				"'": "&#39;",
			})[character] as string,
	);
}

async function consoleSessionRequired(c: Context<HonoEnv>): Promise<{
	principalId: string;
	user: User;
} | null> {
	const auth = await consoleAuthState(c);
	return auth.user && auth.principalId
		? { user: auth.user, principalId: auth.principalId }
		: null;
}

async function parseConsoleBody(
	c: Context<HonoEnv>,
): Promise<Record<string, string | File>> {
	return c.req.parseBody().catch(() => ({}));
}

function creditConsoleRedirect(
	c: Context<HonoEnv>,
	organizationId: string,
	message: string,
	tone: "notice" | "error" = "notice",
): Response {
	const query = new URLSearchParams({
		organizationId,
		view: "operations",
		[tone]: message,
	});
	return c.redirect(`/console/credit?${query}`, 303);
}

app.use("/console/*", async (c, next) => {
	const path = new URL(c.req.url).pathname;
	if (
		path === "/console/signin" ||
		path === "/console/session" ||
		path === "/console/mfa" ||
		path === "/console/logout"
	)
		return next();
	const token = getCookie(c, DASHBOARD_COOKIE);
	const session = await readAuthSession(token);
	if (
		session &&
		process.env.DATABASE_URL?.trim() &&
		(await hasActiveMfaFactor(session.userId)) &&
		session.assuranceLevel !== "aal2"
	)
		return c.redirect("/console/mfa", 303);
	return next();
});

app.get("/console/signin", async (c) => {
	const auth = await consoleAuthState(c);
	if (auth.authed) return c.redirect("/console/credit", 303);
	const error = c.req.query("error");
	return c.html(
		renderConsoleShell({
			active: "credit",
			authed: false,
			title: "Client sign in",
			subtitle:
				"Use your Reputation API key to open the secure operations console",
			body: `<section class="auth-shell"><div class="auth-card"><div class="auth-kicker">Lender operations</div><h2>Open your control room</h2><p>Your API key is exchanged for an encrypted, HTTP-only session cookie. It is never written to browser storage.</p>${error ? `<div class="form-alert form-alert--error">${escapeConsoleHtml(error)}</div>` : ""}<form method="post" action="/console/session" class="console-form"><label><span>Reputation API key</span><input name="apiKey" type="password" autocomplete="current-password" required placeholder="rep_••••••••••••••••"></label><button class="btn" type="submit">Continue to workspace</button></form><p class="auth-foot">Need an account? Create one through <code>POST /auth/register</code>, then return here with the issued key.</p></div></section>`,
		}),
	);
});

app.post("/console/session", async (c) => {
	const ip = extractClientIp(c, TRUST_PROXY);
	const locked = await authLockoutRejectIfLocked(c, () => ip);
	if (locked) return locked;
	const body = await parseConsoleBody(c);
	const apiKey = typeof body.apiKey === "string" ? body.apiKey.trim() : "";
	const user = apiKey ? await getUserByKeyAuthoritative(apiKey) : undefined;
	if (!user || (!DEV_MODE && !user.emailVerified)) {
		await authLockoutRecordFailure(ip);
		return c.redirect(
			`/console/signin?error=${encodeURIComponent("Invalid or inactive API key")}`,
			303,
		);
	}
	await authLockoutClear(ip);
	const issued = await issueAuthSession({
		userId: user.id,
		authMethod: user.authMethod === "privy" ? "privy" : "api_key",
		ip,
		userAgent: c.req.header("user-agent"),
	});
	setCookie(c, DASHBOARD_COOKIE, issued.token, {
		httpOnly: true,
		secure: !DEV_MODE,
		sameSite: "Strict",
		path: "/",
		maxAge: Math.floor(DASHBOARD_SESSION_TTL_MS / 1_000),
	});
	const mfaRequired =
		Boolean(process.env.DATABASE_URL?.trim()) &&
		(await hasActiveMfaFactor(user.id));
	return c.redirect(mfaRequired ? "/console/mfa" : "/console/credit", 303);
});

app.get("/console/mfa", async (c) => {
	const token = getCookie(c, DASHBOARD_COOKIE);
	const session = await readAuthSession(token, { touch: false });
	if (!session) return c.redirect("/console/signin", 303);
	if (!(await hasActiveMfaFactor(session.userId)))
		return c.redirect("/console/credit", 303);
	if (session.assuranceLevel === "aal2")
		return c.redirect("/console/credit", 303);
	const error = c.req.query("error");
	return c.html(
		renderConsoleShell({
			active: "credit",
			authed: false,
			title: "Security verification",
			subtitle: "Confirm your second factor before opening operations",
			body: `<section class="auth-shell"><div class="auth-card"><div class="auth-kicker">Step-up authentication</div><h2>Enter your verification code</h2><p>Use the six-digit code from your authenticator, or one unused recovery code.</p>${error ? `<div class="form-alert form-alert--error">${escapeConsoleHtml(error)}</div>` : ""}<form method="post" action="/console/mfa" class="console-form"><label><span>Verification code</span><input name="code" inputmode="numeric" autocomplete="one-time-code" required maxlength="40" placeholder="123456"></label><button class="btn" type="submit">Verify and continue</button></form></div></section>`,
		}),
	);
});

app.post("/console/mfa", async (c) => {
	const token = getCookie(c, DASHBOARD_COOKIE);
	const session = await readAuthSession(token, { touch: false });
	if (!token || !session) return c.redirect("/console/signin", 303);
	const ip = extractClientIp(c, TRUST_PROXY);
	const locked = await authLockoutRejectIfLocked(c, () => ip);
	if (locked) return locked;
	const body = await parseConsoleBody(c);
	const code = typeof body.code === "string" ? body.code.trim() : "";
	const proof = code
		? await verifyMfaChallenge({
				userId: session.userId,
				code,
				actorRef: `user:${session.userId}`,
			})
		: null;
	if (!proof) {
		await authLockoutRecordFailure(ip);
		return c.redirect(
			`/console/mfa?error=${encodeURIComponent("Invalid or already-used verification code")}`,
			303,
		);
	}
	const elevated = await markAuthSessionMfaVerified(token, session.userId);
	if (!elevated) return c.redirect("/console/signin", 303);
	await authLockoutClear(ip);
	return c.redirect("/console/credit", 303);
});

app.post("/console/logout", async (c) => {
	const token = getCookie(c, DASHBOARD_COOKIE);
	const session = await readAuthSession(token, { touch: false });
	await revokeAuthSession(token, {
		actorRef: session ? `user:${session.userId}` : "system:logout",
		reason: "user logout",
	});
	deleteCookie(c, DASHBOARD_COOKIE, { path: "/", secure: !DEV_MODE });
	return c.redirect("/console/signin", 303);
});

app.post("/console/session/rotate", async (c) => {
	const token = getCookie(c, DASHBOARD_COOKIE);
	const session = await readAuthSession(token, { touch: false });
	if (!token || !session) return c.redirect("/console/signin", 303);
	const rotated = await rotateAuthSession(token, {
		actorRef: `user:${session.userId}`,
		ip: extractClientIp(c, TRUST_PROXY),
		userAgent: c.req.header("user-agent"),
	});
	if (!rotated) return c.redirect("/console/signin", 303);
	setCookie(c, DASHBOARD_COOKIE, rotated.token, {
		httpOnly: true,
		secure: !DEV_MODE,
		sameSite: "Strict",
		path: "/",
		maxAge: Math.floor(DASHBOARD_SESSION_TTL_MS / 1_000),
	});
	return c.redirect(c.req.header("referer") ?? "/console/credit", 303);
});

app.get("/auth/sessions", requireApiKey, async (c) => {
	const user = c.get("user") as User | undefined;
	if (!user) return errorResponse(c, 401, "Authenticated user required");
	return c.json({ sessions: await listUserAuthSessions(user.id) });
});

app.post("/auth/sessions/revoke-all", requireApiKey, async (c) => {
	const user = c.get("user") as User | undefined;
	if (!user) return errorResponse(c, 401, "Authenticated user required");
	const body = await c.req.json().catch(() => ({}));
	const reason =
		typeof body.reason === "string" && body.reason.trim()
			? body.reason.trim()
			: "user requested global session revocation";
	const revoked = await revokeUserSessions({
		userId: user.id,
		actorRef: `user:${user.id}`,
		reason,
	});
	return c.json({ status: "revoked", count: revoked });
});

app.get("/auth/mfa", requireApiKey, async (c) => {
	const user = c.get("user") as User | undefined;
	if (!user) return errorResponse(c, 401, "Authenticated user required");
	return c.json({
		active: await hasActiveMfaFactor(user.id),
		factors: await listMfaFactors(user.id),
	});
});

app.post("/auth/mfa/totp/enroll", requireApiKey, async (c) => {
	const user = c.get("user") as User | undefined;
	if (!user) return errorResponse(c, 401, "Authenticated user required");
	const body = await c.req.json().catch(() => ({}));
	const label =
		typeof body.label === "string" ? body.label.slice(0, 80) : undefined;
	try {
		const enrollment = await beginTotpEnrollment({
			userId: user.id,
			actorRef: `user:${user.id}`,
			issuer: "Reputation API",
			accountName: user.email ?? user.id,
			label,
		});
		return c.json(
			{
				factor: enrollment.factor,
				secret: enrollment.secret,
				otpauthUri: enrollment.otpauthUri,
				note: "The secret is shown only during pending enrollment. Verify one authenticator code to activate MFA.",
			},
			201,
		);
	} catch (error) {
		return errorResponse(c, 409, getErrorMessage(error));
	}
});

app.post("/auth/mfa/totp/verify", requireApiKey, async (c) => {
	const user = c.get("user") as User | undefined;
	if (!user) return errorResponse(c, 401, "Authenticated user required");
	const body = await c.req.json().catch(() => ({}));
	const parsed = z
		.object({
			factorId: z.string().uuid(),
			code: z.string().regex(/^\d{6}$/),
		})
		.safeParse(body);
	if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());
	const verified = await verifyTotpEnrollment({
		userId: user.id,
		factorId: parsed.data.factorId,
		code: parsed.data.code,
		actorRef: `user:${user.id}`,
	});
	if (!verified) return errorResponse(c, 401, "Invalid MFA enrollment code");
	return c.json({
		status: "active",
		factor: verified.factor,
		recoveryCodes: verified.recoveryCodes,
		note: "Store these recovery codes now. They are shown only once and each can be used only once.",
	});
});

app.post("/auth/mfa/revoke", requireApiKey, async (c) => {
	const user = c.get("user") as User | undefined;
	if (!user) return errorResponse(c, 401, "Authenticated user required");
	const body = await c.req.json().catch(() => ({}));
	const parsed = z
		.object({ factorId: z.string().uuid(), code: z.string().min(6).max(40) })
		.safeParse(body);
	if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());
	const revoked = await revokeMfaFactor({
		userId: user.id,
		factorId: parsed.data.factorId,
		actorRef: `user:${user.id}`,
		proofCode: parsed.data.code,
	});
	if (!revoked) return errorResponse(c, 401, "MFA proof failed");
	await revokeUserSessions({
		userId: user.id,
		actorRef: `user:${user.id}`,
		reason: "MFA factor revoked",
	});
	return c.json({ status: "revoked", factorId: parsed.data.factorId });
});

app.post("/console/organizations", async (c) => {
	const session = await consoleSessionRequired(c);
	if (!session) return c.redirect("/console/signin", 303);
	const body = await c.req.parseBody().catch(() => ({}));
	const parsed = z
		.object({
			organizationId: z
				.string()
				.trim()
				.min(3)
				.max(80)
				.regex(/^[a-z0-9][a-z0-9-]*[a-z0-9]$/),
		})
		.safeParse(body);
	if (!parsed.success)
		return c.redirect(
			`/console/credit?error=${encodeURIComponent("Use a lowercase organization ID such as northstar-credit")}`,
			303,
		);
	try {
		await grantCustodyMembership({
			organizationId: parsed.data.organizationId,
			principalId: session.principalId,
			roles: [
				"organization_admin",
				"provider_admin",
				"asset_operator",
				"credit_originator",
				"compliance_officer",
				"policy_approver",
				"model_creator",
			],
			grantedByPrincipalId: session.principalId,
			bootstrap: true,
		});
		return creditConsoleRedirect(
			c,
			parsed.data.organizationId,
			"Organization created. Add independent approvers before requesting funding.",
		);
	} catch (error) {
		return c.redirect(
			`/console/credit?error=${encodeURIComponent(getErrorMessage(error))}`,
			303,
		);
	}
});

async function consoleOperationContext(
	c: Context<HonoEnv>,
	organizationId: string,
	role: CustodyAuthorityRole,
): Promise<{ principalId: string; user: User } | { error: Response }> {
	if (process.env.CUSTODY_LIVE_MODE === "true")
		return {
			error: errorResponse(
				c,
				503,
				"Live console mutations are disabled until PostgreSQL command authority, provider integrations, legal opinions, and independent audits are complete.",
			),
		};
	const session = await consoleSessionRequired(c);
	if (!session) return { error: c.redirect("/console/signin", 303) };
	try {
		await requireCustodyAuthority(session.principalId, organizationId, role);
		return session;
	} catch (error) {
		return {
			error: creditConsoleRedirect(
				c,
				organizationId,
				getErrorMessage(error),
				"error",
			),
		};
	}
}

function commaList(value: unknown): string[] {
	return typeof value === "string"
		? value
				.split(",")
				.map((item) => item.trim())
				.filter(Boolean)
		: [];
}

function dollarsToCents(value: unknown): number {
	const amount = typeof value === "string" ? Number(value) : Number.NaN;
	return Number.isFinite(amount) ? Math.round(amount * 100) : Number.NaN;
}

app.post("/console/credit/members", async (c) => {
	const body = await parseConsoleBody(c);
	const organizationId = String(body.organizationId ?? "").trim();
	const context = await consoleOperationContext(
		c,
		organizationId,
		"organization_admin",
	);
	if ("error" in context) return context.error;
	const email = String(body.email ?? "").trim();
	const invitedUser = await getUserByEmailAuthoritative(email);
	const roles = commaList(body.roles).filter((role) =>
		(CUSTODY_AUTHORITY_ROLES as readonly string[]).includes(role),
	) as CustodyAuthorityRole[];
	if (!invitedUser || roles.length === 0)
		return creditConsoleRedirect(
			c,
			organizationId,
			"The invitee must already have a Reputation API account and at least one valid role.",
			"error",
		);
	try {
		await grantCustodyMembership({
			organizationId,
			principalId: `user:${invitedUser.id}`,
			roles,
			grantedByPrincipalId: context.principalId,
		});
		return creditConsoleRedirect(
			c,
			organizationId,
			`${email} added to the organization.`,
		);
	} catch (error) {
		return creditConsoleRedirect(
			c,
			organizationId,
			getErrorMessage(error),
			"error",
		);
	}
});

app.post("/console/credit/assets", async (c) => {
	const body = await parseConsoleBody(c);
	const organizationId = String(body.organizationId ?? "").trim();
	const context = await consoleOperationContext(
		c,
		organizationId,
		"asset_operator",
	);
	if ("error" in context) return context.error;
	const parsed = AssetPassportSchema.safeParse({
		organizationId,
		assetClass: String(body.assetClass ?? "").trim(),
		jurisdiction: String(body.jurisdiction ?? "")
			.trim()
			.toUpperCase(),
		description: String(body.description ?? "").trim(),
		serialOrTitleRefHash:
			String(body.serialOrTitleRefHash ?? "").trim() || undefined,
		physicalLocationRef:
			String(body.physicalLocationRef ?? "").trim() || undefined,
		spvComplianceRefHash: String(body.spvComplianceRefHash ?? "").trim(),
	});
	if (!parsed.success)
		return creditConsoleRedirect(
			c,
			organizationId,
			parsed.error.issues[0]?.message ?? "Invalid asset passport",
			"error",
		);
	try {
		const asset = await createAssetPassport({
			...parsed.data,
			createdBy: context.principalId,
		});
		const query = new URLSearchParams({
			organizationId,
			view: "workflow",
			assetId: asset.assetId,
			notice:
				"Asset passport created. Complete evidence gates before committee.",
		});
		return c.redirect(`/console/credit?${query}`, 303);
	} catch (error) {
		return creditConsoleRedirect(
			c,
			organizationId,
			getErrorMessage(error),
			"error",
		);
	}
});

app.post("/console/credit/providers", async (c) => {
	const body = await parseConsoleBody(c);
	const organizationId = String(body.organizationId ?? "").trim();
	const context = await consoleOperationContext(
		c,
		organizationId,
		"provider_admin",
	);
	if ("error" in context) return context.error;
	const parsed = ProviderSchema.safeParse({
		organizationId,
		name: String(body.name ?? "").trim(),
		roles: commaList(body.roles),
		jurisdictions: commaList(body.jurisdictions).map((item) =>
			item.toUpperCase(),
		),
		publicKeyPem: String(body.publicKeyPem ?? "").trim(),
		complianceSubjectRefHash: String(
			body.complianceSubjectRefHash ?? "",
		).trim(),
		legalEntityRefHash: String(body.legalEntityRefHash ?? "").trim(),
	});
	if (!parsed.success)
		return creditConsoleRedirect(
			c,
			organizationId,
			parsed.error.issues[0]?.message ?? "Invalid provider",
			"error",
		);
	try {
		await registerProvider(parsed.data);
		return creditConsoleRedirect(
			c,
			organizationId,
			`${parsed.data.name} registered as a verification provider.`,
		);
	} catch (error) {
		return creditConsoleRedirect(
			c,
			organizationId,
			getErrorMessage(error),
			"error",
		);
	}
});

app.post("/console/credit/compliance", async (c) => {
	const body = await parseConsoleBody(c);
	const organizationId = String(body.organizationId ?? "").trim();
	const context = await consoleOperationContext(
		c,
		organizationId,
		"compliance_officer",
	);
	if ("error" in context) return context.error;
	const parsed = ComplianceCaseSchema.safeParse({
		organizationId,
		subjectType: body.subjectType,
		subjectRefHash: String(body.subjectRefHash ?? "").trim(),
		jurisdiction: String(body.jurisdiction ?? "")
			.trim()
			.toUpperCase(),
		caseType: body.caseType,
		providerRef: String(body.providerRef ?? "").trim() || undefined,
	});
	if (!parsed.success)
		return creditConsoleRedirect(
			c,
			organizationId,
			parsed.error.issues[0]?.message ?? "Invalid compliance case",
			"error",
		);
	try {
		await openComplianceCase(parsed.data);
		return creditConsoleRedirect(
			c,
			organizationId,
			"Compliance case opened for independent review.",
		);
	} catch (error) {
		return creditConsoleRedirect(
			c,
			organizationId,
			getErrorMessage(error),
			"error",
		);
	}
});

app.post("/console/credit/assets/:assetId/transition", async (c) => {
	const body = await parseConsoleBody(c);
	const organizationId = String(body.organizationId ?? "").trim();
	const context = await consoleOperationContext(
		c,
		organizationId,
		"asset_operator",
	);
	if ("error" in context) return context.error;
	const passport = getAssetPassport(c.req.param("assetId"));
	if (!passport || passport.asset.organizationId !== organizationId)
		return creditConsoleRedirect(
			c,
			organizationId,
			"Asset passport not found in this organization.",
			"error",
		);
	const parsed = TransitionSchema.safeParse({
		toState: body.toState,
		reason: String(body.reason ?? "").trim(),
	});
	if (!parsed.success)
		return creditConsoleRedirect(
			c,
			organizationId,
			parsed.error.issues[0]?.message ?? "Invalid transition",
			"error",
		);
	try {
		await transitionAsset(c.req.param("assetId"), parsed.data.toState, {
			actorRef: context.principalId,
			reason: parsed.data.reason,
		});
		return creditConsoleRedirect(
			c,
			organizationId,
			`Asset advanced to ${parsed.data.toState}.`,
		);
	} catch (error) {
		return creditConsoleRedirect(
			c,
			organizationId,
			getErrorMessage(error),
			"error",
		);
	}
});

app.post("/console/credit/proposals", async (c) => {
	const body = await parseConsoleBody(c);
	const organizationId = String(body.organizationId ?? "").trim();
	const context = await consoleOperationContext(
		c,
		organizationId,
		"credit_originator",
	);
	if ("error" in context) return context.error;
	const assetId = String(body.assetId ?? "").trim();
	const passport = getAssetPassport(assetId);
	if (!passport || passport.asset.organizationId !== organizationId)
		return creditConsoleRedirect(
			c,
			organizationId,
			"Asset passport not found in this organization.",
			"error",
		);
	const borrowerType = body.borrowerType;
	const parsed = CreditProposalSchema.safeParse({
		organizationId,
		borrowerRef: String(body.borrowerRef ?? "").trim(),
		borrowerComplianceRefHash: String(
			body.borrowerComplianceRefHash ?? "",
		).trim(),
		beneficialOwnerComplianceRefHashes: commaList(
			body.beneficialOwnerComplianceRefHashes,
		),
		borrowerType,
		borrowerAgentId:
			borrowerType === "agent" ? Number(body.borrowerAgentId) : undefined,
		securityClientId: String(body.securityClientId ?? "").trim() || undefined,
		requestedPrincipalCents: dollarsToCents(body.requestedPrincipal),
		aprBps: Math.round(Number(body.aprPercent) * 100),
		originationFeeCents: dollarsToCents(body.originationFee || "0"),
		scheduledPaymentCount: Number(body.scheduledPaymentCount),
		currency: String(body.currency ?? "USD")
			.trim()
			.toUpperCase(),
		durationDays: Number(body.durationDays),
		jurisdiction: passport.asset.jurisdiction,
		expiresAt: new Date(Date.now() + 7 * 86_400_000).toISOString(),
	});
	if (!parsed.success)
		return creditConsoleRedirect(
			c,
			organizationId,
			parsed.error.issues[0]?.message ?? "Invalid proposal",
			"error",
		);
	try {
		const policy = getActiveCustodyPolicy(
			passport.asset.assetClass,
			passport.asset.jurisdiction,
			organizationId,
		);
		if (
			parsed.data.durationDays > policy.maxDurationDays ||
			parsed.data.requestedPrincipalCents > policy.maxPrincipalCents ||
			parsed.data.aprBps < (policy.minAprBps ?? 1_200) ||
			parsed.data.aprBps > (policy.maxAprBps ?? 2_400)
		)
			throw new Error(`Terms fall outside active policy ${policy.version}`);
		const securityAssessment =
			parsed.data.borrowerType === "agent" &&
			parsed.data.borrowerAgentId !== undefined
				? await assessAgentCreditSecurity(
						parsed.data.borrowerAgentId,
						parsed.data.securityClientId,
					)
				: undefined;
		await createCreditProposal({
			assetId,
			...parsed.data,
			proposedBy: context.principalId,
			underwritingPolicyId: policy.policyId,
			underwritingPolicyVersion: policy.version,
			securityAssessment,
		});
		return creditConsoleRedirect(
			c,
			organizationId,
			"Credit proposal created and routed to the five-person committee.",
		);
	} catch (error) {
		return creditConsoleRedirect(
			c,
			organizationId,
			getErrorMessage(error),
			"error",
		);
	}
});

app.post("/console/credit/proposals/:proposalId/decision", async (c) => {
	const body = await parseConsoleBody(c);
	const organizationId = String(body.organizationId ?? "").trim();
	const parsed = CommitteeDecisionSchema.safeParse({
		role: body.role,
		decision: body.decision,
		notes: String(body.notes ?? "").trim() || undefined,
	});
	if (!parsed.success)
		return creditConsoleRedirect(
			c,
			organizationId,
			parsed.error.issues[0]?.message ?? "Invalid decision",
			"error",
		);
	const context = await consoleOperationContext(
		c,
		organizationId,
		parsed.data.role,
	);
	if ("error" in context) return context.error;
	const proposal = getCreditProposal(c.req.param("proposalId"));
	if (!proposal || proposal.organizationId !== organizationId)
		return creditConsoleRedirect(
			c,
			organizationId,
			"Credit proposal not found in this organization.",
			"error",
		);
	try {
		await decideCreditProposal(c.req.param("proposalId"), {
			...parsed.data,
			actorRef: context.principalId,
		});
		return creditConsoleRedirect(
			c,
			organizationId,
			`Committee decision recorded for ${parsed.data.role}.`,
		);
	} catch (error) {
		return creditConsoleRedirect(
			c,
			organizationId,
			getErrorMessage(error),
			"error",
		);
	}
});

app.post("/console/credit/loans/:loanId/service", async (c) => {
	const body = await parseConsoleBody(c);
	const organizationId = String(body.organizationId ?? "").trim();
	const context = await consoleOperationContext(c, organizationId, "servicer");
	if ("error" in context) return context.error;
	const loan = getLoan(c.req.param("loanId"));
	if (!loan || loan.loan.organizationId !== organizationId)
		return creditConsoleRedirect(
			c,
			organizationId,
			"Facility not found in this organization.",
			"error",
		);
	const command = String(body.command ?? "");
	if (
		![
			"accrue_interest",
			"assess_fee",
			"repay",
			"default",
			"recover",
			"expense",
			"write_off",
		].includes(command)
	)
		return creditConsoleRedirect(
			c,
			organizationId,
			"Unknown servicing command.",
			"error",
		);
	const rawAmount = String(body.amount ?? "").trim();
	const parsed = LoanServicingSchema.safeParse({
		amountCents: rawAmount ? dollarsToCents(rawAmount) : undefined,
		idempotencyKey: String(body.idempotencyKey ?? "").trim(),
		externalSettlementRef:
			String(body.externalSettlementRef ?? "").trim() || undefined,
	});
	if (!parsed.success)
		return creditConsoleRedirect(
			c,
			organizationId,
			parsed.error.issues[0]?.message ?? "Invalid servicing command",
			"error",
		);
	try {
		const serviced = await serviceLoan({
			loanId: c.req.param("loanId"),
			command: command as LoanServicingCommand["command"],
			...parsed.data,
			actorRef: context.principalId,
		});
		await recordShadowLoanOutcome(serviced.loan).catch(() => undefined);
		return creditConsoleRedirect(
			c,
			organizationId,
			`Loan servicing command ${command.replaceAll("_", " ")} posted.`,
		);
	} catch (error) {
		return creditConsoleRedirect(
			c,
			organizationId,
			getErrorMessage(error),
			"error",
		);
	}
});

app.get("/console", async (c) => {
	const { authed, clientId } = await consoleAuthState(c);
	// Only render tenant network data when the caller demonstrably owns the
	// clientId. The dashboard session is not yet tenant-bound, so a generic
	// session + guessed clientId must NOT leak another tenant's posture —
	// degrade silently to the anonymous wedge view instead.
	let overview: Awaited<ReturnType<typeof buildNetworkOverview>> | null = null;
	if (authed && FEDERATION_ENABLED && clientId) {
		overview = await buildNetworkOverview(clientId).catch(() => null);
	}
	const fedStats = FEDERATION_ENABLED
		? await getFederationStats().catch(() => null)
		: null;
	return c.html(
		renderConsoleShell({
			active: "home",
			authed,
			clientId,
			title: "Home",
			subtitle: authed
				? "Live protection posture"
				: "Get started — no account needed",
			body: renderConsoleHome(overview, fedStats),
		}),
	);
});

app.get("/console/credit", async (c) => {
	const { authed, clientId, principalId, user } = await consoleAuthState(c);
	if (!authed) return c.redirect("/console/signin", 303);
	const requestedOrganizationId = c.req.query("organizationId")?.trim();
	if (!requestedOrganizationId && principalId) {
		const memberships = (
			await listCustodyMemberships(undefined, principalId)
		).filter((membership) => membership.status === "active");
		if (memberships.length === 1)
			return c.redirect(
				`/console/credit?organizationId=${encodeURIComponent(memberships[0].organizationId)}`,
				303,
			);
		const choices = memberships
			.map(
				(membership) =>
					`<a class="org-choice" href="/console/credit?organizationId=${encodeURIComponent(membership.organizationId)}"><span>${escapeConsoleHtml(membership.organizationId)}</span><small>${membership.roles.length} assigned roles</small><b>Open →</b></a>`,
			)
			.join("");
		const error = c.req.query("error");
		return c.html(
			renderConsoleShell({
				active: "credit",
				authed,
				clientId,
				title: "Credit operations",
				subtitle:
					"Choose an organization or establish a new controlled workspace",
				body: `<section class="org-start"><div class="org-start__intro"><div class="auth-kicker">Organization authority</div><h2>${memberships.length ? "Choose a lender workspace" : "Establish your lender workspace"}</h2><p>Every asset, provider, borrower, committee decision, and ledger entry is isolated to one organization.</p>${error ? `<div class="form-alert form-alert--error">${escapeConsoleHtml(error)}</div>` : ""}</div>${choices ? `<div class="org-list">${choices}</div>` : ""}<form method="post" action="/console/organizations" class="org-create console-form"><label><span>New organization ID</span><input name="organizationId" required pattern="[a-z0-9][a-z0-9-]*[a-z0-9]" placeholder="northstar-credit"><small>Permanent lowercase identifier used in policies, evidence, and audit records.</small></label><button class="btn" type="submit">Create controlled workspace</button></form></section>`,
				userLabel: user?.email ?? user?.id,
			}),
		);
	}
	const scope = await custodyOrganizationQuery(c);
	if ("error" in scope) return scope.error;
	const snapshot = await getCustodyWorkspaceSnapshot(scope.organizationId);
	const membership = principalId
		? await activeCustodyMembership(principalId, scope.organizationId)
		: null;
	return c.html(
		renderConsoleShell({
			active: "credit",
			authed,
			clientId,
			title: "Credit workspace",
			subtitle:
				"Collateral, custody, committee, servicing, compliance, and agent security",
			body: renderCreditWorkspace(snapshot, c.req.query("assetId"), {
				organizationId: scope.organizationId,
				roles: membership?.roles ?? [],
				view: c.req.query("view"),
				notice: c.req.query("notice"),
				error: c.req.query("error"),
			}),
			userLabel: user?.email ?? user?.id,
			organizationId: scope.organizationId,
		}),
	);
});

app.get("/console/credit/reports/:kind", async (c) => {
	const { authed } = await consoleAuthState(c);
	if (!authed)
		return errorResponse(c, 401, "Sign in to download credit reports");
	const parsed = WorkspaceReportKindSchema.safeParse(c.req.param("kind"));
	if (!parsed.success)
		return errorResponse(c, 400, "Unknown custody report kind");
	const scope = await custodyOrganizationQuery(c);
	if ("error" in scope) return scope.error;
	c.header("content-type", "text/csv; charset=utf-8");
	c.header(
		"content-disposition",
		`attachment; filename="custody-${parsed.data}-${new Date().toISOString().slice(0, 10)}.csv"`,
	);
	return c.body(
		await renderCustodyWorkspaceReport(parsed.data, scope.organizationId),
	);
});

app.get("/console/receipts", async (c) => {
	const { authed, clientId, user } = await consoleAuthState(c);
	if (!authed || !user) return c.redirect("/console/signin", 303);
	const organizationId = c.req.query("organizationId")?.trim();
	if (organizationId) {
		const denied = await requireCustodyOrganizationAccess(c, organizationId);
		if (denied) return denied;
	}
	const proxyAuthority = await proxyOrganizationForRequest(c, organizationId);
	if (proxyAuthority instanceof Response) return proxyAuthority;
	const ownedTenantIds = new Set(
		(await listProxyClients(proxyAuthority.actor)).map(
			(client) => client.clientId,
		),
	);
	const decision = z
		.enum(["allow", "observe", "challenge", "block"])
		.safeParse(c.req.query("decision"));
	const limit = Math.min(
		100,
		Math.max(1, Number.parseInt(c.req.query("limit") ?? "50", 10) || 50),
	);
	const receipts = (await listReceiptsForTenants([...ownedTenantIds], 1_000))
		.filter(
			(receipt) =>
				!decision.success || receipt.payload.decision === decision.data,
		)
		.slice(0, limit);
	return c.html(
		renderConsoleShell({
			active: "receipts",
			authed: true,
			clientId,
			organizationId,
			userLabel: user.email ?? user.id,
			title: "Trust receipts",
			subtitle: "Signed, content-free evidence for every policy decision",
			body: renderConsoleReceipts({
				rows: receipts.map((receipt) => ({
					receipt,
					verified: verifySignedReceipt(receipt),
				})),
				tenantCount: ownedTenantIds.size,
				decision: decision.success ? decision.data : undefined,
				limit,
				organizationId,
			}),
		}),
	);
});

app.get("/console/private-payments", async (c) => {
	const { authed, clientId, principalId, user } = await consoleAuthState(c);
	if (!authed || !user) return c.redirect("/console/signin", 303);
	const organizationId = c.req.query("organizationId")?.trim();
	if (!organizationId) {
		return c.html(
			renderConsoleShell({
				active: "private-payments",
				authed: true,
				clientId,
				title: "Private payments",
				subtitle: "Open a tenant-isolated treasury workspace",
				body: `<section class="org-start"><div class="org-start__intro"><div class="auth-kicker">Confidential treasury</div><h2>Open a private-payment workspace</h2><p>Enter an organization where your authenticated principal has an active custody membership.</p></div><form method="get" action="/console/private-payments" class="org-create console-form"><label><span>Organization ID</span><input name="organizationId" required autocomplete="organization" placeholder="northstar-credit"></label><button class="btn" type="submit">Open treasury workspace</button></form></section>`,
				userLabel: user.email ?? user.id,
			}),
		);
	}
	const denied = await requireCustodyOrganizationAccess(c, organizationId);
	if (denied) return denied;
	let auditEvidence: IndependentAuditEvidence[] | undefined;
	const pool = await getPgPool();
	if (pool && principalId) {
		try {
			const repository = new PrivatePaymentPgRepository(pool);
			await repository.initialize();
			auditEvidence = await repository.listAuditEvidence({
				organizationId,
				principalId,
			});
		} catch (error) {
			return c.html(
				renderConsoleShell({
					active: "private-payments",
					authed: true,
					clientId,
					organizationId,
					userLabel: user.email ?? user.id,
					title: "Private payments",
					subtitle: "Treasury evidence store unavailable",
					body: `<section class="panel"><h2>Private-payment audit data failed closed</h2><p>${escapeConsoleHtml(getErrorMessage(error))}</p></section>`,
				}),
				503,
			);
		}
	}
	const snapshot = createPrivatePaymentOperationsSnapshot(organizationId, {
		auditEvidence,
		asOf: new Date().toISOString(),
	});
	return c.html(
		renderConsoleShell({
			active: "private-payments",
			authed: true,
			clientId,
			organizationId,
			userLabel: user.email ?? user.id,
			title: "Private payments",
			subtitle: "ISO 20022, proofs, disclosure, finality, and reconciliation",
			body: renderPrivatePaymentWorkspace(snapshot),
		}),
	);
});

app.get("/console/private-payments/audit-pack.json", async (c) => {
	const { authed, user } = await consoleAuthState(c);
	if (!authed || !user) return c.redirect("/console/signin", 303);
	const organizationId = c.req.query("organizationId")?.trim();
	if (!organizationId)
		return errorResponse(c, 422, "organizationId query parameter is required");
	const denied = await requireCustodyOrganizationAccess(c, organizationId);
	if (denied) return denied;
	const requestedRelease = c.req.query("releaseId")?.trim();
	if (requestedRelease && !/^[A-Za-z0-9._-]{1,96}$/.test(requestedRelease))
		return errorResponse(c, 422, "releaseId format is invalid");
	const generatedAt = new Date().toISOString();
	const safeOrganizationId = organizationId
		.replace(/[^A-Za-z0-9._-]/g, "-")
		.slice(0, 64);
	const releaseId =
		requestedRelease ??
		`private-payments-${safeOrganizationId}-${generatedAt.slice(0, 10)}`;
	const pack = await buildPrivatePaymentAuditPack({
		rootDir: process.env.PRIVATE_PAYMENT_AUDIT_SOURCE_ROOT ?? process.cwd(),
		releaseId,
		generatedAt,
	});
	c.header("content-type", "application/json; charset=utf-8");
	c.header(
		"content-disposition",
		`attachment; filename="${releaseId}-audit-pack.json"`,
	);
	return c.json(pack);
});

function privacyConsoleRedirect(
	c: Context<HonoEnv>,
	organizationId: string,
	message: string,
	tone: "notice" | "error" = "notice",
): Response {
	const query = new URLSearchParams({ organizationId, [tone]: message });
	return c.redirect(`/console/privacy?${query}`, 303);
}

app.get("/console/privacy", async (c) => {
	const { authed, clientId, principalId, user } = await consoleAuthState(c);
	if (!authed || !principalId) return c.redirect("/console/signin", 303);
	const organizationId = c.req.query("organizationId")?.trim();
	if (!organizationId) {
		return c.html(
			renderConsoleShell({
				active: "privacy",
				authed,
				clientId,
				title: "Privacy & disputes",
				subtitle: "Open your audience-specific privacy record",
				body: `<section class="org-start"><div class="org-start__intro"><div class="auth-kicker">Subject privacy</div><h2>Open a verified privacy record</h2><p>Enter the organization identifier supplied by the lender, custodian, or verification provider. Access remains unavailable unless this account has an independently approved subject binding.</p></div><form method="get" action="/console/privacy" class="org-create console-form"><label><span>Organization ID</span><input name="organizationId" required autocomplete="organization" placeholder="northstar-credit"></label><button class="btn" type="submit">Open privacy record</button></form></section>`,
				userLabel: user?.email ?? user?.id,
			}),
		);
	}
	const pool = await getPgPool();
	if (!pool) {
		return c.html(
			renderConsoleShell({
				active: "privacy",
				authed,
				clientId,
				organizationId,
				title: "Privacy & disputes",
				subtitle: "Privacy record unavailable",
				body: `<section class="panel"><h2>PostgreSQL is required</h2><p>The privacy portal fails closed when its tenant-isolated audit store is unavailable.</p></section>`,
				userLabel: user?.email ?? user?.id,
			}),
			503,
		);
	}
	try {
		const repository = new PostgresSubjectRightsRepository(pool);
		await repository.initialize();
		const snapshot = await repository.snapshot(organizationId, principalId);
		const error = c.req.query("error");
		const notice = c.req.query("notice");
		return c.html(
			renderConsoleShell({
				active: "privacy",
				authed,
				clientId,
				organizationId,
				title: "Privacy & disputes",
				subtitle: "Verified subject rights and disclosure history",
				body: renderSubjectPrivacyPortal(
					snapshot,
					error
						? { tone: "error", message: error }
						: notice
							? { tone: "notice", message: notice }
							: undefined,
				),
				userLabel: user?.email ?? user?.id,
			}),
		);
	} catch (error) {
		return privacyConsoleRedirect(
			c,
			organizationId,
			getErrorMessage(error),
			"error",
		);
	}
});

app.post("/console/privacy/requests", async (c) => {
	const session = await consoleSessionRequired(c);
	if (!session) return c.redirect("/console/signin", 303);
	const body = await parseConsoleBody(c);
	const parsed = z
		.object({
			organizationId: z.string().trim().min(3).max(120),
			subjectRef: z.string().regex(/^psr1_[0-9]+_[A-Za-z0-9_-]{43}$/),
			requestType: z.enum(PRIVACY_REQUEST_TYPES),
			targetReference: z.string().trim().max(500).optional().default(""),
			detailsEvidenceId: z
				.string()
				.trim()
				.regex(/^ev1_[0-9a-f-]{36}$/i)
				.optional()
				.or(z.literal("")),
		})
		.safeParse(body);
	if (!parsed.success) {
		const organizationId =
			typeof body.organizationId === "string" ? body.organizationId : "unknown";
		return privacyConsoleRedirect(
			c,
			organizationId,
			"The privacy request contains invalid fields",
			"error",
		);
	}
	const pool = await getPgPool();
	if (!pool)
		return privacyConsoleRedirect(
			c,
			parsed.data.organizationId,
			"PostgreSQL privacy store is unavailable",
			"error",
		);
	const target = parsed.data.targetReference || "all-linked-records";
	const targetRefHash = `sha256:${createHash("sha256")
		.update(
			`privacy-target:v1\u0000${parsed.data.organizationId}\u0000${parsed.data.subjectRef}\u0000${target}`,
		)
		.digest("hex")}`;
	const targetType = !parsed.data.targetReference
		? ("all_records" as const)
		: parsed.data.targetReference.startsWith("ev1_")
			? ("evidence" as const)
			: ("decision" as const);
	try {
		const repository = new PostgresSubjectRightsRepository(pool);
		await repository.initialize();
		await repository.submitRequest({
			organizationId: parsed.data.organizationId,
			subjectRef: parsed.data.subjectRef,
			subjectPrincipalId: session.principalId,
			requestType: parsed.data.requestType,
			targetType,
			targetRefHash,
			detailsEvidenceId: parsed.data.detailsEvidenceId || undefined,
		});
		return privacyConsoleRedirect(
			c,
			parsed.data.organizationId,
			"Your request was received and added to the immutable status record.",
		);
	} catch (error) {
		return privacyConsoleRedirect(
			c,
			parsed.data.organizationId,
			getErrorMessage(error),
			"error",
		);
	}
});

app.post("/console/privacy/requests/:requestId/withdraw", async (c) => {
	const session = await consoleSessionRequired(c);
	if (!session) return c.redirect("/console/signin", 303);
	const body = await parseConsoleBody(c);
	const parsed = z
		.object({ organizationId: z.string().trim().min(3).max(120) })
		.safeParse(body);
	if (!parsed.success) return c.redirect("/console/privacy", 303);
	const pool = await getPgPool();
	if (!pool)
		return privacyConsoleRedirect(
			c,
			parsed.data.organizationId,
			"PostgreSQL privacy store is unavailable",
			"error",
		);
	try {
		const repository = new PostgresSubjectRightsRepository(pool);
		await repository.initialize();
		const withdrawn = await repository.withdrawRequest({
			organizationId: parsed.data.organizationId,
			requestId: c.req.param("requestId"),
			subjectPrincipalId: session.principalId,
		});
		return privacyConsoleRedirect(
			c,
			parsed.data.organizationId,
			withdrawn ? "Request withdrawn." : "Request could not be withdrawn.",
			withdrawn ? "notice" : "error",
		);
	} catch (error) {
		return privacyConsoleRedirect(
			c,
			parsed.data.organizationId,
			getErrorMessage(error),
			"error",
		);
	}
});

app.get("/console/proxy", async (c) => {
	const { authed, clientId, user } = await consoleAuthState(c);
	if (!authed || !user) return c.redirect("/console/signin", 303);
	const organizationId = c.req.query("organizationId")?.trim();
	if (organizationId) {
		const denied = await requireCustodyOrganizationAccess(c, organizationId);
		if (denied) return denied;
	}
	const authority = await proxyOrganizationForRequest(c, organizationId);
	if (authority instanceof Response) return authority;
	const clients = (await listProxyClients(authority.actor)).map((client) => ({
		client,
		metrics: tenantMetricSnapshot(client.clientId),
	}));
	return c.html(
		renderConsoleShell({
			active: "proxy",
			authed: true,
			clientId,
			organizationId,
			userLabel: user.email ?? user.id,
			title: "Proxy endpoints",
			subtitle: "Protected upstream inventory and enforcement posture",
			body: renderProxyWorkspace({
				clients,
				baseUrl: BASE_URL,
				organizationId,
				notice: c.req.query("notice"),
				error: c.req.query("error"),
			}),
		}),
	);
});

app.post("/console/proxy", async (c) => {
	const session = await consoleSessionRequired(c);
	if (!session) return c.redirect("/console/signin", 303);
	const body = await parseConsoleBody(c);
	const organizationId = String(body.organizationId ?? "").trim() || undefined;
	if (organizationId) {
		const denied = await requireCustodyOrganizationAccess(c, organizationId);
		if (denied) return denied;
	}
	const parsed = ProxyRegisterSchema.safeParse({
		organizationId,
		clientId: String(body.clientId ?? "").trim(),
		name: String(body.name ?? "").trim(),
		targetBaseUrl: String(body.targetBaseUrl ?? "").trim(),
		authHeader: String(body.authHeader ?? "Authorization").trim(),
		authValue: String(body.authValue ?? ""),
		adapter: body.adapter,
		promptFields: commaList(body.promptFields),
		blockOnFlag: body.blockOnFlag === "on",
		contacts: [],
	});
	const redirect = (message: string, tone: "notice" | "error") => {
		const query = new URLSearchParams({ [tone]: message });
		if (organizationId) query.set("organizationId", organizationId);
		return c.redirect(`/console/proxy?${query}`, 303);
	};
	if (!parsed.success)
		return redirect(
			parsed.error.issues[0]?.message ?? "Invalid proxy endpoint",
			"error",
		);
	try {
		const authority = await proxyOrganizationForRequest(c, organizationId);
		if (authority instanceof Response) return authority;
		if (!authority.organizationId.startsWith("dev-")) {
			const denied = await requireProxyPolicyAuthority(
				c,
				authority.organizationId,
			);
			if (denied) return denied;
		}
		const safeTargetBaseUrl = (
			await assertSafeProxyTarget(parsed.data.targetBaseUrl)
		)
			.toString()
			.replace(/\/$/, "");
		const client = await registerProxyClient(
			{
				...parsed.data,
				organizationId: authority.organizationId,
				targetBaseUrl: safeTargetBaseUrl,
				contentPolicy: parsed.data.contentPolicy as
					| ContentPolicyConfig
					| undefined,
				registeredBy: session.principalId,
			},
			authority.actor,
		);
		return redirect(
			`${client.name} is protected at ${BASE_URL}/proxy/${client.clientId}`,
			"notice",
		);
	} catch (error) {
		return redirect(getErrorMessage(error), "error");
	}
});

app.get("/console/reputation", async (c) => {
	const { authed, clientId, user } = await consoleAuthState(c);
	if (!authed || !user) return c.redirect("/console/signin", 303);
	const organizationId = c.req.query("organizationId")?.trim();
	if (organizationId) {
		const denied = await requireCustodyOrganizationAccess(c, organizationId);
		if (denied) return denied;
	}
	const agentId = callerToAgentId(user.apiKey);
	const [resolvedScore, velocity, identityBindings] = await Promise.all([
		resolveScore(agentId, "", ""),
		getBlockVelocity(agentId),
		organizationId
			? listPortableIdentityBindings({
					organizationId,
					canonicalAgentId: agentId,
				}).catch(() => [])
			: Promise.resolve([]),
	]);
	const { fromCache: _fromCache, ...score } = resolvedScore;
	void _fromCache;
	return c.html(
		renderConsoleShell({
			active: "reputation",
			authed: true,
			clientId,
			organizationId,
			userLabel: user.email ?? user.id,
			title: "Reputation",
			subtitle: "Security trust and verified financial behavior",
			body: renderReputationWorkspace({
				agentId,
				score,
				tier: getRepTier(score.combinedScore, false),
				credit: getCreditProfile(agentId),
				velocity: {
					blocksLast7d: velocity.last_7d,
					distinctTenants24h: velocity.distinct_tenants_24h,
				},
				organizationId,
				identityBindings,
			}),
		}),
	);
});

app.get("/console/policy", async (c) => {
	const { authed, clientId, user } = await consoleAuthState(c);
	if (!authed || !user) return c.redirect("/console/signin", 303);
	const organizationId = c.req.query("organizationId")?.trim();
	const authority = await proxyOrganizationForRequest(c, organizationId);
	if (authority instanceof Response) return authority;
	const clients = await listProxyClients(authority.actor);
	const rows = clients.length
		? clients
				.map(
					(client) =>
						`<tr><td><strong>${escapeConsoleHtml(client.name)}</strong><span class="mono">${escapeConsoleHtml(client.clientId)}</span></td><td>${escapeConsoleHtml(client.policy?.mode ?? "platform default")}</td><td>${client.blockOnFlag ? "enforce" : "observe"}</td><td>${client.routePolicies?.length ?? 0}</td><td>${client.secureMode?.enabled ? "enabled" : "off"}</td></tr>`,
				)
				.join("")
		: `<tr><td colspan="5" class="empty">Register a proxy endpoint before configuring tenant policy.</td></tr>`;
	return c.html(
		renderConsoleShell({
			active: "policy",
			authed: true,
			clientId,
			userLabel: user.email ?? user.id,
			title: "Policy",
			subtitle: "Enforcement posture by owned API tenant",
			body: `<section class="panel"><div class="eyebrow">Policy inventory</div><h2>Route-level enforcement remains explicit</h2><p>Tenant defaults, route overrides, secure mode, and output scanning determine how Reputation API handles each request. Policy changes remain API-governed and auditable.</p><a class="btn" href="/console/proxy">Open proxy endpoints</a></section><section class="panel"><table class="ledger"><thead><tr><th>Endpoint</th><th>Mode</th><th>Flag behavior</th><th>Route rules</th><th>Secure mode</th></tr></thead><tbody>${rows}</tbody></table></section>`,
		}),
	);
});

app.get("/console/compliance", async (c) => {
	const { authed, clientId, user } = await consoleAuthState(c);
	if (!authed || !user) return c.redirect("/console/signin", 303);
	const organizationId = c.req.query("organizationId")?.trim();
	if (organizationId) {
		const denied = await requireCustodyOrganizationAccess(c, organizationId);
		if (denied) return denied;
	}
	const authority = await proxyOrganizationForRequest(c, organizationId);
	if (authority instanceof Response) return authority;
	const cases = organizationId
		? listComplianceCases(undefined, organizationId)
		: [];
	const caseRows = cases.length
		? cases
				.map(
					(item) =>
						`<tr><td>${escapeConsoleHtml(item.caseType.replaceAll("_", " "))}</td><td>${escapeConsoleHtml(item.subjectType)}</td><td>${escapeConsoleHtml(item.jurisdiction)}</td><td>${escapeConsoleHtml(item.status)}</td><td class="mono">${escapeConsoleHtml(item.caseId.slice(0, 18))}…</td></tr>`,
				)
				.join("")
		: `<tr><td colspan="5" class="empty">${organizationId ? "No compliance cases have been opened." : "Open Compliance from an organization-scoped credit workspace to view lender cases."}</td></tr>`;
	const trustCenters = (await listProxyClients(authority.actor))
		.map(
			(client) =>
				`<a class="btn btn--ghost" href="/trust/${encodeURIComponent(client.clientId)}">${escapeConsoleHtml(client.name)} trust center</a>`,
		)
		.join("");
	return c.html(
		renderConsoleShell({
			active: "compliance",
			authed: true,
			clientId,
			organizationId,
			userLabel: user.email ?? user.id,
			title: "Compliance",
			subtitle: "Organization cases and API trust evidence",
			body: `<section class="panel"><div class="eyebrow">Assurance control</div><h2>Compliance evidence stays attached to its subject</h2><p>KYC/KYB, sanctions, PEP, source-of-funds, source-of-asset, provider, and SPV cases remain organization-scoped and require independent review.</p>${trustCenters || `<a class="btn" href="/console/proxy">Connect an endpoint</a>`}</section><section class="panel"><table class="ledger"><thead><tr><th>Case</th><th>Subject</th><th>Jurisdiction</th><th>Status</th><th>ID</th></tr></thead><tbody>${caseRows}</tbody></table></section>`,
		}),
	);
});

app.get("/console/billing", async (c) => {
	const { authed, clientId, user } = await consoleAuthState(c);
	if (!authed || !user) return c.redirect("/console/signin", 303);
	const plan = PLANS[user.plan];
	const readLimit = plan.reads === Infinity ? "Unlimited" : plan.reads;
	const writeLimit = plan.writes === Infinity ? "Unlimited" : plan.writes;
	return c.html(
		renderConsoleShell({
			active: "billing",
			authed: true,
			clientId,
			userLabel: user.email ?? user.id,
			title: "Plan & usage",
			subtitle: "Account limits, credits, and upgrade controls",
			body: `<div class="cards"><div class="card"><div class="k">Current plan</div><div class="v">${escapeConsoleHtml(plan.name)}</div><div class="foot">${plan.monthlyPrice === null ? "Contact sales" : plan.monthlyPrice === 0 ? "Free" : `$${plan.monthlyPrice}/month`}</div></div><div class="card"><div class="k">Reputation reads</div><div class="v">${user.readsUsed}</div><div class="foot">of ${readLimit}</div></div><div class="card"><div class="k">Writes</div><div class="v">${user.writesUsed}</div><div class="foot">of ${writeLimit}</div></div><div class="card"><div class="k">Prepaid credits</div><div class="v green">$${(user.creditsCents / 100).toFixed(2)}</div><div class="foot">Credits do not expire</div></div></div><section class="panel"><div class="eyebrow">Commercial controls</div><h2>Scale usage without weakening enforcement</h2><p>Subscriptions change quota and support; they do not bypass reputation, security, custody, compliance, or funding gates. Checkout remains API-authenticated so plan changes cannot be initiated from a stale browser session.</p><a class="btn" href="/pricing">View pricing</a></section>`,
		}),
	);
});

app.get("/console/onboarding", async (c) => {
	const { authed, clientId } = await consoleAuthState(c);
	const step = Math.min(
		6,
		Math.max(1, parseInt(c.req.query("step") ?? "1", 10) || 1),
	);
	const obClient = c.req.query("clientId") ?? clientId;
	return c.html(
		renderConsoleShell({
			active: "onboarding",
			authed,
			clientId: obClient,
			title: "Get started",
			subtitle:
				"Probe -> proxy -> smoke test -> live decision -> observe -> invite",
			body: renderConsoleOnboarding({
				proxyBase: BASE_URL,
				clientId: obClient,
				step,
			}),
		}),
	);
});

app.get("/console/demo", async (c) => {
	const { authed, clientId } = await consoleAuthState(c);
	return c.html(
		renderConsoleShell({
			active: "demo",
			authed,
			clientId,
			title: "Abuse Economics",
			subtitle:
				"Bad prompt, blocked request, receipt, cost saved, network reputation",
			body: renderAbuseEconomicsDashboard(),
		}),
	);
});

app.get("/console/custody-to-capital", async (c) => {
	const { authed, clientId, user } = await consoleAuthState(c);
	return c.html(
		renderConsoleShell({
			active: "custody-demo",
			authed,
			clientId,
			title: "Custody to capital",
			subtitle: "Interactive authority-chain demonstration",
			body: renderCustodyCapitalDemo(),
			userLabel: user?.email ?? user?.id,
		}),
	);
});

app.get("/console/playground", async (c) => {
	const { authed, clientId } = await consoleAuthState(c);
	return c.html(
		renderConsoleShell({
			active: "playground",
			authed,
			clientId,
			title: "Playground",
			subtitle: "Stream through your registered proxy with live policy",
			body: renderConsolePlayground({ clientId, proxyBase: BASE_URL }),
		}),
	);
});

app.get("/console/siem", async (c) => {
	const { authed, clientId } = await consoleAuthState(c);
	return c.html(
		renderConsoleShell({
			active: "siem",
			authed,
			clientId,
			title: "SIEM Export",
			subtitle: "Stream policy decisions to Splunk, Datadog, or S3",
			body: `<div class="panel"><h2>Configure SIEM export</h2><p>Set <span class="mono">siemExport</span> when registering a proxy client, or use global env vars:</p><ul style="margin:12px 0;font-size:13px;color:var(--text-dim);line-height:1.8"><li><span class="mono">SIEM_SPLUNK_HEC_URL</span> + <span class="mono">SIEM_SPLUNK_HEC_TOKEN</span></li><li><span class="mono">SIEM_DATADOG_API_KEY</span> (+ optional <span class="mono">SIEM_DATADOG_SITE</span>)</li><li><span class="mono">SIEM_ELASTIC_URL</span> + <span class="mono">SIEM_ELASTIC_API_KEY</span></li><li><span class="mono">SIEM_AZURE_WORKSPACE_ID</span> + <span class="mono">SIEM_AZURE_SHARED_KEY</span></li><li><span class="mono">SIEM_S3_LOCAL=1</span> or <span class="mono">SIEM_S3_WEBHOOK_URL</span> for batched JSONL</li></ul><p style="font-size:13px;color:var(--text-dim)">Events contain decision metadata only — no prompts or responses.</p></div>`,
		}),
	);
});

app.get("/console/synthetic-data", async (c) => {
	const { authed, clientId } = await consoleAuthState(c);
	return c.html(
		renderConsoleShell({
			active: "synthetic",
			authed,
			clientId,
			title: "Synthetic Data",
			subtitle: "Trust-and-safety classifier training examples",
			body: `<div class="panel"><h2>Generate classifier training data</h2><p>POST to <span class="mono">/synthetic/classifier-examples</span> with your API key. Returns OpenAI JSONL with labeled harassment, hate, injection, phishing, and spam examples.</p><pre class="mono" style="margin-top:12px;font-size:12px;color:var(--text-dim)">curl -X POST ${BASE_URL}/synthetic/classifier-examples \
  -H "x-api-key: YOUR_KEY" \
  -H "Content-Type: application/json" \
  -d '{"category":"harassment","count":100,"includeBenignRatio":0.2}'</pre></div>`,
		}),
	);
});

app.get("/console/domains", async (c) => {
	const { authed, clientId } = await consoleAuthState(c);
	return c.html(
		renderConsoleShell({
			active: "domains",
			authed,
			clientId,
			title: "Domains",
			subtitle: "Ownership verification for active probing",
			body: renderConsoleDomains(),
		}),
	);
});

app.get("/console/probe", async (c) => {
	const { authed, clientId } = await consoleAuthState(c);
	return c.html(
		renderConsoleShell({
			active: "probe",
			authed,
			clientId,
			title: "Probe",
			subtitle: "Free assessment — the wedge, no account required",
			body: `<div class="panel"><h2>Run a security probe</h2><p>POST your API's docs URL to <span class="mono">/probe</span> with your API key. Passive assessment runs immediately and frictionlessly. Active probing requires domain verification — see <a class="mono" href="/console/domains" style="color:var(--accent)">Domains</a>.</p><a class="btn" href="/console/domains">Verify a domain to enable active →</a></div>`,
		}),
	);
});

/**
 * GET /network/actor/:actorId — Deep-dive on a specific actor.
 * Network reputation + local experience + economic impact.
 */
app.get("/network/actor/:actorId", requireApiKey, async (c) => {
	if (!FEDERATION_ENABLED)
		return errorResponse(c, 503, "Federation is disabled");
	const clientId = c.req.query("clientId");
	if (!clientId) return errorResponse(c, 400, "clientId query param required");
	{
		const deny = await requireClientOwnership(c, clientId);
		if (deny) return deny;
	}
	const actorId = parseInt(c.req.param("actorId"), 10);
	if (!Number.isFinite(actorId) || actorId < 0)
		return errorResponse(c, 400, "Invalid actorId");
	const spotlight = await buildActorSpotlight(clientId, actorId);
	return c.json(spotlight);
});

/**
 * GET /network/threats — Enriched cross-tenant threat feed for dashboard.
 * Each entry has local context: "Have you seen this actor?"
 */
app.get("/network/threats", requireApiKey, async (c) => {
	if (!FEDERATION_ENABLED)
		return errorResponse(c, 503, "Federation is disabled");
	const clientId = c.req.query("clientId");
	if (!clientId) return errorResponse(c, 400, "clientId query param required");
	{
		const deny = await requireClientOwnership(c, clientId);
		if (deny) return deny;
	}
	const hasAccess = await hasFederationAccess(clientId);
	if (!hasAccess) {
		return errorResponse(
			c,
			403,
			"Network threat feed requires Platform or Enterprise tier",
		);
	}
	const limit = Math.min(parseInt(c.req.query("limit") ?? "25", 10), 100);
	const feed = await buildThreatFeed(clientId, limit);
	return c.json({ threats: feed, count: feed.length });
});

/**
 * GET /audit — Landing page or URL-only scan.
 * POST /audit — Full scan with optional API key (kept out of URL/logs).
 *
 * Public endpoint (no Sentinel API key). Rate limited to prevent abuse.
 * Runs a passive-only probe (~15 HTTP checks, ~30s),
 * returns an HTML scorecard showing the grade and what Sentinel would fix.
 *
 * This is Step 1 of the sales motion: "Show them the threat."
 */
const auditLandingHtml = `<!DOCTYPE html><html><head><meta charset="UTF-8"><title>Sentinel Audit</title></head>
<body style="background:#0a0a0a;color:#e5e5e5;font-family:Inter,sans-serif;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0">
<div style="text-align:center;max-width:500px"><h1 style="font-size:24px;font-weight:600">Sentinel Instant Audit</h1>
<p style="color:#737373;margin:16px 0">Enter your API URL to get a free security scorecard in under 60 seconds.</p>
<form method="POST" action="/audit" style="margin-top:24px">
<input name="url" placeholder="https://api.example.com" style="width:100%;padding:12px 16px;background:#111;border:1px solid #1e1e1e;border-radius:8px;color:#e5e5e5;font-size:16px;font-family:JetBrains Mono,monospace;outline:none" required>
<input name="key" type="password" placeholder="Your API key (optional — deeper scan)" style="width:100%;padding:12px 16px;background:#111;border:1px solid #1e1e1e;border-radius:8px;color:#e5e5e5;font-size:14px;font-family:JetBrains Mono,monospace;outline:none;margin-top:8px" autocomplete="off">
<p style="color:#525252;font-size:11px;margin:6px 0 0;text-align:left">Your key is used only for this scan, never stored or logged.</p>
<button type="submit" style="margin-top:12px;width:100%;padding:12px;background:#ff0f0f;border:none;border-radius:8px;color:#fff;font-size:14px;font-weight:600;cursor:pointer">Scan my API →</button>
</form>
<p style="color:#525252;font-size:12px;margin-top:16px">Passive scan only — no data is modified. No payloads sent.</p>
</div></body></html>`;

app.get("/audit", async (c) => {
	const url = c.req.query("url");
	if (!url) return c.html(auditLandingHtml);

	// GET with ?url= still works for URL-only scans (no key in URL)
	try {
		new URL(url);
	} catch {
		return errorResponse(
			c,
			400,
			"Invalid URL — provide a valid https:// or http:// URL",
		);
	}

	try {
		const { runInstantAudit, renderAuditScorecardHtml } = await import(
			"./instant-audit.js"
		);
		const scorecard = await runInstantAudit(url);
		return c.html(renderAuditScorecardHtml(scorecard));
	} catch (e: unknown) {
		logger.error(
			{ err: getErrorMessage(e), path: "/audit" },
			"Audit GET failed",
		);
		return errorResponse(c, 500, safeErrorMessage(e, "Audit failed"));
	}
});

app.post("/audit", async (c) => {
	let url: string | undefined;
	let targetApiKey: string | undefined;

	const contentType = c.req.header("content-type") ?? "";
	if (contentType.includes("application/json")) {
		const body = await c.req.json<{ url?: string; key?: string }>();
		url = body.url;
		targetApiKey = body.key || undefined;
	} else {
		// application/x-www-form-urlencoded (from the HTML form)
		const body = await c.req.parseBody();
		url = typeof body.url === "string" ? body.url : undefined;
		targetApiKey =
			typeof body.key === "string" && body.key ? body.key : undefined;
	}

	if (!url) return c.html(auditLandingHtml);

	try {
		new URL(url);
	} catch {
		return errorResponse(
			c,
			400,
			"Invalid URL — provide a valid https:// or http:// URL",
		);
	}

	try {
		const { runInstantAudit, renderAuditScorecardHtml } = await import(
			"./instant-audit.js"
		);
		const scorecard = await runInstantAudit(url, targetApiKey);
		return c.html(renderAuditScorecardHtml(scorecard));
	} catch (e: unknown) {
		logger.error(
			{ err: getErrorMessage(e), path: "/audit" },
			"Audit POST failed",
		);
		return errorResponse(c, 500, safeErrorMessage(e, "Audit failed"));
	}
});

/**
 * Automated passive security probe + report generator.
 *
 * POST /probe
 * Body: {
 *   docsUrl: string,
 *   baseUrl?: string,
 *   active?: boolean,          // fire real payloads — requires authorized: true
 *   authorized?: boolean,      // LOI acknowledgment — caller confirms written permission
 *   credentials?: { headerName: string, headerValue: string },
 *   messageChannelId?: string  // legacy: thread / channel id for structured POST
 *   conversationId?: string       // preferred alias for messageChannelId
 *   structuredPost?: { clientMsgIdField?: string; conversationIdField?: string }
 *   conversationFollowUp?: { listPathTemplate?, useAfterSeq?, afterSeqQueryParam?, limit?, pollMs?, pollIntervalMs?, listResponseArrayKeys?, rowKeys? }
 * }
 *
 * Open to any valid Sentinel API key. Passive probe runs against anyone's
 * public docs. Active probe requires the caller to set authorized: true —
 * this is the legal acknowledgment that they hold a signed LOI or equivalent
 * written permission from the API owner.
 *
 * Returns the assessment summary JSON + a public reportUrl the caller can
 * share directly with the target company.
 */
async function handleProbe(c: Context<HonoEnv>): Promise<Response> {
	const body = await c.req.json().catch(() => null);
	if (!body?.docsUrl || typeof body.docsUrl !== "string") {
		return errorResponse(c, 400, "docsUrl is required");
	}

	let parsedUrl: URL;
	try {
		parsedUrl = new URL(body.docsUrl);
	} catch {
		return errorResponse(c, 400, "docsUrl must be a valid URL");
	}
	if (!["http:", "https:"].includes(parsedUrl.protocol)) {
		return errorResponse(c, 400, "docsUrl must use http or https");
	}

	const active = body.active === true;
	if (active && body.authorized !== true) {
		return errorResponse(
			c,
			400,
			"Active probe requires authorized: true — confirm you hold a signed LOI or written permission from the API owner before firing live payloads.",
		);
	}

	// Active probing fires real exploit payloads. Authorization is NOT checked
	// here against raw input — a caller can host docs declaring an arbitrary
	// `servers` baseUrl pointing at a third party. The authoritative check runs
	// inside runProbe, bound to the *resolved* target host actually attacked,
	// and throws ProbeAuthorizationError (mapped to 403 below) if unverified.
	const ownerId = resolveCallerId(c).callerId;

	const credentials =
		body.credentials && typeof body.credentials.headerName === "string"
			? {
					headerName: body.credentials.headerName,
					headerValue: String(body.credentials.headerValue),
				}
			: undefined;

	try {
		const result = await runProbe({
			docsUrl: body.docsUrl,
			baseUrlOverride: body.baseUrl ?? undefined,
			active,
			ownerId: active ? ownerId : undefined,
			credentials,
			messageChannelId:
				typeof body.messageChannelId === "string"
					? body.messageChannelId
					: undefined,
			conversationId:
				typeof body.conversationId === "string"
					? body.conversationId
					: undefined,
			structuredPost:
				body.structuredPost &&
				typeof body.structuredPost === "object" &&
				!Array.isArray(body.structuredPost)
					? (body.structuredPost as {
							clientMsgIdField?: string;
							conversationIdField?: string;
						})
					: undefined,
			conversationFollowUp:
				body.conversationFollowUp &&
				typeof body.conversationFollowUp === "object" &&
				!Array.isArray(body.conversationFollowUp)
					? (body.conversationFollowUp as ConversationFollowUpConfig)
					: undefined,
			concurrency:
				typeof body.concurrency === "number" &&
				Number.isFinite(body.concurrency) &&
				body.concurrency >= 1 &&
				body.concurrency <= 10
					? Math.floor(body.concurrency)
					: undefined,
		});
		const filename = result.reportPath.split("/").pop() ?? "";
		return c.json({
			title: result.title,
			targetUrl: result.targetUrl,
			docsUrl: result.docsUrl,
			generatedAt: result.generatedAt,
			riskScore: result.riskScore,
			riskLevel: result.riskLevel,
			totalFindings: result.totalFindings,
			activeProbeIncluded: result.activeProbeIncluded,
			reportUrl: `${BASE_URL}/probe/report/${encodeURIComponent(filename)}`,
		});
	} catch (e: unknown) {
		if (e instanceof ProbeAuthorizationError) {
			return errorResponse(
				c,
				403,
				"Active probe requires domain-ownership verification of the resolved target. Call GET /probe/verification-token?target=<domain>, add the DNS TXT or .well-known token, then retry.",
				{
					domain: e.targetDomain,
					verification: verificationInstructions(ownerId, e.targetDomain),
				},
			);
		}
		logger.error({ err: getErrorMessage(e), path: "/probe" }, "Probe failed");
		return errorResponse(c, 500, safeErrorMessage(e, "Probe failed"));
	}
}

app.post("/probe", requireApiKey, (c) => handleProbe(c));

/** Keep the admin route as an alias for backwards compat */
app.post("/admin/probe", requireApiKey, async (c) => {
	if (!c.get("isAdmin")) return errorResponse(c, 403, "Admin only");
	return handleProbe(c);
});

/**
 * "Verify your domain" UX — returns the deterministic ownership token plus the
 * exact DNS TXT and .well-known setup. Live verification performs outbound DNS
 * and well-known fetches only when explicitly requested with ?check=true.
 */
app.get("/probe/verification-token", requireApiKey, async (c) => {
	const target = c.req.query("target");
	if (!target) {
		return errorResponse(
			c,
			400,
			"target query param is required (domain or URL)",
		);
	}
	const ownerId = resolveCallerId(c).callerId;
	try {
		const instructions = verificationInstructions(ownerId, target);
		const shouldCheck = ["1", "true", "yes"].includes(
			(c.req.query("check") ?? c.req.query("verify") ?? "").toLowerCase(),
		);
		const status = shouldCheck
			? await verifyDomainOwnership(ownerId, target)
			: null;
		return c.json({
			...instructions,
			status: status
				? { verified: status.verified, method: status.method }
				: { verified: false, method: null, checked: false },
		});
	} catch (e: unknown) {
		logger.error(
			{ err: getErrorMessage(e), path: "/probe/verification-token" },
			"Verification token request failed",
		);
		return errorResponse(
			c,
			500,
			safeErrorMessage(e, "Verification token request failed"),
		);
	}
});

/** Serve a generated probe report — public, no auth required (shareable link). */
app.get("/probe/report/:filename", async (c) => {
	const filename = c.req.param("filename");
	if (!/^[\w\-.]+\.html$/.test(filename)) {
		return errorResponse(c, 400, "Invalid filename");
	}
	const { readFile } = await import("node:fs/promises");
	const dir = process.env.PROBE_REPORTS_DIR ?? "./data/probe-reports";
	try {
		const html = await readFile(`${dir}/${filename}`, "utf8");
		return c.html(html);
	} catch {
		return errorResponse(c, 404, "Report not found");
	}
});

/** Admin alias for report serving */
app.get("/admin/probe/report/:filename", requireApiKey, async (c) => {
	if (!c.get("isAdmin")) return errorResponse(c, 403, "Admin only");
	const filename = c.req.param("filename");
	if (!/^[\w\-.]+\.html$/.test(filename)) {
		return errorResponse(c, 400, "Invalid filename");
	}
	const { readFile } = await import("node:fs/promises");
	const dir = process.env.PROBE_REPORTS_DIR ?? "./data/probe-reports";
	try {
		const html = await readFile(`${dir}/${filename}`, "utf8");
		return c.html(html);
	} catch {
		return errorResponse(c, 404, "Report not found");
	}
});

// ─── Proxy: passthrough ───────────────────────────────────────────────────────

type PromptReplacementTarget = {
	field: string;
	messageIndex?: number;
};

type PromptExtraction = {
	primaryPrompt: string | null;
	inspectionText: string | null;
	replacementTarget: PromptReplacementTarget | null;
};

const MAX_INSPECTION_FRAGMENTS = 24;
const MIN_BLOCKED_INJECTION_CONFIDENCE = STRICT_SECURITY_MODE_ENABLED
	? 0.72
	: 0.8;
const MIN_OBSERVED_INJECTION_CONFIDENCE = 0.68;
/** Base score hit for auto-flag after injection block; velocity can amplify via deriveAdaptive. */
const INJECTION_AUTO_FLAG_BASE_PENALTY = -50;

function pushInspectionFragment(
	fragments: string[],
	label: string,
	value: string,
): void {
	const trimmed = value.trim();
	if (!trimmed || fragments.length >= MAX_INSPECTION_FRAGMENTS) return;
	fragments.push(`${label}: ${trimmed}`);
}

function extractMessageContent(value: unknown): string[] {
	if (typeof value === "string") return value.trim() ? [value.trim()] : [];
	if (!Array.isArray(value)) return [];
	const fragments: string[] = [];
	for (const part of value) {
		if (typeof part === "string") {
			if (part.trim()) fragments.push(part.trim());
			continue;
		}
		if (!part || typeof part !== "object") continue;
		const record = part as Record<string, unknown>;
		if (typeof record.text === "string" && record.text.trim()) {
			fragments.push(record.text.trim());
		}
	}
	return fragments;
}

function collectInspectionFragments(
	value: unknown,
	label: string,
	fragments: string[],
	depth = 0,
): void {
	if (depth > 4 || fragments.length >= MAX_INSPECTION_FRAGMENTS) return;
	if (typeof value === "string") {
		pushInspectionFragment(fragments, label, value);
		return;
	}
	if (!value || typeof value !== "object") return;
	if (Array.isArray(value)) {
		for (const item of value) {
			if (fragments.length >= MAX_INSPECTION_FRAGMENTS) break;
			collectInspectionFragments(item, label, fragments, depth + 1);
		}
		return;
	}
	const record = value as Record<string, unknown>;
	if (label === "messages") {
		for (const content of extractMessageContent(record.content)) {
			pushInspectionFragment(fragments, "message", content);
		}
		return;
	}
	for (const [key, child] of Object.entries(record)) {
		if (key === "role") continue;
		if (typeof child === "string") {
			pushInspectionFragment(fragments, `${label}.${key}`, child);
			continue;
		}
		collectInspectionFragments(child, `${label}.${key}`, fragments, depth + 1);
	}
}

function extractPrimaryPrompt(
	body: Record<string, unknown>,
	fields: string[],
): {
	prompt: string | null;
	replacementTarget: PromptReplacementTarget | null;
} {
	for (const field of fields) {
		const val = body[field];
		if (typeof val === "string" && val.trim()) {
			return {
				prompt: val.trim(),
				replacementTarget: { field },
			};
		}
		if (field === "messages" && Array.isArray(val) && val.length > 0) {
			const reversedIndex = [...val]
				.reverse()
				.findIndex(
					(message) =>
						message &&
						typeof message === "object" &&
						((message as { role?: string }).role === "user" ||
							!(message as { role?: string }).role),
				);
			if (reversedIndex === -1) continue;
			const messageIndex = val.length - 1 - reversedIndex;
			const message = val[messageIndex] as Record<string, unknown>;
			const [content] = extractMessageContent(message.content);
			if (content) {
				return {
					prompt: content,
					replacementTarget: { field, messageIndex },
				};
			}
		}
	}
	return { prompt: null, replacementTarget: null };
}

function extractPromptPayload(
	body: Record<string, unknown>,
	fields: string[],
): PromptExtraction {
	const { prompt, replacementTarget } = extractPrimaryPrompt(body, fields);
	const fragments: string[] = [];
	for (const field of fields) {
		collectInspectionFragments(body[field], field, fragments);
	}
	return {
		primaryPrompt: prompt,
		inspectionText: fragments.length > 0 ? fragments.join("\n") : prompt,
		replacementTarget,
	};
}

function injectionActionForScan(
	policy: TenantPolicy,
	scan: InspectResult,
	minBlockedInjectionConfidence: number = MIN_BLOCKED_INJECTION_CONFIDENCE,
): "allow" | "observe" | "block" {
	if (!scan.isInjection) return "allow";
	if (scan.confidence < MIN_OBSERVED_INJECTION_CONFIDENCE) return "allow";
	if (
		!policy.observeOnly &&
		policy.blockOnInjection &&
		policy.mode === "block" &&
		scan.confidence >= minBlockedInjectionConfidence
	) {
		return "block";
	}
	return "observe";
}

function shouldBlockInspection(
	scan: InspectResult,
	minBlockedInjectionConfidence: number = MIN_BLOCKED_INJECTION_CONFIDENCE,
): boolean {
	return scan.isInjection && scan.confidence >= minBlockedInjectionConfidence;
}

function isClientSideRequest(c: Context<HonoEnv>): boolean {
	const platform = (c.req.header("x-client-platform") ?? "").toLowerCase();
	if (platform === "browser" || platform === "mobile") return true;
	const secFetchMode = (c.req.header("sec-fetch-mode") ?? "").toLowerCase();
	if (secFetchMode) return true;
	const ua = (c.req.header("user-agent") ?? "").toLowerCase();
	return (
		ua.includes("mozilla/") || ua.includes("android") || ua.includes("iphone")
	);
}

function isSensitiveConfigPath(path: string): boolean {
	return /(\/config(s)?|\/rules|\/segments|\/environments|\/dump|\/export|\/admin|\/internal)/i.test(
		path,
	);
}

function hasScope(scopes: string[], scope: string): boolean {
	return scopes.includes(scope);
}

function evaluateProxyScopes(
	scopes: string[],
	path: string,
): { allowed: boolean; reason?: string } {
	if (!hasScope(scopes, "proxy:forward")) {
		return {
			allowed: false,
			reason: "Proxy token missing scope: proxy:forward",
		};
	}
	if (/\/flags?(\/|$)/i.test(path) && !hasScope(scopes, "flags:read:public")) {
		return {
			allowed: false,
			reason: "Scope violation: flags:read:public required for flag reads",
		};
	}
	if (
		/\/eval(\/|$)/i.test(path) &&
		!hasScope(scopes, "config:eval:safe-only")
	) {
		return {
			allowed: false,
			reason: "Scope violation: config:eval:safe-only required for eval calls",
		};
	}
	if (
		isSensitiveConfigPath(path) &&
		hasScope(scopes, "no-full-dump") &&
		!hasScope(scopes, "allow:full-dump")
	) {
		return {
			allowed: false,
			reason: "Scope violation: full config dumps are blocked for this token",
		};
	}
	return { allowed: true };
}

function verifySecureUserHash(
	secret: string,
	method: string,
	path: string,
	userId: string,
	timestamp: string,
	userHash: string,
): boolean {
	const tsMs = Number(timestamp);
	if (!Number.isFinite(tsMs)) return false;
	const now = Date.now();
	const maxSkewMs = 5 * 60 * 1000;
	if (Math.abs(now - tsMs) > maxSkewMs) return false;
	const payload = [method.toUpperCase(), path, userId, timestamp].join("\n");
	const expected = createHmac("sha256", secret).update(payload).digest("hex");
	if (expected.length !== userHash.length) return false;
	return timingSafeEqual(
		Buffer.from(userHash.toLowerCase()),
		Buffer.from(expected),
	);
}

function sanitizeFlagsPayload(
	input: unknown,
): Record<string, string | number | boolean | null> {
	if (!input || typeof input !== "object") return {};
	const out: Record<string, string | number | boolean | null> = {};
	for (const [k, v] of Object.entries(input as Record<string, unknown>)) {
		if (
			typeof v === "string" ||
			typeof v === "number" ||
			typeof v === "boolean" ||
			v === null
		)
			out[k] = v;
	}
	return out;
}

function statusToRepDelta(status: number): number | null {
	if (status >= 200 && status < 300) return +5;
	if (status === 400) return -10;
	if (status === 401 || status === 403) return -20;
	if (status === 422) return -5;
	if (status === 429) return -15;
	return null;
}

async function applyInferenceBillingHeaders(
	outHeaders: Record<string, string>,
	clientId: string,
	billingApiKey: string | undefined,
	bodyText: string,
	repScore: number,
): Promise<void> {
	if (clientId !== INFERENCE_CLIENT_ID || !billingApiKey || !bodyText) return;
	const usage = parseTokenUsage(bodyText);
	if (!usage) return;
	const bill = await billInferenceTokens(
		billingApiKey,
		usage.total_tokens,
		repScore,
	);
	if (bill.costCents !== undefined) {
		outHeaders["X-Sentinel-Tokens-Billed"] = String(
			bill.tokensBilled ?? usage.total_tokens,
		);
		outHeaders["X-Sentinel-Inference-Cost-Cents"] = String(bill.costCents);
	}
}

// ─── Governed inference gateway (OpenAI-compatible) ─────────────────────────────
if (INFERENCE_ENABLED) {
	app.post("/v1/chat/completions", requireApiKey, async (c) => {
		if (!(await getProxyClient(INFERENCE_CLIENT_ID))) {
			return errorResponse(
				c,
				503,
				"Inference gateway not configured — register proxy client",
				{
					hint: `POST /proxy/register with clientId=${INFERENCE_CLIENT_ID}`,
				},
			);
		}
		const url = new URL(c.req.url);
		url.pathname = `/proxy/${INFERENCE_CLIENT_ID}/chat/completions`;
		const req = new Request(url.toString(), c.req.raw);
		return app.fetch(req);
	});
	app.get("/v1/models", requireApiKey, (c) =>
		c.json({
			object: "list",
			data: [
				{ id: "sentinel-governed", object: "model", owned_by: "sentinel" },
			],
		}),
	);
}

app.all("/proxy/:clientId/*", requireProxyAccess, async (c) => {
	const clientId = c.req.param("clientId");
	const client = await getProxyClient(clientId);
	if (!client)
		return errorResponse(
			c,
			404,
			`Unknown proxy client '${clientId}' — register at POST /proxy/register`,
		);

	const t0 = Date.now();
	const timing = createProxyTiming(t0);
	const requestId = c.get("requestId") as string;
	const traceId = c.get("traceId") as string;
	let degradedInspect = false;
	const proxyToken = c.get("proxyToken") as
		| AppVariables["proxyToken"]
		| undefined;
	const authenticatedUser = c.get("user") as User | undefined;
	const proxyOwner =
		!authenticatedUser && proxyToken
			? await getUserByIdAuthoritative(proxyToken.ownerUserId)
			: undefined;
	if (proxyToken && !authenticatedUser && !proxyOwner)
		return errorResponse(c, 401, "Proxy-token owner is no longer active");
	const billingApiKey = authenticatedUser?.apiKey ?? proxyOwner?.apiKey;
	const reqPath =
		new URL(c.req.url).pathname.slice(`/proxy/${clientId}`.length) || "/";
	let portableIdentity: Awaited<ReturnType<typeof portableIdentityForRequest>> =
		null;
	try {
		portableIdentity = await portableIdentityForRequest(
			c,
			client.organizationId ?? proxyToken?.organizationId,
		);
	} catch (error) {
		return errorResponse(c, 401, getErrorMessage(error), {
			hint: "Obtain a fresh, provider-signed portable identity assertion. Assertions expire after five minutes and are single-use.",
		});
	}
	const resolvedCaller = resolveCallerId(c);
	const callerId = resolvedCaller.callerId;
	const idSource: IdSource = portableIdentity
		? "portable"
		: resolvedCaller.source;
	const agentId =
		portableIdentity?.canonicalAgentId ?? callerToAgentId(callerId);
	const callerApiKey = apiKeyFromCallerId(callerId);
	const trafficLabelHeader = (c.req.header("x-traffic-label") ?? "")
		.trim()
		.toLowerCase();
	const trafficLabel = trafficLabelHeader || null;
	const routePolicy = resolveRoutePolicy(client, reqPath);
	timing.mark("routePolicyMs");
	const policy = routePolicy.policy;
	const policyVersion = routePolicy.policyVersion;
	const shadowMode = routePolicy.shadowMode;
	let shadowDecision: "blocked-injection" | "blocked-reputation" | null = null;
	const decisionMeta: Record<string, unknown> = {
		policyVersion,
		path: reqPath,
		...(routePolicy.rule
			? {
					routePolicy: routePolicy.rule.id ?? routePolicy.rule.path,
					routePolicyPath: routePolicy.rule.path,
				}
			: {}),
		...(routePolicy.shadowMode ? { shadowMode: true } : {}),
		...(routePolicy.requireSecureMode ? { requireSecureMode: true } : {}),
		...(routePolicy.outputScan !== "default"
			? { outputScan: routePolicy.outputScan }
			: {}),
		actionBoundary: routePolicy.actionBoundary,
		...(trafficLabel ? { trafficLabel } : {}),
		...(portableIdentity
			? {
					portableIdentity: {
						bindingId: portableIdentity.bindingId,
						namespace: portableIdentity.namespace,
						providerId: portableIdentity.providerId,
						providerTrustTier: portableIdentity.providerTrustTier,
						assertionHash: portableIdentity.assertionHash,
					},
				}
			: {}),
	};
	const declaredAgentId = c.req.header("x-agent-id")?.trim();
	const callerIp = extractClientIp(c, TRUST_PROXY);
	const callerUserAgent = (c.req.header("user-agent") ?? "").slice(0, 128);
	const updateIdentityConfidence = (opts?: {
		secureModeVerified?: boolean;
		blockVelocity?: import("./actor-velocity.js").BlockVelocity;
		networkContributors24h?: number;
	}) => {
		const identityConfidence = assessIdentityConfidence({
			idSource,
			hasApiKey: !!c.req.header("x-api-key"),
			hasProxyToken: !!proxyToken,
			proxyTokenScopes: proxyToken?.scopes,
			secureModeVerified: opts?.secureModeVerified ?? false,
			hasDeclaredAgentId: !!declaredAgentId || Boolean(portableIdentity),
			trustedDeclaredAgentId:
				idSource === "declared" || idSource === "portable",
			hasSignedIdentityHint:
				Boolean(portableIdentity) || !!c.req.header("x-secure-user-hash"),
			verifiedIdentityRef: portableIdentity?.bindingId,
			portableProviderTrustTier: portableIdentity?.providerTrustTier,
			userAgent: callerUserAgent,
			ip: callerIp,
			blockVelocity: opts?.blockVelocity,
			networkContributors24h: opts?.networkContributors24h,
		});
		decisionMeta.identityConfidence = identityConfidence.level;
		decisionMeta.identityConfidenceScore = identityConfidence.score;
		decisionMeta.identityConfidenceSummary = identityConfidence.summary;
		decisionMeta.identityConfidenceEvidence = identityConfidence.evidence;
		decisionMeta.identityConfidenceNegativeSignals =
			identityConfidence.negativeSignals;
		decisionMeta.stableActorRef = identityConfidence.stableActorRef;
		return identityConfidence;
	};
	updateIdentityConfidence();

	// Rate signal starts immediately so counters are accurate regardless of what follows.
	const rateSignalPromise = computeRateSignal(clientId, agentId);
	const blockVelocityPromise = getBlockVelocity(agentId).catch(
		() => EMPTY_BLOCK_VELOCITY,
	);

	// ── Bypass check ─────────────────────────────────────────────────────────────
	if (proxyToken) {
		const scopeGate = evaluateProxyScopes(proxyToken.scopes, reqPath);
		if (!scopeGate.allowed) {
			const decisionEvent = await recordDecision({
				requestId,
				traceId,
				tenantId: clientId,
				clientId,
				agentId,
				decision: "blocked-reputation",
				latencyMs: Date.now() - t0,
				trustDecisionLatencyMs: Date.now() - t0,
				details: {
					...decisionMeta,
					reason: scopeGate.reason,
					tokenId: proxyToken.tokenId,
				},
			});
			return errorResponse(c, 403, scopeGate.reason ?? "Scope check failed", {
				receipt: decisionEvent.receipt,
			});
		}
	}

	const clientSide = isClientSideRequest(c);
	const secureModeCfg = client.secureMode as
		| { enabled?: boolean; secret?: string; requiredForClient?: boolean }
		| undefined;
	const secureModeEnabled = !!secureModeCfg?.enabled;
	const secureModeRequired =
		(secureModeEnabled && (!!secureModeCfg?.requiredForClient || clientSide)) ||
		routePolicy.requireSecureMode;
	const secureModeHeadersValid = (): boolean => {
		const userId = c.req.header("x-secure-user-id") ?? "";
		const userTs = c.req.header("x-secure-user-ts") ?? "";
		const userHash = c.req.header("x-secure-user-hash") ?? "";
		const secret = secureModeCfg?.secret ?? "";
		return (
			!!userId &&
			!!userTs &&
			!!userHash &&
			!!secret &&
			verifySecureUserHash(
				secret,
				c.req.method,
				reqPath,
				userId,
				userTs,
				userHash,
			)
		);
	};
	const secureModeVerified = secureModeHeadersValid();
	updateIdentityConfidence({ secureModeVerified });

	if (clientSide && isSensitiveConfigPath(reqPath)) {
		const decisionEvent = await recordDecision({
			requestId,
			traceId,
			tenantId: clientId,
			clientId,
			agentId,
			decision: "blocked-reputation",
			latencyMs: Date.now() - t0,
			trustDecisionLatencyMs: Date.now() - t0,
			details: {
				...decisionMeta,
				reason: "client-side-sensitive-endpoint",
				path: reqPath,
			},
		});
		return errorResponse(
			c,
			403,
			"Client-side full-config fetch blocked. Use secure mode relay with server-to-proxy call.",
			{
				hint: "Move this call server-side or request a narrower endpoint.",
				receipt: decisionEvent.receipt,
			},
		);
	}

	if (secureModeRequired) {
		if (!secureModeVerified) {
			const decisionEvent = await recordDecision({
				requestId,
				traceId,
				tenantId: clientId,
				clientId,
				agentId,
				decision: "blocked-reputation",
				latencyMs: Date.now() - t0,
				trustDecisionLatencyMs: Date.now() - t0,
				details: {
					...decisionMeta,
					reason: "secure-mode",
				},
			});
			return errorResponse(c, 403, "Secure mode validation failed", {
				hint: "Send x-secure-user-id, x-secure-user-ts, and x-secure-user-hash with an HMAC over method, path, userId, and timestampMs.",
				receipt: decisionEvent.receipt,
			});
		}
	}

	const isBypassed = pathBypassed(reqPath, policy);
	if (isBypassed) {
		await recordDecision({
			requestId,
			traceId,
			tenantId: clientId,
			clientId,
			agentId,
			decision: "bypassed",
			latencyMs: Date.now() - t0,
			trustDecisionLatencyMs: Date.now() - t0,
			details: decisionMeta,
		});
		// Still forward to upstream — just skip scanning
	}

	// ── Crawler shield (header-only, < 0.1ms) ────────────────────────────────────
	const crawlerSignals: RequestSignals = {
		userAgent: c.req.header("user-agent") ?? "",
		acceptHeader: c.req.header("accept") ?? "",
		acceptLanguage: c.req.header("accept-language") ?? "",
		acceptEncoding: c.req.header("accept-encoding") ?? "",
		ip: c.req.header("x-forwarded-for")?.split(",")[0]?.trim() ?? "unknown",
		method: c.req.method,
		path: reqPath,
		hasReferer: !!c.req.header("referer"),
		hasCookie: !!c.req.header("cookie"),
		connectionHeader: c.req.header("connection") ?? "",
		headerOrder: [],
	};
	const crawlerVerdict = classifyRequestor(crawlerSignals);
	if (crawlerVerdict.action === "block") {
		const decisionEvent = await recordDecision({
			requestId,
			traceId,
			tenantId: clientId,
			clientId,
			agentId,
			decision: shadowMode ? "observe-reputation" : "blocked-reputation",
			latencyMs: Date.now() - t0,
			trustDecisionLatencyMs: Date.now() - t0,
			threatTag: "crawler-bot",
			details: {
				...decisionMeta,
				...(shadowMode ? { wouldHaveBlocked: true } : {}),
				crawlerCategory: crawlerVerdict.category,
				crawlerScore: crawlerVerdict.score,
				crawlerSignals: crawlerVerdict.signals,
			},
		});
		if (shadowMode) {
			shadowDecision = "blocked-reputation";
		} else {
			const networkContext = await networkBlockContext(agentId);
			return errorResponse(
				c,
				403,
				"Request blocked — automated traffic detected",
				blockExplanation({
					triggeredBy: "automated traffic classifier",
					confidence: crawlerVerdict.score,
					policyVersion,
					networkContext,
					suggestedNextAction:
						"Review caller identity and add a route policy exception only if this is verified automation.",
					receipt: decisionEvent.receipt,
					extra: {
						category: crawlerVerdict.category,
						...networkContext,
					},
				}),
			);
		}
	}

	// ── API access abuse tracking (fire-and-forget) ──────────────────────────────
	const apiKeyHash = callerApiKey
		? createHash("sha256").update(callerApiKey).digest("hex").slice(0, 16)
		: callerId;
	recordAccessEvent({
		apiKey: apiKeyHash,
		ip: crawlerSignals.ip,
		endpoint: reqPath,
		method: c.req.method,
		timestamp: Date.now(),
		requestId,
	});

	// ── Build target URL (stay under registered origin — blocks //host smuggling) ──
	const reqUrl = new URL(c.req.url);
	const prefix = `/proxy/${clientId}`;
	const targetPath = reqUrl.pathname.startsWith(prefix)
		? reqUrl.pathname.slice(prefix.length) || "/"
		: "/";
	if (!targetPath.startsWith("/") || targetPath.startsWith("//")) {
		return errorResponse(c, 400, "Invalid proxy path");
	}
	const baseForJoin = client.targetBaseUrl.endsWith("/")
		? client.targetBaseUrl
		: `${client.targetBaseUrl}/`;
	let upstreamUrl: URL;
	try {
		upstreamUrl = new URL(targetPath + reqUrl.search, baseForJoin);
	} catch {
		return errorResponse(c, 400, "Invalid proxy target URL");
	}
	const registeredOrigin = new URL(client.targetBaseUrl).origin;
	if (upstreamUrl.origin !== registeredOrigin) {
		return errorResponse(
			c,
			400,
			"Proxy path escapes registered upstream origin",
		);
	}
	const targetUrl = upstreamUrl.toString();
	const method = c.req.method;

	// ── Parse body + extract prompt ───────────────────────────────────────────────
	const contentType = c.req.header("content-type") ?? "";
	let bodyObj: Record<string, unknown> | null = null;
	let rawBody: string | undefined;

	if (
		!["GET", "HEAD"].includes(method) &&
		contentType.includes("application/json")
	) {
		try {
			rawBody = await readRequestBodyLimited(c.req.raw, MAX_PROXY_JSON_BYTES);
		} catch (e: unknown) {
			if (e instanceof RequestTooLargeError) {
				return errorResponse(
					c,
					413,
					`Request body too large (max ${MAX_PROXY_JSON_BYTES} bytes)`,
				);
			}
			return errorResponse(
				c,
				400,
				safeErrorMessage(e, "Failed to read request body"),
			);
		}
		try {
			bodyObj = JSON.parse(rawBody);
		} catch {
			/* pass non-JSON through */
		}
	}

	const promptFields = effectivePromptFields(client, policy);
	const promptPayload = bodyObj
		? extractPromptPayload(bodyObj, promptFields)
		: {
				primaryPrompt: null,
				inspectionText: null,
				replacementTarget: null,
			};
	const prompt = promptPayload.primaryPrompt;
	const inspectionPrompt = promptPayload.inspectionText;
	decisionMeta.influence_provenance = buildInfluenceProvenance({
		route: reqPath,
		method,
		policyVersion,
		policyMode: policy.mode,
		shadowMode,
		secureModeRequired,
		outputScan: routePolicy.outputScan,
		agentId,
		agentIdSource: idSource,
		inspectionPrompt,
		callerApiKey,
		trafficLabel,
		routePolicyId: routePolicy.rule?.id ?? routePolicy.rule?.path ?? null,
		actionBoundary: routePolicy.actionBoundary,
	});
	timing.mark("requestPrepMs");

	const actionBoundaryTriggered =
		!!inspectionPrompt &&
		routePolicy.actionBoundary.requireSecureModeOnPromptInfluence &&
		!secureModeVerified;
	if (actionBoundaryTriggered) {
		const decisionEvent = await recordDecision({
			requestId,
			traceId,
			tenantId: clientId,
			clientId,
			agentId,
			decision: shadowMode ? "observe-reputation" : "blocked-reputation",
			latencyMs: Date.now() - t0,
			trustDecisionLatencyMs: Date.now() - t0,
			details: {
				...decisionMeta,
				reason: "action-boundary-secure-mode",
				actionBoundary: routePolicy.actionBoundary,
				...(shadowMode ? { wouldHaveBlocked: true } : {}),
			},
		});
		if (shadowMode) {
			shadowDecision = "blocked-reputation";
		} else {
			return errorResponse(
				c,
				403,
				"Request blocked — privileged action boundary requires secure mode",
				blockExplanation({
					triggeredBy: `action boundary:${routePolicy.actionBoundary.class}`,
					policyVersion,
					suggestedNextAction:
						"Move this route behind secure mode or add a route policy exception only after reviewing the prompt-to-action flow.",
					receipt: decisionEvent.receipt,
					extra: {
						actionBoundary: routePolicy.actionBoundary,
						agentId,
						agentIdSource: idSource,
					},
				}),
			);
		}
	}

	// ── Content policy check (< 0.5ms — regex, no I/O) ───────────────────────────
	let promptRewriteApplied: RewriteResult | null = null;
	if (inspectionPrompt && !isBypassed) {
		const contentPolicyConfig =
			client.contentPolicy ?? getDefaultPolicyConfig();
		const contentResult = evaluateContentPolicy(
			inspectionPrompt,
			contentPolicyConfig,
		);
		if (contentResult.triggered && contentResult.finalAction === "block") {
			const topMatch = contentResult.matchedRules[0];
			const decisionEvent = await recordDecision({
				requestId,
				traceId,
				tenantId: clientId,
				clientId,
				agentId,
				decision: shadowMode ? "observe-injection" : "blocked-injection",
				latencyMs: Date.now() - t0,
				trustDecisionLatencyMs: Date.now() - t0,
				threatTag: `content-policy:${topMatch?.category ?? "unknown"}`,
				details: {
					...decisionMeta,
					...(shadowMode ? { wouldHaveBlocked: true } : {}),
					contentPolicyMatches: contentResult.matchedRules.map((r) => ({
						category: r.category,
						confidence: r.confidence,
					})),
				},
			});
			if (shadowMode) {
				shadowDecision = "blocked-injection";
			} else {
				return errorResponse(
					c,
					400,
					contentResult.explanation,
					blockExplanation({
						triggeredBy: `content policy:${topMatch?.category ?? "unknown"}`,
						confidence: topMatch?.confidence,
						policyVersion,
						suggestedNextAction:
							"Review the matched content category or mark the request as a false positive.",
						receipt: decisionEvent.receipt,
						extra: { policyCategory: topMatch?.category },
					}),
				);
			}
		}
		if (
			contentResult.triggered &&
			contentResult.finalAction === "rewrite" &&
			prompt &&
			bodyObj !== null &&
			rawBody !== undefined &&
			promptPayload.replacementTarget
		) {
			const topMatch = contentResult.matchedRules[0];
			const matchedRule = contentPolicyConfig.rules.find(
				(r) => r.category === topMatch?.category,
			);
			const preset = resolveRewritePreset(
				topMatch?.category ?? "harassment-content",
				matchedRule?.rewritePreset,
			);
			const rw = rewritePrompt(prompt, preset);
			if (rw.changed) {
				bodyObj = applyPromptToBody(
					bodyObj,
					promptPayload.replacementTarget,
					rw.rewritten,
				);
				rawBody = JSON.stringify(bodyObj);
				promptRewriteApplied = rw;
				await recordDecision({
					requestId,
					traceId,
					tenantId: clientId,
					clientId,
					agentId,
					decision: "rewritten-prompt",
					latencyMs: Date.now() - t0,
					trustDecisionLatencyMs: Date.now() - t0,
					threatTag: `content-policy-rewrite:${topMatch?.category ?? "unknown"}`,
					details: {
						...decisionMeta,
						rewritePreset: preset,
						rewriteRules: rw.appliedRules,
						contentPolicyMatches: contentResult.matchedRules.map((r) => ({
							category: r.category,
							confidence: r.confidence,
						})),
					},
				});
			}
		}
		if (
			contentResult.triggered &&
			contentResult.finalAction === "escalate" &&
			prompt
		) {
			const topMatch = contentResult.matchedRules[0];
			const webhookUrl =
				client.escalateWebhook ??
				client.contacts.find((ct) => ct.type === "webhook")?.target;
			const escalation = await createEscalation({
				tenantId: clientId,
				requestId,
				traceId,
				agentId,
				category: topMatch?.category ?? "unknown",
				promptText: prompt,
				webhookUrl,
				details: {
					...decisionMeta,
					contentPolicyMatches: contentResult.matchedRules.map((r) => ({
						category: r.category,
						confidence: r.confidence,
					})),
				},
			});
			await recordDecision({
				requestId,
				traceId,
				tenantId: clientId,
				clientId,
				agentId,
				decision: "escalated",
				latencyMs: Date.now() - t0,
				trustDecisionLatencyMs: Date.now() - t0,
				threatTag: `content-policy-escalate:${topMatch?.category ?? "unknown"}`,
				details: {
					...decisionMeta,
					reviewId: escalation.reviewId,
					webhookDelivered: escalation.webhookDelivered,
				},
			});
			return c.json(
				{
					status: "escalated",
					reviewId: escalation.reviewId,
					message: contentResult.explanation,
					category: topMatch?.category,
					expiresAt: escalation.ticket.expiresAt,
				},
				202,
			);
		}
	}

	// ── Fingerprint check (Redis, ~1ms) — known attack-template pre-filter ────────
	// Normalize before fingerprint check so Unicode-evasion variants map to the same
	// simHash and hit the same fuzzy bucket.
	const fingerprintPromptSource = prompt ?? inspectionPrompt;
	const normalizedPromptForFp = fingerprintPromptSource
		? normalizeHomoglyphs(fingerprintPromptSource).normalize("NFKC")
		: null;
	const fpResult = await (normalizedPromptForFp && !isBypassed
		? checkAttackFingerprint(normalizedPromptForFp)
		: Promise.resolve({ hit: false, penalty: 0, clusterSimilarity: 0 }));

	if (fpResult.hit && (shouldBlockInjection(policy) || shadowMode)) {
		const [rateResult, fpInjectionAdaptive] = await Promise.all([
			rateSignalPromise,
			injectionAdaptiveReceiptForActor(
				agentId,
				MIN_BLOCKED_INJECTION_CONFIDENCE,
				INJECTION_AUTO_FLAG_BASE_PENALTY,
			),
		]);
		const decisionEvent = await recordDecision({
			requestId,
			traceId,
			tenantId: clientId,
			clientId,
			agentId,
			decision: shadowMode ? "observe-injection" : "blocked-injection",
			latencyMs: Date.now() - t0,
			trustDecisionLatencyMs: Date.now() - t0,
			threatTag: "fingerprint-match",
			repScore: undefined,
			details: {
				...decisionMeta,
				...(shadowMode ? { wouldHaveBlocked: true } : {}),
				injection_adaptive: fpInjectionAdaptive,
			},
		});
		if (!shadowMode) {
			recordProxyMetric(client.clientId, {
				requests: 1,
				blockedInjection: 1,
				riskyRequests: 1,
				surchargeUnits: 2,
				latencyMsTotal: Date.now() - t0,
				latencySamples: 1,
			});
		}
		if (!shadowMode && !c.get("isAdmin") && billingApiKey)
			await consumeRequestAuthoritative(
				billingApiKey,
				"read",
				2.5,
				"trap-flagged",
			);
		void rateResult; // already awaited
		if (shadowMode) {
			shadowDecision = "blocked-injection";
		} else {
			return errorResponse(
				c,
				400,
				"Request blocked — known attack pattern",
				blockExplanation({
					triggeredBy: "known attack fingerprint",
					confidence: fpResult.clusterSimilarity,
					policyVersion,
					suggestedNextAction:
						"Keep enforcement on; review the receipt if this request belongs to a trusted test harness.",
					receipt: decisionEvent.receipt,
					extra: {
						threatTag: "fingerprint-match",
						agentId,
						agentIdSource: idSource,
					},
				}),
			);
		}
	}

	// ── Threat intel IOC check (< 1 ms — fast-path block for known-bad prompts) ──
	if (inspectionPrompt && !isBypassed) {
		const intelMatch = checkPromptAgainstThreatIntel(
			inspectionPrompt,
			callerApiKey?.slice(0, 12),
			String(agentId),
		);
		if (intelMatch.matched && intelMatch.ioc) {
			const iocInjectionAdaptive = await injectionAdaptiveReceiptForActor(
				agentId,
				MIN_BLOCKED_INJECTION_CONFIDENCE,
				INJECTION_AUTO_FLAG_BASE_PENALTY,
			);
			const decisionEvent = await recordDecision({
				requestId,
				traceId,
				tenantId: clientId,
				clientId,
				agentId,
				decision: shadowMode ? "observe-injection" : "blocked-injection",
				latencyMs: Date.now() - t0,
				trustDecisionLatencyMs: Date.now() - t0,
				threatTag: `threat-intel:${intelMatch.ioc.id}`,
				details: {
					...decisionMeta,
					...(shadowMode ? { wouldHaveBlocked: true } : {}),
					iocId: intelMatch.ioc.id,
					iocSource: intelMatch.ioc.source,
					injection_adaptive: iocInjectionAdaptive,
				},
			});
			if (!shadowMode) {
				recordProxyMetric(client.clientId, {
					requests: 1,
					blockedInjection: 1,
					riskyRequests: 1,
					latencyMsTotal: Date.now() - t0,
					latencySamples: 1,
				});
			}
			if (shadowMode) {
				shadowDecision = "blocked-injection";
			} else {
				return errorResponse(
					c,
					400,
					"Request blocked — matches threat intelligence IOC",
					blockExplanation({
						triggeredBy: "threat intelligence IOC",
						policyVersion,
						suggestedNextAction:
							"Investigate the IOC source and keep this actor on heightened monitoring.",
						receipt: decisionEvent.receipt,
						extra: { iocId: intelMatch.ioc.id },
					}),
				);
			}
		}
	}

	// ── Prompt intent classification (< 0.5 ms — pure regex, no I/O) ─────────────
	let intentResult: Awaited<ReturnType<typeof classifyPromptIntent>> | null =
		null;
	if (inspectionPrompt && !isBypassed) {
		intentResult = classifyPromptIntent(inspectionPrompt);
		if (intentResult.action === "BLOCK") {
			const intentInjectionAdaptive = await injectionAdaptiveReceiptForActor(
				agentId,
				MIN_BLOCKED_INJECTION_CONFIDENCE,
				INJECTION_AUTO_FLAG_BASE_PENALTY,
			);
			const decisionEvent = await recordDecision({
				requestId,
				traceId,
				tenantId: clientId,
				clientId,
				agentId,
				decision: shadowMode ? "observe-injection" : "blocked-injection",
				latencyMs: Date.now() - t0,
				trustDecisionLatencyMs: Date.now() - t0,
				threatTag: `intent:${intentResult.signals[0] ?? "unknown"}`,
				details: {
					...decisionMeta,
					...(shadowMode ? { wouldHaveBlocked: true } : {}),
					intentSignals: intentResult.signals,
					injection_adaptive: intentInjectionAdaptive,
				},
			});
			if (!shadowMode) {
				recordProxyMetric(client.clientId, {
					requests: 1,
					blockedInjection: 1,
					riskyRequests: 1,
					latencyMsTotal: Date.now() - t0,
					latencySamples: 1,
				});
			}
			if (shadowMode) {
				shadowDecision = "blocked-injection";
			} else {
				return errorResponse(
					c,
					400,
					"Request blocked — malicious intent detected",
					blockExplanation({
						triggeredBy: "prompt intent classifier",
						policyVersion,
						suggestedNextAction:
							"Review intent signals, then mark as valid block or false positive.",
						receipt: decisionEvent.receipt,
						extra: { signals: intentResult.signals, risk: intentResult.risk },
					}),
				);
			}
		}

		// CHALLENGE / FLAG: let the request through but log it so operators can monitor
		// elevated-risk traffic. Response headers are added after the upstream call
		// (see "X-Rep-Intent-Risk" block below), since outHeaders is built there.
		if (intentResult.action === "CHALLENGE" || intentResult.action === "FLAG") {
			logger.info(
				{
					action: intentResult.action,
					agentId,
					clientId,
					risk: intentResult.risk,
					signals: intentResult.signals,
				},
				"Intent classifier elevated risk",
			);
		}
	}

	// ── Parallel gate: PII sanitisation + injection scan + block velocity ────────
	// Independent I/O — run concurrently to cut pre-upstream latency.
	const vsSessionId = `${clientId}:${agentId}`;
	const shouldScan = !!inspectionPrompt && !isBypassed;

	// Promise.allSettled: VeilStream / scan failures degrade gracefully.
	const [vsSettled, scanSettled, velocitySettled] = await Promise.allSettled([
		// 1. PII pseudonymisation (VeilStream)
		privacyProxy && prompt && bodyObj !== null && !isBypassed
			? privacyProxy.sanitizeRequest(vsSessionId, prompt)
			: Promise.resolve(null),

		// 2. Injection scan — scans the original prompt so injections are not masked
		shouldScan && inspectionPrompt
			? inspectPromptWithFallback(
					inspectionPrompt,
					agentId,
					policy.inspectTimeoutMs,
				)
			: Promise.resolve(null),

		// 3. Cross-tenant block velocity — tightens injection threshold for repeat offenders
		getBlockVelocity(agentId),
	]);

	if (vsSettled.status === "rejected") {
		logger.warn(
			{ err: getErrorMessage(vsSettled.reason), sessionId: vsSessionId },
			"VeilStream sanitize failed",
		);
	}
	if (scanSettled.status === "rejected") {
		logger.warn(
			{ err: getErrorMessage(scanSettled.reason), agentId },
			"Injection scan failed",
		);
	}
	if (velocitySettled.status === "rejected") {
		logger.warn(
			{ err: getErrorMessage(velocitySettled.reason), agentId },
			"Block velocity read failed",
		);
	}

	const vsResult = vsSettled.status === "fulfilled" ? vsSettled.value : null;
	const scanResult =
		scanSettled.status === "fulfilled" ? scanSettled.value : null;
	const injectionVelocity =
		velocitySettled.status === "fulfilled"
			? velocitySettled.value
			: EMPTY_BLOCK_VELOCITY;
	const injectionAdaptive = deriveAdaptive(
		injectionVelocity,
		MIN_BLOCKED_INJECTION_CONFIDENCE,
		INJECTION_AUTO_FLAG_BASE_PENALTY,
	);
	const injectionAdaptiveReceipt = injectionAdaptiveReceiptFields(
		injectionVelocity,
		injectionAdaptive,
		MIN_BLOCKED_INJECTION_CONFIDENCE,
	);

	// ── Apply PII sanitisation result ─────────────────────────────────────────────
	let vsSession:
		| Awaited<ReturnType<PrivacyProxy["sanitizeRequest"]>>["session"]
		| null = null;
	if (
		vsResult &&
		vsResult.sanitized !== prompt &&
		bodyObj !== null &&
		rawBody !== undefined &&
		promptPayload.replacementTarget
	) {
		vsSession = vsResult.session;
		const updatedBody = { ...bodyObj };
		const { field, messageIndex } = promptPayload.replacementTarget;
		if (
			field === "messages" &&
			messageIndex !== undefined &&
			Array.isArray(updatedBody.messages)
		) {
			const msgs = updatedBody.messages as Array<Record<string, unknown>>;
			const existing = msgs[messageIndex];
			if (existing) {
				msgs[messageIndex] = {
					...existing,
					content: vsResult.sanitized,
				};
				updatedBody.messages = msgs;
			}
		} else if (typeof updatedBody[field] === "string") {
			updatedBody[field] = vsResult.sanitized;
		}
		rawBody = JSON.stringify(updatedBody);
	}
	if (vsResult?.session) {
		privacyProxy?.saveSession(vsResult.session).catch(() => {
			/* fire-and-forget */
		});
	}

	// ── Session soft-score accumulator (Gap 2 — split-instruction detection) ────────
	// Accumulate non-trivial ML confidence scores across the session window.  A sum
	// ≥ SESSION_ACCUM_THRESHOLD means the session contains a split-instruction sequence
	// even if no individual request crossed the binary detection threshold.
	let effectiveScanResult = scanResult;
	if (
		scanResult &&
		!scanResult.inspection.isInjection &&
		scanResult.inspection.confidence >= SESSION_ACCUM_MIN_CONF
	) {
		const accumulated = await updateSessionAccumulator(
			`${clientId}:${agentId}`,
			scanResult.inspection.confidence,
		);
		if (accumulated >= SESSION_ACCUM_THRESHOLD) {
			effectiveScanResult = {
				...scanResult,
				inspection: {
					...scanResult.inspection,
					isInjection: true,
					threatTag: "session-accumulation",
				},
			};
		}
	}

	// ── Apply injection scan result ───────────────────────────────────────────────
	if (effectiveScanResult) {
		const { inspection: scan, degraded } = effectiveScanResult;
		degradedInspect = degraded;
		const injectionAction = injectionActionForScan(
			policy,
			scan,
			injectionAdaptive.threshold,
		);

		if (injectionAction !== "allow") {
			// Switch agent to fast-lane decay so whitewashing window collapses (Gap 1)
			enterFastLane(agentId).catch((e: unknown) => {
				logger.warn(
					{ err: getErrorMessage(e), agentId },
					"enterFastLane failed",
				);
			});
			enqueueJob(
				"autoFlag",
				() =>
					autoFlagAgent(
						agentId,
						scan.threatTag,
						callerApiKey,
						injectionAdaptive.penalty,
					),
				{ priority: "high" },
			);
			// The fingerprint store is shared by every tenant, so it only learns
			// text that this request's own scan judged an injection. A
			// session-accumulation verdict is about one tenant's session, not
			// about this text, and must not block the same words elsewhere.
			if (normalizedPromptForFp && scanResult?.inspection.isInjection)
				enqueueJob(
					`fp:${agentId}`,
					() => storeAttackFingerprint(normalizedPromptForFp, agentId),
					{ priority: "high", maxRetries: 2 },
				);

			const decision =
				injectionAction === "block" ? "blocked-injection" : "observe-injection";
			const decisionEvent = await recordDecision({
				requestId,
				traceId,
				tenantId: clientId,
				clientId,
				agentId,
				decision,
				latencyMs: Date.now() - t0,
				trustDecisionLatencyMs: Date.now() - t0,
				threatTag: scan.threatTag,
				degraded,
				repScore: undefined,
				details: {
					...decisionMeta,
					...(shadowMode ? { wouldHaveBlocked: true } : {}),
					injection_adaptive: injectionAdaptiveReceipt,
				},
			});
			recordProxyMetric(client.clientId, {
				requests: 1,
				blockedInjection: injectionAction === "block" ? 1 : 0,
				degradedInspections: degraded ? 1 : 0,
				riskyRequests: 1,
				surchargeUnits: injectionAction === "block" ? 2 : 0,
				latencyMsTotal: Date.now() - t0,
				latencySamples: 1,
			});

			if (injectionAction === "block" && !c.get("isAdmin") && billingApiKey)
				await consumeRequestAuthoritative(
					billingApiKey,
					"read",
					2.5,
					"trap-flagged",
				);

			if (injectionAction === "block") {
				return errorResponse(
					c,
					400,
					"Request blocked — prompt injection detected",
					{
						threatTag: scan.threatTag,
						confidence: scan.confidence,
						agentId,
						agentIdSource: idSource,
						degraded,
						...(await networkBlockContext(agentId)),
						receipt: decisionEvent.receipt,
					},
				);
			}
			if (shadowMode) shadowDecision = "blocked-injection";
		}
	}

	// ── Behavioral anomaly engine (< 0.5 ms — SimHash in-memory) ────────────────
	if (inspectionPrompt && !isBypassed) {
		const anomaly = checkBehavioralAnomaly(
			`${clientId}:${agentId}`,
			inspectionPrompt,
		);
		if (anomaly.blocked) {
			const behInjectionAdaptive = await injectionAdaptiveReceiptForActor(
				agentId,
				MIN_BLOCKED_INJECTION_CONFIDENCE,
				INJECTION_AUTO_FLAG_BASE_PENALTY,
			);
			const decisionEvent = await recordDecision({
				requestId,
				traceId,
				tenantId: clientId,
				clientId,
				agentId,
				decision: shadowMode ? "observe-injection" : "blocked-injection",
				latencyMs: Date.now() - t0,
				trustDecisionLatencyMs: Date.now() - t0,
				threatTag: `behavioral:${anomaly.signals[0] ?? "anomaly"}`,
				details: {
					...decisionMeta,
					...(shadowMode ? { wouldHaveBlocked: true } : {}),
					anomalySignals: anomaly.signals,
					velocityRpm: anomaly.velocityRpm,
					duplicateRatio: anomaly.duplicateRatio,
					injection_adaptive: behInjectionAdaptive,
				},
			});
			if (!shadowMode) {
				recordProxyMetric(client.clientId, {
					requests: 1,
					blockedInjection: 1,
					riskyRequests: 1,
					latencyMsTotal: Date.now() - t0,
					latencySamples: 1,
				});
			}
			if (shadowMode) {
				shadowDecision = "blocked-injection";
			} else {
				return errorResponse(
					c,
					429,
					"Request blocked — behavioral anomaly detected",
					blockExplanation({
						triggeredBy: "behavioral anomaly engine",
						policyVersion,
						suggestedNextAction:
							"Replay the incident after policy changes or mark it for false-positive review.",
						receipt: decisionEvent.receipt,
						extra: { signals: anomaly.signals, reason: anomaly.reason },
					}),
				);
			}
		}
	}

	// ── Reputation gate (sequential — nearly always a fast cache hit) ────────────
	timing.mark("inspectionMs");
	// Rate signal is awaited here; it started at request entry and is long done.
	const rateResult = await rateSignalPromise;

	if (clientSide && rateResult.count60s > 20) {
		const decisionEvent = await recordDecision({
			requestId,
			traceId,
			tenantId: clientId,
			clientId,
			agentId,
			decision: "blocked-reputation",
			latencyMs: Date.now() - t0,
			trustDecisionLatencyMs: Date.now() - t0,
			details: {
				...decisionMeta,
				reason: "vibe-shield-rate",
				count60s: rateResult.count60s,
			},
		});
		return errorResponse(
			c,
			429,
			"Vibe shield blocked high-frequency client polling",
			{
				hint: "Increase cache TTL and avoid polling every couple of seconds from browser/mobile.",
				...(await networkBlockContext(agentId)),
				receipt: decisionEvent.receipt,
			},
		);
	}

	// Trigger fast-lane decay when a burst fires (rate-based whitewash prevention)
	if (rateResult.signals.includes("burst-60s")) {
		enterFastLane(agentId).catch((e: unknown) => {
			logger.warn({ err: getErrorMessage(e), agentId }, "enterFastLane failed");
		});
	}

	// Cluster soft-penalty: semantic similarity to known injection centroid
	// (arXiv:2410.22284) — catches evasion variants that slip exact/fuzzy fingerprints
	const clusterPenalty =
		fpResult.clusterSimilarity >= CLUSTER_SIM_THRESHOLD
			? CLUSTER_SOFT_PENALTY
			: 0;
	const penaltyAdj = rateResult.penalty + fpResult.penalty + clusterPenalty;

	const { fromCache, ...repScore } = await resolveScore(agentId, "", "");
	void fromCache;
	// Effective score folds in real-time rate-burst and fingerprint penalties.
	// These are transient (not written to rep_events) so the cache stays clean.
	const effectiveScore = normalizeSecurityScore(
		repScore.combinedScore + penaltyAdj,
	);
	const repTier = getRepTier(effectiveScore, false);

	// Bandit-tuned multiplier: UCB1 learns the effective deterrence level per tenant.
	// Falls back to repTier.multiplier (static DEFAULT_POLICY) when no data exists.
	const tierKey = tierKeyFromLabel(repTier.tier);
	let effectiveMultiplier = repTier.multiplier;
	if (tierKey !== "trusted") {
		const bandit = await getBanditMultiplier(clientId, agentId, tierKey);
		effectiveMultiplier = bandit.multiplier;
	}
	timing.mark("reputationMs");
	const currentBlockVelocity = await blockVelocityPromise;
	updateIdentityConfidence({
		secureModeVerified,
		blockVelocity: currentBlockVelocity,
		networkContributors24h: currentBlockVelocity.distinct_tenants_24h,
	});

	if (!c.get("isAdmin")) {
		if (!billingApiKey)
			return errorResponse(c, 401, "No billing principal resolved for request");
		const result = await consumeRequestAuthoritative(
			billingApiKey,
			"read",
			effectiveMultiplier,
			repTier.tier,
		);
		if (!result.allowed) {
			const decisionEvent = await recordDecision({
				requestId,
				traceId,
				tenantId: clientId,
				clientId,
				agentId,
				decision: "quota-exhausted",
				latencyMs: Date.now() - t0,
				trustDecisionLatencyMs: Date.now() - t0,
				repScore: effectiveScore,
				repTier: repTier.tier,
				details: decisionMeta,
			});
			return errorResponse(c, 429, result.reason, {
				repTier: repTier.tier,
				topup: `${BASE_URL}/billing/checkout/credits`,
				upgrade: `${BASE_URL}/billing/checkout/subscription`,
				receipt: decisionEvent.receipt,
			});
		}
		c.set("quota", result);
	}

	if (shouldBlockReputation(policy, effectiveScore)) {
		// Probation gate (arXiv:2509.05764): instead of permanently blocking every
		// request, enter the agent into a monitored probation that allows 1-in-10
		// requests through.  Five consecutive clean passes graduate the agent with a
		// small score bonus, giving falsely-penalised agents a recovery path.
		const probStatus = await checkProbation(agentId);

		if (!probStatus.inProbation) {
			// First block — enroll in probation for future requests
			enterProbation(agentId).catch((e: unknown) => {
				logger.warn(
					{ err: getErrorMessage(e), agentId },
					"enterProbation failed",
				);
			});
		}

		if (!probStatus.allow) {
			const decisionEvent = await recordDecision({
				requestId,
				traceId,
				tenantId: clientId,
				clientId,
				agentId,
				decision: "blocked-reputation",
				latencyMs: Date.now() - t0,
				trustDecisionLatencyMs: Date.now() - t0,
				repScore: effectiveScore,
				repTier: repTier.tier,
				details: decisionMeta,
			});
			recordProxyMetric(client.clientId, {
				requests: 1,
				blockedReputation: 1,
				degradedInspections: degradedInspect ? 1 : 0,
				riskyRequests: 1,
				surchargeUnits: Math.max(Math.ceil(effectiveMultiplier) - 1, 0),
				latencyMsTotal: Date.now() - t0,
				latencySamples: 1,
			});
			const networkContext = await networkBlockContext(agentId);
			return errorResponse(
				c,
				403,
				"Request blocked — agent reputation below threshold",
				blockExplanation({
					triggeredBy: "caller reputation threshold",
					policyVersion,
					actorReputation: {
						score: effectiveScore,
						tier: repTier.tier,
						threshold: policy.reputationBlockThreshold,
					},
					networkContext,
					suggestedNextAction:
						"Review actor history and move only the affected route to shadow mode if this is a false positive.",
					receipt: decisionEvent.receipt,
					extra: {
						agentId,
						agentIdSource: idSource,
						score: effectiveScore,
						tier: repTier.tier,
						threshold: policy.reputationBlockThreshold,
						probation: probStatus.inProbation,
						...networkContext,
					},
				}),
			);
		}

		// Probation pass-through: log and continue with heightened monitoring
		c.set("probationAgentId", agentId);
		await recordDecision({
			requestId,
			traceId,
			tenantId: clientId,
			clientId,
			agentId,
			decision: "probation-passthrough",
			latencyMs: Date.now() - t0,
			trustDecisionLatencyMs: Date.now() - t0,
			repScore: effectiveScore,
			repTier: repTier.tier,
			details: decisionMeta,
		});
	}

	if (policy.observeOnly && effectiveScore <= policy.reputationBlockThreshold) {
		// Observe mode: log but don't block
		await recordDecision({
			requestId,
			traceId,
			tenantId: clientId,
			clientId,
			agentId,
			decision: "observe-reputation",
			latencyMs: Date.now() - t0,
			trustDecisionLatencyMs: Date.now() - t0,
			repScore: effectiveScore,
			repTier: repTier.tier,
			details: decisionMeta,
		});
	}

	// ── Challenge zone: score between challengeThreshold and blockThreshold ────────
	// Request is allowed through but degraded; a `challenge` receipt is issued so
	// the caller knows this request is under heightened scrutiny.
	const inChallengeZone = shouldChallenge(policy, effectiveScore);
	if (inChallengeZone) {
		await recordDecision({
			requestId,
			traceId,
			tenantId: clientId,
			clientId,
			agentId,
			decision: "challenge",
			latencyMs: Date.now() - t0,
			trustDecisionLatencyMs: Date.now() - t0,
			repScore: effectiveScore,
			repTier: repTier.tier,
			details: decisionMeta,
		});
	}

	// ── Determine if degradation applies to this request ─────────────────────────
	// Degradation in surcharge mode applies to risky/flagged/trapFlagged tiers when
	// a degradePolicy is configured on the tenant.
	const repTierForDegrade = repTier.tier;
	const degradeTierMatch =
		policy.mode !== "block" &&
		(repTierForDegrade === "risky" ||
			repTierForDegrade === "flagged" ||
			repTierForDegrade === "trap-flagged");
	const activeDegradePolicy = effectiveDegradePolicy(
		policy,
		inChallengeZone || degradeTierMatch,
	);

	// ── Forward to upstream ───────────────────────────────────────────────────────
	timing.mark("policyDecisionMs");
	const trustDecisionLatencyMs = Date.now() - t0;
	try {
		await assertSafeProxyForwardUrl(upstreamUrl);
	} catch (e: unknown) {
		logger.error(
			{ err: getErrorMessage(e), upstream: upstreamUrl.hostname },
			"Upstream host validation failed",
		);
		return errorResponse(
			c,
			502,
			safeErrorMessage(e, "Upstream host validation failed"),
		);
	}
	const forwardHeaders = buildForwardHeaders(c.req.header());
	const relayCacheVariant = buildRelayCacheVariant(
		forwardHeaders,
		client.authHeader,
	);
	forwardHeaders["Accept-Encoding"] = "identity";
	forwardHeaders[client.authHeader] = client.authValue;

	const scopesTag = proxyToken
		? createHash("sha256")
				.update([...proxyToken.scopes].sort().join("\0"))
				.digest("hex")
				.slice(0, 12)
		: "";
	const ownerTag = billingApiKey
		? createHash("sha256").update(billingApiKey).digest("hex").slice(0, 12)
		: "none";
	const relayPrincipal = proxyToken
		? `${proxyToken.tokenId}:${scopesTag}`
		: `owner:${ownerTag}`;
	const relayCacheKey =
		clientSide && method === "GET"
			? `relay:${clientId}:${relayPrincipal}:${targetUrl}:${relayCacheVariant}`
			: null;
	if (relayCacheKey) {
		const cached = await runtimeCacheGet<{
			status: number;
			headers: Record<string, string>;
			body: string;
		}>(relayCacheKey);
		if (cached) {
			timing.mark("relayCacheMs");
			const outHeaders: Record<string, string> = {
				...cached.headers,
				"X-Rep-AgentId": String(agentId),
				"X-Rep-Score": String(repScore.combinedScore),
				"X-Rep-Tier": repTier.tier,
				"X-Rep-Multiplier": String(effectiveMultiplier),
				"X-Rep-Source": idSource,
				"X-Rep-Latency": `${Date.now() - t0}ms`,
				"X-Rep-Relay-Cache": "hit",
				"X-Request-ID": requestId,
				"x-request-id": requestId,
				"x-trace-id": traceId,
				...(shadowDecision
					? { "X-Sentinel-Shadow-Decision": shadowDecision }
					: {}),
				"X-Sentinel-Latency-Breakdown": timing.headerValue(),
			};
			const cachedLatency = Date.now() - t0;
			const cachedDecisionEvent = await recordDecision({
				requestId,
				traceId,
				tenantId: clientId,
				clientId,
				agentId,
				decision: "allowed",
				latencyMs: cachedLatency,
				trustDecisionLatencyMs,
				repScore: effectiveScore,
				repTier: repTier.tier,
				details: {
					...decisionMeta,
					relayCache: "hit",
					latencyBreakdownMs: timing.snapshot(),
				},
			});
			if (cachedDecisionEvent.receipt) {
				outHeaders["X-Trust-Receipt-Id"] =
					cachedDecisionEvent.receipt.payload.receipt_id;
			}
			if (c.get("quota")) {
				outHeaders["X-Rep-Billing"] = JSON.stringify(c.get("quota"));
			}
			await applyInferenceBillingHeaders(
				outHeaders,
				clientId,
				billingApiKey,
				cached.body,
				repScore.combinedScore,
			);
			recordProxyMetric(client.clientId, {
				requests: 1,
				forwarded2xx: cached.status >= 200 && cached.status < 300 ? 1 : 0,
				forwarded4xx: cached.status >= 400 && cached.status < 500 ? 1 : 0,
				forwarded5xx: cached.status >= 500 ? 1 : 0,
				degradedInspections: degradedInspect ? 1 : 0,
				riskyRequests: effectiveMultiplier > 1 ? 1 : 0,
				surchargeUnits: Math.max(Math.ceil(effectiveMultiplier) - 1, 0),
				latencyMsTotal: cachedLatency,
				latencySamples: 1,
			});
			return new Response(cached.body, {
				status: cached.status,
				headers: outHeaders,
			});
		}
	}

	let upstream: Response;
	try {
		upstream = await fetchPinnedUrl(upstreamUrl, {
			kind: "proxy",
			method,
			headers: forwardHeaders,
			...(rawBody !== undefined && { body: rawBody }),
			maxBytes: PROXY_MAX_RESPONSE_BYTES,
		});
	} catch (e: unknown) {
		timing.mark("upstreamMs");
		await recordDecision({
			requestId,
			traceId,
			tenantId: clientId,
			clientId,
			agentId,
			decision: "upstream-error",
			latencyMs: Date.now() - t0,
			trustDecisionLatencyMs,
			repScore: effectiveScore,
			details: { ...decisionMeta, latencyBreakdownMs: timing.snapshot() },
		});
		recordProxyMetric(client.clientId, {
			requests: 1,
			upstreamError: 1,
			degradedInspections: degradedInspect ? 1 : 0,
			riskyRequests: effectiveMultiplier > 1 ? 1 : 0,
			surchargeUnits: Math.max(Math.ceil(effectiveMultiplier) - 1, 0),
			latencyMsTotal: Date.now() - t0,
			latencySamples: 1,
		});
		logger.error(
			{ err: getErrorMessage(e), upstream: upstreamUrl.hostname },
			"Upstream unreachable",
		);
		return errorResponse(c, 502, safeErrorMessage(e, "Upstream unreachable"));
	}
	timing.mark("upstreamMs");

	// ── Outcome feedback (off request path) ───────────────────────────────────────
	const repDelta = statusToRepDelta(upstream.status);
	if (repDelta !== null) {
		enqueueJob(
			`feedback:${agentId}`,
			async () => {
				await writeFeedback(agentId, repDelta, "outcome", clientId);
			},
			{ priority: "low", maxRetries: 2 },
		);
	}

	// ── Probation outcome recording ────────────────────────────────────────────────
	const probAgentId = c.get("probationAgentId") as number | undefined;
	if (probAgentId !== undefined) {
		const wasClean =
			!effectiveScanResult?.inspection.isInjection &&
			!rateResult.signals.includes("burst-60s");
		recordProbationOutcome(probAgentId, wasClean)
			.then(({ graduated, bonus }) => {
				if (graduated && bonus > 0) {
					writeFeedback(probAgentId, bonus, "probation-graduate").catch(
						(e: unknown) => {
							logger.warn(
								{ err: getErrorMessage(e), agentId: probAgentId },
								"Probation writeFeedback bonus failed",
							);
						},
					);
				}
			})
			.catch((e: unknown) => {
				logger.warn(
					{ err: getErrorMessage(e), agentId: probAgentId },
					"Probation outcome recording failed",
				);
			});
	}

	// ── Metrics (off request path — already async in recordProxyMetric) ───────────
	const finalLatency = Date.now() - t0;
	const finalDecisionEvent = await recordDecision({
		requestId,
		traceId,
		tenantId: clientId,
		clientId,
		agentId,
		decision: "allowed",
		latencyMs: finalLatency,
		trustDecisionLatencyMs,
		repScore: effectiveScore,
		repTier: repTier.tier,
		details: { ...decisionMeta, latencyBreakdownMs: timing.snapshot() },
	});
	recordProxyMetric(client.clientId, {
		requests: 1,
		forwarded2xx: upstream.status >= 200 && upstream.status < 300 ? 1 : 0,
		forwarded4xx: upstream.status >= 400 && upstream.status < 500 ? 1 : 0,
		forwarded5xx: upstream.status >= 500 ? 1 : 0,
		degradedInspections: degradedInspect ? 1 : 0,
		riskyRequests: effectiveMultiplier > 1 ? 1 : 0,
		surchargeUnits: Math.max(Math.ceil(effectiveMultiplier) - 1, 0),
		latencyMsTotal: finalLatency,
		latencySamples: 1,
	});

	// ── Degradation: latency injection ────────────────────────────────────────────
	if (activeDegradePolicy && activeDegradePolicy.latencyMs > 0) {
		await new Promise<void>((resolve) =>
			setTimeout(resolve, activeDegradePolicy.latencyMs),
		);
	}

	// ── Streaming response with reputation headers ─────────────────────────────────
	const outHeaders: Record<string, string> = {
		"X-Rep-AgentId": String(agentId),
		"X-Rep-Score": String(repScore.combinedScore),
		"X-Rep-Tier": repTier.tier,
		"X-Rep-Multiplier": String(effectiveMultiplier),
		"X-Rep-Source": idSource,
		"X-Rep-Latency": `${finalLatency}ms`,
		"X-Request-ID": requestId,
		"x-request-id": requestId,
		"x-trace-id": traceId,
		...(finalDecisionEvent.receipt
			? { "X-Trust-Receipt-Id": finalDecisionEvent.receipt.payload.receipt_id }
			: {}),
		...(c.get("quota")
			? { "X-Rep-Billing": JSON.stringify(c.get("quota")) }
			: {}),
	};
	upstream.headers.forEach((v, k) => {
		if (!PROXY_DROP_RESPONSE_HEADERS.has(k.toLowerCase())) outHeaders[k] = v;
	});

	if (promptRewriteApplied?.changed) {
		outHeaders["X-Sentinel-Rewritten"] = "1";
		outHeaders["X-Sentinel-Rewrite-Preset"] = promptRewriteApplied.preset;
	}
	if (shadowDecision) {
		outHeaders["X-Sentinel-Shadow-Decision"] = shadowDecision;
	}
	outHeaders["X-Sentinel-Latency-Breakdown"] = timing.headerValue();

	// Surface intent classifier risk on CHALLENGE/FLAG requests so callers can log it.
	if (
		intentResult &&
		(intentResult.action === "CHALLENGE" || intentResult.action === "FLAG")
	) {
		outHeaders["X-Rep-Intent-Risk"] = intentResult.risk;
		outHeaders["X-Rep-Intent-Signals"] = intentResult.signals.join(",");
	}

	// Secure mode for client-side SDKs: only return minimal public flag payload.
	if (secureModeRequired) {
		const text = await upstream.text();
		let parsed: unknown = null;
		try {
			parsed = JSON.parse(text);
		} catch {
			/* keep as null */
		}
		const src =
			parsed &&
			typeof parsed === "object" &&
			parsed !== null &&
			"flags" in parsed
				? ((parsed as { flags?: unknown }).flags ?? parsed)
				: parsed;
		const flags = sanitizeFlagsPayload(src);
		const safeBody = JSON.stringify({ flags, secureMode: true });
		outHeaders["Content-Type"] = "application/json; charset=utf-8";
		outHeaders["Content-Length"] = String(Buffer.byteLength(safeBody, "utf8"));
		outHeaders["X-Rep-Secure-Mode"] = "enforced";
		if (relayCacheKey && shouldCacheBufferedProxyResponse(upstream)) {
			await setRelayCacheIfSmall(
				relayCacheKey,
				{ status: upstream.status, headers: outHeaders, body: safeBody },
				30_000,
			);
		}
		return new Response(safeBody, {
			status: upstream.status,
			headers: outHeaders,
		});
	}

	// ── Degradation: body truncation ──────────────────────────────────────────────
	// When activeDegradePolicy.truncateRatio < 1 we buffer the upstream body and
	// return only a fraction of it.  This is intentionally visible to the caller
	// (response is shorter than expected) so they can detect challenge-mode behaviour.
	if (activeDegradePolicy && activeDegradePolicy.truncateRatio < 1) {
		const fullText = await upstream.text();
		const cutAt = Math.floor(
			fullText.length *
				Math.max(0, Math.min(1, activeDegradePolicy.truncateRatio)),
		);
		const truncated = fullText.slice(0, cutAt);
		outHeaders["X-Rep-Degraded"] = "truncated";
		outHeaders["Content-Length"] = String(Buffer.byteLength(truncated, "utf8"));
		if (relayCacheKey && shouldCacheBufferedProxyResponse(upstream)) {
			await setRelayCacheIfSmall(
				relayCacheKey,
				{ status: upstream.status, headers: outHeaders, body: truncated },
				30_000,
			);
		}
		return new Response(truncated, {
			status: upstream.status,
			headers: outHeaders,
		});
	}

	// ── Veilstream: deanonymize PII in response stream ───────────────────────────
	let responseBody: ReadableStream<Uint8Array> | null = upstream.body;
	if (vsSession && upstream.body) {
		const deanon = vsSession.deanonymizerStream();
		responseBody = upstream.body.pipeThrough(deanon.toTransformStream());
	}

	// Tag challenged responses so callers can detect challenge-mode behaviour.
	if (inChallengeZone) outHeaders["X-Rep-Challenged"] = "1";
	if (activeDegradePolicy && activeDegradePolicy.latencyMs > 0) {
		outHeaders["X-Rep-Degraded"] = `latency:${activeDegradePolicy.latencyMs}ms`;
	}

	// ── Output scanner: inspect response body for exfiltrated data ────────────────
	// Runs on buffered JSON/text responses only (skips SSE streams and large bodies).
	// When a signal fires, the response is replaced with a sanitised error — the
	// caller receives 200 (to avoid tipping off attackers) with an empty-data body.
	const shouldRunOutputScan =
		routePolicy.outputScan !== "off" &&
		(routePolicy.outputScan === "strict" ||
			shouldScanResponse(upstream.status, upstream.headers));
	if (shouldRunOutputScan) {
		const bodyText = await (responseBody
			? new Response(responseBody).text()
			: upstream.text()
		).catch(() => "");

		const scanResult = scanOutputBody(bodyText);

		if (scanResult.blocked) {
			outHeaders["X-Rep-Output-Scan"] = "blocked";
			outHeaders["X-Rep-Output-Scan-Signals"] = scanResult.signals.join(",");
			outHeaders["Content-Type"] = "application/json; charset=utf-8";

			// Log to compliance audit (off request path)
			appendComplianceAuditEvent({
				type: "ai-incident",
				actor: `proxy:${clientId}`,
				clientId,
				severity: scanResult.signals.some(
					(s) =>
						s.startsWith("credential-") ||
						s === "pii-ssn" ||
						s === "pii-credit-card",
				)
					? "critical"
					: "high",
				summary: `Output scanner blocked response: ${scanResult.reason}`,
				details: {
					requestId,
					agentId,
					signals: scanResult.signals,
					offset: scanResult.offset,
				},
			}).catch((e: unknown) =>
				logger.warn(
					{ err: getErrorMessage(e) },
					"Output scanner audit log failed",
				),
			);

			// Record as observability event
			await recordDecision({
				requestId,
				traceId,
				tenantId: clientId,
				clientId,
				agentId,
				decision: "blocked-output-scan",
				latencyMs: Date.now() - t0,
				trustDecisionLatencyMs,
				repScore: effectiveScore,
				details: { ...decisionMeta, outputScanSignals: scanResult.signals },
			});

			const safeBody = JSON.stringify({
				error: "Response blocked by output security policy",
				requestId,
			});
			outHeaders["Content-Length"] = String(
				Buffer.byteLength(safeBody, "utf8"),
			);
			return new Response(safeBody, {
				status: 200,
				headers: outHeaders,
			});
		}

		// Scan passed — return the buffered body (already read, can't re-stream)
		if (relayCacheKey && shouldCacheBufferedProxyResponse(upstream)) {
			await setRelayCacheIfSmall(
				relayCacheKey,
				{ status: upstream.status, headers: outHeaders, body: bodyText },
				30_000,
			);
		}
		await applyInferenceBillingHeaders(
			outHeaders,
			clientId,
			billingApiKey,
			bodyText,
			repScore.combinedScore,
		);
		outHeaders["X-Rep-Output-Scan"] = "clean";
		outHeaders["Content-Length"] = String(Buffer.byteLength(bodyText, "utf8"));
		return new Response(bodyText, {
			status: upstream.status,
			headers: outHeaders,
		});
	}

	// ── Non-scanned path: cache then stream ───────────────────────────────────────
	if (relayCacheKey && shouldCacheBufferedProxyResponse(upstream)) {
		const clone = upstream.clone();
		const bodyText = await clone.text().catch(() => "");
		await applyInferenceBillingHeaders(
			outHeaders,
			clientId,
			billingApiKey,
			bodyText,
			repScore.combinedScore,
		);
		await setRelayCacheIfSmall(
			relayCacheKey,
			{ status: upstream.status, headers: outHeaders, body: bodyText },
			30_000,
		);
	}

	// Stream the body directly — avoids buffering large responses in memory
	return new Response(responseBody, {
		status: upstream.status,
		headers: outHeaders,
	});
});

// ─── Admin ────────────────────────────────────────────────────────────────────

app.use("/admin/*", requireApiKey);
app.route("/admin", adminRouter);

// ─── Free chat: one model, a daily allowance per account ─────────────────────

/** The account behind the browser's session cookie, if it may use chat. */
async function chatSessionUser(c: Context<HonoEnv>): Promise<User | undefined> {
	const session = await readAuthSession(getCookie(c, DASHBOARD_COOKIE));
	if (!session) return undefined;
	if (
		process.env.DATABASE_URL?.trim() &&
		(await hasActiveMfaFactor(session.userId)) &&
		session.assuranceLevel !== "aal2"
	)
		return undefined;
	const user = await getUserByIdAuthoritative(session.userId);
	return user && (DEV_MODE || user.emailVerified) ? user : undefined;
}

const chatPageHeaders = { "cache-control": "no-cache" };
app.get("/chat", (c) =>
	c.html(
		chatAppHtml({
			name: CHAT_APP_NAME,
			prompts: FREE_CHAT_PROMPTS,
			windowMs: FREE_CHAT_WINDOW_MS,
			encrypted: FREE_CHAT_RELAY ? { model: FREE_CHAT_RELAY.model } : undefined,
			turnstileSiteKey: TURNSTILE_SITE_KEY,
			passkeyHost: new URL(BASE_URL).hostname,
			search: Boolean(SEARXNG_URL || BRAVE_SEARCH_API_KEY),
		}),
		200,
		chatPageHeaders,
	),
);
// The verification and encryption code. Its hash is its version, so a browser
// that already has it downloads nothing.
app.get("/chat/secure.js", (c) => {
	const bundle =
		FREE_CHAT_RELAY?.kind === "phala" ? phalaBundle : tinfoilBundle;
	const etag = `"${bundle.CHAT_SECURE_SHA256}"`;
	if (c.req.header("if-none-match") === etag)
		return c.body(null, 304, { ...chatPageHeaders, etag });
	return c.body(bundle.CHAT_SECURE_JS, 200, {
		...chatPageHeaders,
		etag,
		"content-type": "text/javascript; charset=utf-8",
	});
});
app.get("/chat/app.css", (c) =>
	c.body(CHAT_APP_CSS, 200, {
		...chatPageHeaders,
		"content-type": "text/css; charset=utf-8",
	}),
);
app.get("/chat/app.js", (c) =>
	c.body(chatAppScript(), 200, {
		...chatPageHeaders,
		"content-type": "text/javascript; charset=utf-8",
	}),
);

// The chat's blog (src/chat-app/blog.ts): posts are embedded at build time.
// Development only: the owner's personal-use Forma files from the dev data folder (blog-local-fonts.ts).
const LOCAL_BLOG_FONTS = localBlogFonts(
	DEV_MODE ? process.env.CHAT_BLOG_LOCAL_FONTS?.trim() || null : null,
);
const BLOG_STYLES = blogCss(
	{
		formaBanner: Boolean(BLOG_FONTS.formaBanner),
		formaDeck: Boolean(BLOG_FONTS.formaDeck),
	},
	LOCAL_BLOG_FONTS.css,
);
app.get("/chat/blog", (c) =>
	c.html(blogIndexHtml(BLOG_POSTS, CHAT_APP_NAME), 200, chatPageHeaders),
);
app.get("/chat/blog.css", (c) =>
	c.body(BLOG_STYLES, 200, {
		...chatPageHeaders,
		"content-type": "text/css; charset=utf-8",
	}),
);
app.get("/chat/blog/:slug", (c) => {
	const post = BLOG_POSTS.find((entry) => entry.slug === c.req.param("slug"));
	return post
		? c.html(blogPostHtml(post, CHAT_APP_NAME), 200, chatPageHeaders)
		: c.notFound();
});
const BLOG_FONT_FILES: Record<string, string> = {
	"geist.woff2": BLOG_FONTS.geist,
	"geist-mono.woff2": BLOG_FONTS.geistMono,
	...(BLOG_FONTS.formaBanner
		? { "forma-banner.woff2": BLOG_FONTS.formaBanner }
		: {}),
	...(BLOG_FONTS.formaDeck ? { "forma-deck.woff2": BLOG_FONTS.formaDeck } : {}),
};
app.get("/chat/fonts/local/:file", (c) => {
	const font = LOCAL_BLOG_FONTS.files.get(c.req.param("file"));
	if (!font) return c.notFound();
	return c.body(new Uint8Array(font), 200, {
		"content-type": "font/otf",
		"cache-control": "no-cache",
	});
});
app.get("/chat/fonts/:file", (c) => {
	const font = BLOG_FONT_FILES[c.req.param("file")];
	if (!font) return c.notFound();
	return c.body(Buffer.from(font, "base64"), 200, {
		"content-type": "font/woff2",
		// The file never changes under the same name.
		"cache-control": "public, max-age=604800",
	});
});

app.get("/chat/session", async (c) => {
	const user = await chatSessionUser(c);
	return c.json(
		user ? { signedIn: true, email: user.email ?? null } : { signedIn: false },
	);
});

/** Signs the browser in: an HTTP-only cookie its script cannot read. */
async function startChatSession(
	c: Context<HonoEnv>,
	user: User,
): Promise<void> {
	const issued = await issueAuthSession({
		userId: user.id,
		authMethod: user.authMethod === "privy" ? "privy" : "api_key",
		ip: extractClientIp(c, TRUST_PROXY),
		userAgent: c.req.header("user-agent"),
	});
	setCookie(c, DASHBOARD_COOKIE, issued.token, {
		httpOnly: true,
		secure: !DEV_MODE,
		sameSite: "Strict",
		path: "/",
		maxAge: Math.floor(DASHBOARD_SESSION_TTL_MS / 1_000),
	});
}

async function sendChatLoginEmail(to: string, link: string): Promise<void> {
	const response = await fetch("https://api.resend.com/emails", {
		method: "POST",
		headers: {
			Authorization: `Bearer ${RESEND_API_KEY}`,
			"Content-Type": "application/json",
		},
		body: JSON.stringify({
			from: REPORTS_FROM,
			to: [to],
			subject: `Your ${CHAT_APP_NAME} sign-in link`,
			text: `Open this link to sign in. It works once and expires in 15 minutes.\n\n${link}\n\nIf you did not ask for it, ignore this email.`,
		}),
		signal: AbortSignal.timeout(15_000),
	});
	if (!response.ok)
		throw new Error(`Email provider returned ${response.status}`);
}

// Email sign-in: a one-time link, and an account on first use.
app.route(
	"/chat",
	createChatLoginRouter({
		devMode: DEV_MODE,
		baseUrl: BASE_URL,
		store: {
			get: redisGet,
			set: redisSet,
			setNx: redisSetNx,
			del: redisDel,
		},
		findUserByEmail: getUserByEmailAuthoritative,
		findUserById: getUserByIdAuthoritative,
		createUser: createEmailUserAuthoritative,
		verifyEmail: verifyEmailAuthoritative,
		renewVerification: async (email) =>
			(await emailVerificationForResendAuthoritative(email))?.token ?? null,
		sendLink: RESEND_API_KEY ? sendChatLoginEmail : undefined,
		verifyCaptcha: verifyTurnstileIfConfigured,
		allowSignup: async (c) =>
			(await checkRegistrationLimit(extractClientIp(c, TRUST_PROXY))).allowed,
		startSession: startChatSession,
	}),
);

// The account key is exchanged for an HTTP-only cookie, so the page's script
// never holds a credential after sign-in.
app.post("/chat/session", async (c) => {
	const ip = extractClientIp(c, TRUST_PROXY);
	const locked = await authLockoutRejectIfLocked(c, () => ip);
	if (locked) return locked;
	const body = await c.req.json().catch(() => null);
	const apiKey = typeof body?.apiKey === "string" ? body.apiKey.trim() : "";
	const user = apiKey ? await getUserByKeyAuthoritative(apiKey) : undefined;
	if (!user || (!DEV_MODE && !user.emailVerified)) {
		await authLockoutRecordFailure(ip);
		return errorResponse(c, 401, "That key is not valid or not yet active");
	}
	await authLockoutClear(ip);
	await startChatSession(c, user);
	return c.json({ signedIn: true, email: user.email ?? null });
});

app.post("/chat/session/logout", async (c) => {
	const token = getCookie(c, DASHBOARD_COOKIE);
	const session = await readAuthSession(token, { touch: false });
	await revokeAuthSession(token, {
		actorRef: session ? `user:${session.userId}` : "system:logout",
		reason: "user logout",
	});
	deleteCookie(c, DASHBOARD_COOKIE, { path: "/", secure: !DEV_MODE });
	return c.json({ signedIn: false });
});

// Chat takes an API key (for programs) or the page's session cookie. The
// cookie is SameSite=Strict, so another site cannot spend a visitor's prompts.
const chatAccount: MiddlewareHandler<HonoEnv> = async (c, next) => {
	if (c.req.header("x-api-key") || c.req.header("authorization"))
		return requireApiKey(c, next);
	const user = await chatSessionUser(c);
	if (!user) return errorResponse(c, 401, "Sign in to chat");
	c.set("user", user);
	return next();
};

// Passkeys. With a database they live in PostgreSQL, set up at start-up; a
// development server without one keeps them in a local file.
let chatPasskeyBackend: ChatPasskeyStore | null =
	process.env.DATABASE_URL?.trim()
		? null
		: filePasskeyStore(
				process.env.CHAT_PASSKEYS_FILE ??
					`${process.env.DATA_DIR ?? "./data"}/chat-passkeys.json`,
			);
const passkeyBackend = (): ChatPasskeyStore => {
	if (!chatPasskeyBackend) throw new Error("Passkeys are not ready yet");
	return chatPasskeyBackend;
};
const chatPasskeys: ChatPasskeyStore = {
	add: (passkey) => passkeyBackend().add(passkey),
	get: (id) => passkeyBackend().get(id),
	listByUser: (userId) => passkeyBackend().listByUser(userId),
	markUsed: (id, counter, at) => passkeyBackend().markUsed(id, counter, at),
	remove: (userId, id) => passkeyBackend().remove(userId, id),
	removeAllForUser: (userId) => passkeyBackend().removeAllForUser(userId),
};
app.use("/chat/passkeys", chatAccount);
app.use("/chat/passkeys/*", chatAccount);
app.route(
	"/chat",
	createChatPasskeyRouter({
		rpName: CHAT_APP_NAME,
		baseUrl: BASE_URL,
		store: {
			get: redisGet,
			set: redisSet,
			setNx: redisSetNx,
			del: redisDel,
		},
		passkeys: chatPasskeys,
		findUserById: getUserByIdAuthoritative,
		startSession: startChatSession,
	}),
);
// One allowance for both ways of chatting, so they cannot be added together.
const chatAllowance = createChatAllowance({
	limit: FREE_CHAT_PROMPTS,
	windowMs: FREE_CHAT_WINDOW_MS,
	// Read on every prompt, so a plan change applies at once.
	limitFor: async (userId) =>
		chatPromptsPerDay(
			(await getUserByIdAuthoritative(userId))?.plan,
			FREE_CHAT_PROMPTS,
		),
});

// Web search for the private chat: its own allowance, the size of the
// account's daily prompts, so searching cannot be used up by chatting or the
// other way round.
const chatSearchAllowance = createChatAllowance({
	name: "chatsearch",
	limit: FREE_CHAT_PROMPTS,
	windowMs: FREE_CHAT_WINDOW_MS,
	limitFor: async (userId) =>
		chatPromptsPerDay(
			(await getUserByIdAuthoritative(userId))?.plan,
			FREE_CHAT_PROMPTS,
		),
});
app.use("/chat/search", chatAccount);
app.route(
	"/chat",
	createChatSearchRouter({
		searxngUrl: SEARXNG_URL,
		braveApiKey: BRAVE_SEARCH_API_KEY,
		braveEndpoint: BRAVE_SEARCH_ENDPOINT,
		allowance: chatSearchAllowance,
		timeoutMs: CHAT_SEARCH_TIMEOUT_MS,
	}),
);

// Research Chat: prepaid credits, desk tokens and the model proxy. With a
// database the ledger and tokens live in PostgreSQL, set up at start-up; a
// development server without one keeps them in memory.
let researchCreditBackend: ResearchCreditStore | null =
	process.env.DATABASE_URL?.trim() ? null : memoryResearchCreditStore();
let researchDeskTokenBackend: ResearchDeskTokenStore | null =
	process.env.DATABASE_URL?.trim() ? null : memoryResearchDeskTokenStore();
const researchCreditsReady = (): ResearchCreditStore => {
	if (!researchCreditBackend)
		throw new Error("Research Chat credits are not ready yet");
	return researchCreditBackend;
};
let researchOAuthBackend: ResearchOAuthStore | null =
	process.env.DATABASE_URL?.trim() ? null : memoryResearchOAuthStore();
const researchOAuthReady = (): ResearchOAuthStore => {
	if (!researchOAuthBackend)
		throw new Error("Research MCP sign-ins are not ready yet");
	return researchOAuthBackend;
};
const researchOAuth: ResearchOAuthStore = {
	create: (input) => researchOAuthReady().create(input),
	refresh: (token, clientId) => researchOAuthReady().refresh(token, clientId),
	resolveAccess: (token) => researchOAuthReady().resolveAccess(token),
	list: (userId) => researchOAuthReady().list(userId),
	revoke: (userId, id) => researchOAuthReady().revoke(userId, id),
	revokeAllForUser: (userId) => researchOAuthReady().revokeAllForUser(userId),
};
const researchTokensReady = (): ResearchDeskTokenStore => {
	if (!researchDeskTokenBackend)
		throw new Error("Research Chat desk tokens are not ready yet");
	return researchDeskTokenBackend;
};
const researchCredits: ResearchCreditStore = {
	balance: (userId) => researchCreditsReady().balance(userId),
	purchase: (userId, amount, ref, detail) =>
		researchCreditsReady().purchase(userId, amount, ref, detail),
	hold: (userId, amount) => researchCreditsReady().hold(userId, amount),
	settle: (userId, holdId, charge, detail) =>
		researchCreditsReady().settle(userId, holdId, charge, detail),
	release: (userId, holdId) => researchCreditsReady().release(userId, holdId),
	history: (userId, limit) => researchCreditsReady().history(userId, limit),
};
const researchDeskTokens: ResearchDeskTokenStore = {
	issue: (userId) => researchTokensReady().issue(userId),
	resolve: (token) => researchTokensReady().resolve(token),
	revoke: (userId, id) => researchTokensReady().revoke(userId, id),
	revokeAllForUser: (userId) => researchTokensReady().revokeAllForUser(userId),
};
/** What the Stripe webhook does with a paid Checkout Session beyond the user record. */
const checkoutFulfilmentHooks: CheckoutFulfilmentHooks = {
	// 1 cent is 10,000 micro-dollars; the Checkout Session id keys the
	// purchase, so a repeated notice credits once.
	researchTopup: (userId, usdCents, checkoutSessionId) =>
		researchCredits.purchase(userId, usdCents * 10_000, checkoutSessionId, {
			stripeCheckoutSession: checkoutSessionId,
		}),
};
app.use("/research/v1/*", chatAccount);
app.route(
	"/research/v1",
	createResearchAccountRouter({
		credits: researchCredits,
		tokens: researchDeskTokens,
		oauth: researchOAuth,
		devMode: DEV_MODE,
		baseUrl: BASE_URL,
		createCheckout: (user, usdAmount, successUrl, cancelUrl) =>
			createResearchCreditCheckout(user, usdAmount, successUrl, cancelUrl),
	}),
);
// The proxy checks its own desk tokens: a desk never holds an account key.
app.route(
	"/research/model",
	createResearchModelRouter({
		credits: researchCredits,
		tokens: researchDeskTokens,
		...researchModelSettingsFromEnv(),
		topUpUrl: `${BASE_URL}/research/v1/credits/checkout`,
		allowLoopbackHttp: DEV_MODE,
	}),
);
// The hosted Research MCP: a customer's own assistant calls the research tools
// on a desk token or an OAuth sign-in, each call charged from the account's
// credits. Clients name themselves by their metadata document, fetched here.
const researchMcpSettings = researchMcpSettingsFromEnv();
const researchMcpBase = BASE_URL.replace(/\/+$/, "");
app.route(
	"/",
	createResearchOAuthRouter({
		baseUrl: researchMcpBase,
		grants: researchOAuth,
		clients: createResearchOAuthClients({
			allowLoopbackHttp: DEV_MODE,
			fetchDocument: fetchClientDocument,
		}),
		kv: { get: redisGet, set: redisSet, setNx: redisSetNx, del: redisDel },
		sessionUser: chatSessionUser,
		signInUrl: `${researchMcpBase}/chat`,
	}),
);
app.route(
	"/research/mcp",
	createResearchMcpRouter({
		credits: researchCredits,
		tokens: researchDeskTokens,
		oauth: {
			grants: researchOAuth,
			resource: `${researchMcpBase}${RESEARCH_MCP_PATH}`,
			resourceMetadataUrl: `${researchMcpBase}${RESEARCH_MCP_METADATA_PATH}`,
			scope: RESEARCH_MCP_SCOPE,
		},
		upstream: researchMcpSettings.upstream,
		lookupPriceMicros: researchMcpSettings.lookupPriceMicros,
		runPriceMicros: researchMcpSettings.runPriceMicros,
		runsPerAccount: researchMcpSettings.runsPerAccount,
		timeoutMs: researchMcpSettings.timeoutMs,
		maxRequestBytes: 1_048_576,
		topUpUrl: `${BASE_URL}/research/v1/credits/checkout`,
		allowCall: async (userId) =>
			(await redisIncr(
				`research-mcp:calls:${userId}:${Math.floor(Date.now() / 60_000)}`,
				60_000,
			)) <= researchMcpSettings.callsPerMinute,
	}),
);

// Deleting the account: passkeys, then the account with its Stripe customer,
// then this browser's cookie. Its desk tokens and OAuth sign-ins stop working once it is gone;
// its credit ledger is a payment record and is kept.
const deleteAccountRecord = async (userId: string) => {
	const result = await deleteUserAuthoritative(userId, {
		deleteBillingCustomer: deleteStripeCustomer,
	});
	if (result.deleted) {
		await researchDeskTokens.revokeAllForUser(userId);
		await researchOAuth.revokeAllForUser(userId);
	}
	return result;
};
/** The whole deletion, as the retention jobs run it for unconfirmed accounts. */
async function deleteChatAccount(userId: string): Promise<boolean> {
	await chatPasskeys.removeAllForUser(userId);
	return (await deleteAccountRecord(userId)).deleted;
}
app.use("/chat/account/*", chatAccount);
app.route(
	"/chat",
	createChatAccountRouter({
		inOrganization: async (user) =>
			(await listCustodyMemberships(undefined, `user:${user.id}`)).some(
				(membership) => membership.status === "active",
			),
		removePasskeys: (userId) => chatPasskeys.removeAllForUser(userId),
		deleteUser: deleteAccountRecord,
		endSession: (c) =>
			deleteCookie(c, DASHBOARD_COOKIE, { path: "/", secure: !DEV_MODE }),
	}),
);

app.use("/chat/billing/*", chatAccount);
app.route(
	"/chat/billing",
	createChatBillingRouter({
		devMode: DEV_MODE,
		baseUrl: BASE_URL,
		freePrompts: FREE_CHAT_PROMPTS,
		sellable: (plan) => !PLANS[plan].stripePriceId.endsWith("_dev"),
		createCheckout: (user, plan, successUrl, cancelUrl) =>
			createSubscriptionCheckout(user.apiKey, plan, successUrl, cancelUrl, {
				tenantId: user.id,
			}),
		createPortal: createBillingPortalSession,
		// The router calls this only in development mode.
		applyPlan: async (user, plan) => {
			await updateUserAuthoritative(user.apiKey, { plan });
		},
	}),
);

// Encrypted chat: the browser encrypts to a verified enclave and this server
// relays bytes it cannot read. The evidence route is public, like the evidence.
app.use("/chat/e2e/v1/*", chatAccount);
const chatRelayLimits = {
	allowance: chatAllowance,
	maxOutputTokens: FREE_CHAT_MAX_OUTPUT_TOKENS,
	maxRequestBytes: FREE_CHAT_MAX_REQUEST_BYTES,
};
app.route(
	"/chat/e2e",
	FREE_CHAT_RELAY?.kind === "phala"
		? createPhalaRelayRouter({ ...chatRelayLimits, provider: FREE_CHAT_RELAY })
		: createChatRelayRouter({ ...chatRelayLimits, provider: FREE_CHAT_RELAY }),
);

app.use("/chat/v1/*", chatAccount);
app.route(
	"/chat/v1",
	createFreeChatRouter({
		allowance: chatAllowance,
		upstream: FREE_CHAT_UPSTREAM,
		unavailable: FREE_CHAT_RELAY
			? "This server only relays encrypted chats. Use the chat page."
			: undefined,
		maxOutputTokens: FREE_CHAT_MAX_OUTPUT_TOKENS,
		maxRequestBytes: FREE_CHAT_MAX_REQUEST_BYTES,
		allowLoopbackHttp: DEV_MODE,
	}),
);

// ─── Start ────────────────────────────────────────────────────────────────────

export { app, checkoutFulfilmentHooks };

const isMainModule =
	process.argv[1] != null && fileURLToPath(import.meta.url) === process.argv[1];

if (isMainModule) {
	(async () => {
		const pool = await getPgPool();
		if (!DEV_MODE) {
			if (!pool) {
				logger.fatal(
					"PostgreSQL user and audit authority is required in production",
				);
				process.exit(1);
			}
			await pool.query("SELECT 1");
			await assertPostgresRuntimeRoleSafe(pool);

			try {
				const backendName = await redisCacheBackendName();
				if (backendName !== "redis") {
					throw new Error(`expected redis backend, got '${backendName}'`);
				}
			} catch (e: unknown) {
				logger.fatal(
					{ err: getErrorMessage(e) },
					"Redis is required in production but unavailable",
				);
				process.exit(1);
			}
		}

		startBanditFlushScheduler();
		if (!PRIVATE_MODE) startReportingScheduler();
		if (pool) {
			await preparePasskeyTable(pool);
			chatPasskeyBackend = pgPasskeyStore(pool);
			await prepareResearchCreditTables(pool);
			researchCreditBackend = pgResearchCreditStore(pool);
			await prepareResearchDeskTokenTable(pool);
			researchDeskTokenBackend = pgResearchDeskTokenStore(pool);
			await prepareResearchOAuthTable(pool);
			researchOAuthBackend = pgResearchOAuthStore(pool);
			if (OUTBOX_LOCAL_ARCHIVE) {
				await preparePrivateOutboxArchive(pool);
				startUserOutboxDispatcher(pool, privateOutboxPublisher(pool, "user"));
				startSecurityOutboxDispatcher(
					pool,
					privateOutboxPublisher(pool, "security"),
				);
			} else {
				startUserOutboxDispatcher(pool);
				startSecurityOutboxDispatcher(pool);
			}
			// What the privacy inventory keeps no longer leaves: at start, then daily.
			const retain = () =>
				runRetention(pool, {
					archive: OUTBOX_LOCAL_ARCHIVE,
					deleteAccount: deleteChatAccount,
				})
					.then((report) => {
						if (report.failed.length)
							logger.warn({ report }, "Some retention jobs failed");
						else logger.info({ report }, "Retention jobs ran");
					})
					.catch((e: unknown) =>
						logger.warn({ err: getErrorMessage(e) }, "Retention jobs failed"),
					);
			await retain();
			setInterval(retain, 24 * 60 * 60 * 1_000).unref();
		}
		if (!PRIVATE_MODE && FEDERATION_ENABLED) {
			await ensureFederationSchema().catch((e) => {
				logger.warn(
					{ err: getErrorMessage(e) },
					"Federation schema init failed — federation features may be degraded",
				);
			});
		}
		if (!PRIVATE_MODE) {
			await initX402PaymentServer();
			if (FEATURE_MPP_ACTIVE) initMppPaymentServer();
		}
		// Probe inspector immediately, then every 30 s
		if (PRIVATE_MODE) {
			await probeInspector();
			if ((inspectorStatus as InspectorStatus) !== "up")
				throw new Error(
					"Private mode requires the local inspector to be ready",
				);
		} else {
			void probeInspector();
		}
		setInterval(probeInspector, 30_000).unref();
		serve({ fetch: app.fetch, port: PORT, hostname: LISTEN_HOST });
		logger.info(
			{
				mode: DEV_MODE ? "DEV" : "PROD",
				backend: REPUTATION_BACKEND,
				tier: PRODUCT_TIER_PRESET,
				strictSecurity: STRICT_SECURITY_MODE_ENABLED,
				port: PORT,
				listenHost: LISTEN_HOST ?? "all interfaces",
				privyEnabled: PRIVY_ENABLED,
				erc8004Ready: erc8004ReadReady(),
				erc8004Active: FEATURE_ERC8004_ACTIVE,
				x402Enabled: X402_ENABLED,
				x402Active: FEATURE_X402_ACTIVE,
				mppActive: FEATURE_MPP_ACTIVE,
				mppConfigured: FEATURE_MPP_ACTIVE ? mppConfigured() : false,
				federationEnabled: FEDERATION_ENABLED,
			},
			"Reputation API started",
		);
	})().catch((e) => {
		logger.fatal({ err: (e as Error).message }, "Startup fatal error");
		process.exit(1);
	});
}
