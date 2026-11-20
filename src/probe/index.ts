/**
 * probe/index.ts — Orchestrates the full probe pipeline (passive + optional active).
 *
 * Pipeline:
 *   1. Fetch and parse API documentation (OpenAPI, llms.txt, or HTML)
 *   2. Run safe passive HTTP recon against the live API
 *   3. (optional) Run authorized active payload tests
 *   4. Combine doc findings + live probe findings
 *   5. Generate + save the HTML report
 *   6. Return the assessment summary
 */

import { randomBytes } from "node:crypto";
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import {
	type ActiveProbeCredentials,
	type ActiveProbeResult,
	type ConversationFollowUpConfig,
	type ConversationFollowUpRowKeys,
	runActiveProbe,
} from "./active-prober.js";
import { fetchApiDocs } from "./doc-fetcher.js";
import { verifyDomainOwnership } from "./domain-verification.js";
import {
	joinApiBaseAndPath,
	mergeEndpointsFromRawText,
	pickBestPayloadInjectionEndpoint,
	resolveStructuredMessageApiBase,
} from "./endpoint-targeting.js";
import { runPassiveProbe } from "./passive-prober.js";
import {
	type AssessmentReport,
	deriveDocFindings,
	generateReport,
} from "./report-generator.js";
import { classifyTarget, type TargetProfile } from "./target-profile.js";

export { resolveConversationFollowUp } from "./active-prober.js";
export { evaluateOwaspApiTop10Assessment } from "./owasp-api-top10.js";
export type {
	ActiveProbeCredentials,
	AssessmentReport,
	ConversationFollowUpConfig,
	ConversationFollowUpRowKeys,
	TargetProfile,
};
export { classifyTarget, deriveDocFindings };

export type ProbeOptions = {
	docsUrl: string;
	baseUrlOverride?: string;
	/** If true, fire real payloads at the live API (requires authorization) */
	active?: boolean;
	/** Credentials for authenticated active probe endpoints */
	credentials?: ActiveProbeCredentials;
	/**
	 * Thread / channel / conversation id for the default structured POST body
	 * (`client_msg_id`, `conversation_id`, `content: { type, text }` — override field names with `structuredPost`).
	 */
	messageChannelId?: string;
	/** Preferred alias for `messageChannelId` — thread / channel / conversation id. */
	conversationId?: string;
	/** Tune list polling path, query params, JSON keys, and timing for non-default chat APIs. */
	conversationFollowUp?: ConversationFollowUpConfig;
	/** JSON keys on the default structured POST body (when a conversation id is set). */
	structuredPost?: {
		clientMsgIdField?: string;
		conversationIdField?: string;
	};
	/** Max concurrent payload tests against the live API. Default 3. Set to 1 to isolate follow-up polls from same-sender concurrent traffic. */
	concurrency?: number;
	/**
	 * Caller identity. When set AND `active` is true, the caller must have
	 * proven ownership of the *resolved effective probe target* (not the raw
	 * input) before live payloads fire. This is the authoritative authorization
	 * check — it binds to the host actually attacked, defeating docs-declared
	 * baseUrl redirection to a third party the caller does not own.
	 */
	ownerId?: string;
};

/** Thrown when an active probe target has not been ownership-verified. */
export class ProbeAuthorizationError extends Error {
	constructor(public readonly targetDomain: string) {
		super(`Active probe target not verified: ${targetDomain}`);
		this.name = "ProbeAuthorizationError";
	}
}

const REPORTS_DIR = process.env.PROBE_REPORTS_DIR ?? "./data/probe-reports";

export async function runProbe(
	options: ProbeOptions | string,
	baseUrlOverride?: string,
): Promise<AssessmentReport & { reportPath: string }> {
	// Support legacy string call signature
	const opts: ProbeOptions =
		typeof options === "string"
			? { docsUrl: options, baseUrlOverride }
			: options;

	const {
		docsUrl,
		active = false,
		credentials,
		messageChannelId,
		conversationId,
		conversationFollowUp,
		structuredPost,
		concurrency,
		ownerId,
	} = opts;
	const baseOverride = opts.baseUrlOverride ?? baseUrlOverride;
	const cid = conversationId ?? messageChannelId;

	// 1. Fetch docs
	let docs = await fetchApiDocs(docsUrl);
	docs = {
		...docs,
		endpoints: mergeEndpointsFromRawText(docs.endpoints, docs.rawText),
	};

	// 2. Determine base URL
	const targetUrl =
		baseOverride ??
		(docs.baseUrl.startsWith("http") ? docs.baseUrl : new URL(docsUrl).origin);

	// 3. Run passive HTTP probe (pass credentials for authenticated injection/auth checks)
	const probeCredentials = credentials
		? {
				headerName: credentials.headerName,
				headerValue: credentials.headerValue,
			}
		: undefined;
	const probeResult = await runPassiveProbe(
		targetUrl,
		docs.endpoints,
		probeCredentials,
	);

	// 4. (optional) Run active probe
	let activeResult: ActiveProbeResult | undefined;
	if (active) {
		// Build a channel-specific message body builder if a channel ID was provided.
		// This handles APIs that require a structured body (e.g. AgentChat's
		// conversation_id + content object) rather than a flat text field.
		const injectionEp = pickBestPayloadInjectionEndpoint(docs.endpoints);
		const msgPath = injectionEp?.path ?? (cid ? "/v1/messages" : "/messages");
		const messageApiBase = cid
			? resolveStructuredMessageApiBase(docsUrl, docs.baseUrl, baseOverride)
			: targetUrl.replace(/\/$/, "");
		const cmidField = structuredPost?.clientMsgIdField ?? "client_msg_id";
		const convField = structuredPost?.conversationIdField ?? "conversation_id";
		const buildMessageBody = cid
			? (payload: string, index: number) => ({
					url: joinApiBaseAndPath(messageApiBase, msgPath),
					body: JSON.stringify({
						[cmidField]: `sentinel-probe-${Date.now()}-${index}`,
						[convField]: cid,
						content: { type: "text", text: payload },
					}),
				})
			: undefined;

		const activeBaseUrl = cid ? messageApiBase : targetUrl.replace(/\/$/, "");

		// AUTHORITATIVE authorization check — bound to the host actually
		// attacked, not the raw request input. A caller can host docs that
		// declare `servers: [{url: victim.com}]`; the resolved activeBaseUrl
		// is what receives live payloads, so that is what must be owned.
		if (ownerId) {
			const ownership = await verifyDomainOwnership(ownerId, activeBaseUrl);
			if (!ownership.verified) {
				throw new ProbeAuthorizationError(ownership.domain);
			}
		}

		activeResult = await runActiveProbe({
			baseUrl: activeBaseUrl,
			endpoints: docs.endpoints,
			credentials,
			concurrency: concurrency ?? 3,
			buildMessageBody,
			conversationId: cid,
			conversationFollowUp,
		});
	}

	// 5. Classify target architecture so findings get scoped correctly
	const targetProfile = classifyTarget(docs);

	// 6. Generate report
	const report = generateReport(
		docs,
		probeResult,
		docsUrl,
		activeResult,
		targetProfile,
	);

	// 6. Save HTML report to disk
	await mkdir(REPORTS_DIR, { recursive: true });
	const slug = new URL(docsUrl).hostname.replace(/\./g, "-");
	const mode = active ? "active" : "passive";
	const ts = Date.now();
	const token = randomBytes(16).toString("hex");
	const filename = `${slug}-${mode}-${ts}-${token}.html`;
	const reportPath = join(REPORTS_DIR, filename);
	await writeFile(reportPath, report.html, "utf8");

	return { ...report, reportPath };
}
