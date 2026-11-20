/**
 * TEE routes — /tee/*
 *
 * Lets an organization approve an AMD SEV-SNP launch measurement, admit a key
 * record published on Solana for it, and check answers signed by that key.
 * index.ts applies `requireApiKey` to every route here.
 *
 * Everything is held in memory: approved measurements, their TCB minimums and
 * admitted records are gone after a restart, and are not shared between
 * instances. The registry (`TeeMeasurementRegistry`) has no database yet.
 *
 * Roles come from the caller's organization membership:
 *   security_officer    registers and revokes a measurement
 *   organization_admin  approves it, and must be a different person
 * Any active member may admit a record or check an answer.
 */

import { type Context, Hono } from "hono";
import { z } from "zod";
import type { CustodyAuthorityRole } from "../custody-authority.js";
import type {
	TeeMeasurementRegistry,
	TeeRegistryActor,
	TeeRegistryRole,
} from "../tee-attestation.js";
import {
	admitPublishedOwnedSnpKeyRecord,
	OWNED_SNP_KEY_RECORD_VERSION,
	ownedSnpKeyRecordMemo,
	type PublishedKeyAdmission,
	type SolanaRpc,
} from "../tee-published-record.js";
import {
	OWNED_SNP_RECEIPT_VERSION,
	type OwnedSnpEvidenceVerifier,
	type OwnedSnpPolicy,
	ownedSnpAnswerKeyHash,
	ownedSnpMeasurementHash,
	verifySignedAnswer,
} from "../tee-signed-answer.js";
import type { HonoEnv } from "../types.js";
import { errorResponse } from "../utils/error-response.js";

const PLATFORM = "amd_sev_snp";
const OWNED_SNP_SCOPE = "amd-sev-snp-cpu";

const CUSTODY_ROLE_FOR: Record<TeeRegistryRole, CustodyAuthorityRole> = {
	tee_security_admin: "security_officer",
	tee_measurement_approver: "organization_admin",
};

export type TeeRouterDeps = {
	registry: TeeMeasurementRegistry;
	/** The caller's active membership in the organization, or null. */
	resolveMember: (
		c: Context<HonoEnv>,
		organizationId: string,
	) => Promise<{ actorId: string; roles: readonly string[] } | null>;
	/** Solana JSON-RPC. Without it, admission answers 503. */
	rpc?: SolanaRpc;
	/** The AMD evidence verifier. Without it, admission answers 503. */
	verifyEvidence?: OwnedSnpEvidenceVerifier;
	/** The longest validity, from the block time, a record may claim. */
	maxValiditySeconds: number;
	now?: () => Date;
};

/** A Solana node or the verifier program failed, as opposed to refusing. */
class TeeUpstreamError extends Error {}

function hex(bytes: number) {
	return z.string().regex(new RegExp(`^[a-f0-9]{${bytes * 2}}$`));
}

const OrganizationId = z.string().trim().min(3).max(160);
/** A TCB version as the verifier takes it: a decimal 64-bit number. */
const Tcb = z.string().regex(/^[1-9]\d{0,19}$/);

const PolicySchema = z.object({
	organizationId: OrganizationId,
	measurement: hex(48),
	minimumTcb: Tcb,
	minimumLaunchTcb: Tcb,
});
const RegisterSchema = PolicySchema.extend({
	validUntil: z.string().datetime(),
});
const RevokeSchema = z.object({
	organizationId: OrganizationId,
	measurement: hex(48),
	reason: z.string().trim().min(1).max(500),
});
const EvidenceShape = {
	scope: z.literal(OWNED_SNP_SCOPE),
	measurement: hex(48),
	attestation: z.string().min(1).max(1_400_000),
	nonce: hex(32),
	tls_key_sha256: hex(32),
	answer_key: hex(32),
};
const AdmitSchema = z.object({
	organizationId: OrganizationId,
	signature: z.string().min(64).max(90),
	record: z.object({
		...EvidenceShape,
		version: z.literal(OWNED_SNP_KEY_RECORD_VERSION),
		valid_until: z.number().int().positive(),
	}),
});
const AnswerSchema = z.object({
	organizationId: OrganizationId,
	answer: z.string().max(1_000_000),
	request: z.string().max(4_000_000).optional(),
	receipt: z.object({
		...EvidenceShape,
		version: z.literal(OWNED_SNP_RECEIPT_VERSION),
		request_sha256: hex(32),
		answer_sha256: hex(32),
		signed_at: z.number().int().nonnegative(),
		signature: z.string().max(100),
	}),
});

export function createTeeRouter(deps: TeeRouterDeps): Hono<HonoEnv> {
	if (
		!Number.isSafeInteger(deps.maxValiditySeconds) ||
		deps.maxValiditySeconds <= 0
	)
		throw new Error(
			"TEE key record validity limit must be a whole number of seconds",
		);
	const { registry } = deps;
	const now = deps.now ?? (() => new Date());
	// Both keyed by organization, so one organization never reads another's.
	const policies = new Map<string, OwnedSnpPolicy>();
	const admitted = new Map<
		string,
		{ admission: PublishedKeyAdmission; memo: string }
	>();
	const router = new Hono<HonoEnv>();

	async function memberActor(
		c: Context<HonoEnv>,
		organizationId: string,
		needs?: TeeRegistryRole,
	): Promise<TeeRegistryActor | Response> {
		const member = await deps.resolveMember(c, organizationId);
		if (!member)
			return errorResponse(c, 403, "Organization membership access denied");
		const roles = (Object.keys(CUSTODY_ROLE_FOR) as TeeRegistryRole[]).filter(
			(role) => member.roles.includes(CUSTODY_ROLE_FOR[role]),
		);
		if (needs && !roles.includes(needs))
			return errorResponse(
				c,
				403,
				`Organization role ${CUSTODY_ROLE_FOR[needs]} is required`,
			);
		return { organizationId, actorId: member.actorId, roles };
	}

	/** A refusal from the checks is the caller's answer; anything else is a fault. */
	function refusal(c: Context<HonoEnv>, error: unknown): Response {
		if (error instanceof TeeUpstreamError)
			return errorResponse(c, 502, error.message);
		if (error instanceof Error && error.constructor === Error)
			return errorResponse(c, 422, error.message);
		throw error;
	}

	router.post("/owned-snp/measurements", async (c) => {
		const parsed = RegisterSchema.safeParse(
			await c.req.json().catch(() => null),
		);
		if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());
		const { organizationId, measurement, validUntil } = parsed.data;
		const actor = await memberActor(c, organizationId, "tee_security_admin");
		if (actor instanceof Response) return actor;
		const measurementHash = ownedSnpMeasurementHash(measurement);
		if (registry.measurement(organizationId, PLATFORM, measurementHash))
			return errorResponse(c, 409, "TEE measurement is already registered");
		try {
			const registered = registry.register(actor, {
				platform: PLATFORM,
				measurementHash,
				registeredAt: now().toISOString(),
				validUntil,
			});
			const policy: OwnedSnpPolicy = {
				measurement,
				minimum_tcb: parsed.data.minimumTcb,
				minimum_launch_tcb: parsed.data.minimumLaunchTcb,
			};
			policies.set(`${organizationId}:${measurementHash}`, policy);
			return c.json({ measurement: registered, policy }, 201);
		} catch (error) {
			return refusal(c, error);
		}
	});

	router.post("/owned-snp/measurements/approve", async (c) => {
		const parsed = PolicySchema.safeParse(await c.req.json().catch(() => null));
		if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());
		const { organizationId } = parsed.data;
		const actor = await memberActor(
			c,
			organizationId,
			"tee_measurement_approver",
		);
		if (actor instanceof Response) return actor;
		const measurementHash = ownedSnpMeasurementHash(parsed.data.measurement);
		const policy = policies.get(`${organizationId}:${measurementHash}`);
		const current = registry.measurement(
			organizationId,
			PLATFORM,
			measurementHash,
		);
		if (!policy || !current)
			return errorResponse(c, 404, "TEE measurement is not registered");
		// The approver states the minimums too, so both people agreed to them.
		if (
			policy.minimum_tcb !== parsed.data.minimumTcb ||
			policy.minimum_launch_tcb !== parsed.data.minimumLaunchTcb
		)
			return errorResponse(
				c,
				409,
				"Approval must restate the registered TCB minimums",
			);
		if (current.status !== "PENDING_APPROVAL")
			return errorResponse(c, 409, "TEE measurement is not pending approval");
		if (current.registeredBy === actor.actorId)
			return errorResponse(
				c,
				409,
				"TEE measurement registration and approval require different actors",
			);
		try {
			const approved = registry.approve(actor, {
				platform: PLATFORM,
				measurementHash,
				approvedAt: now().toISOString(),
			});
			return c.json({ measurement: approved, policy });
		} catch (error) {
			return refusal(c, error);
		}
	});

	router.post("/owned-snp/measurements/revoke", async (c) => {
		const parsed = RevokeSchema.safeParse(await c.req.json().catch(() => null));
		if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());
		const { organizationId } = parsed.data;
		const actor = await memberActor(c, organizationId, "tee_security_admin");
		if (actor instanceof Response) return actor;
		const measurementHash = ownedSnpMeasurementHash(parsed.data.measurement);
		const current = registry.measurement(
			organizationId,
			PLATFORM,
			measurementHash,
		);
		if (!current || current.status === "REVOKED")
			return errorResponse(c, 404, "Active TEE measurement was not found");
		try {
			const revoked = registry.revoke(actor, {
				platform: PLATFORM,
				measurementHash,
				revokedAt: now().toISOString(),
				reason: parsed.data.reason,
			});
			return c.json({ measurement: revoked });
		} catch (error) {
			return refusal(c, error);
		}
	});

	router.post("/owned-snp/key-records", async (c) => {
		const parsed = AdmitSchema.safeParse(await c.req.json().catch(() => null));
		if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());
		const { organizationId, signature, record } = parsed.data;
		const actor = await memberActor(c, organizationId);
		if (actor instanceof Response) return actor;
		const { rpc, verifyEvidence } = deps;
		if (!rpc || !verifyEvidence)
			return errorResponse(
				c,
				503,
				"Published key records need a Solana RPC endpoint and an AMD evidence verifier configured",
			);
		const policy = policies.get(
			`${organizationId}:${ownedSnpMeasurementHash(record.measurement)}`,
		);
		if (!policy)
			return errorResponse(
				c,
				422,
				"Key record is for a measurement this organization has not registered",
			);
		try {
			const memo = ownedSnpKeyRecordMemo(record);
			const recordKey = `${organizationId}:${ownedSnpAnswerKeyHash(record.answer_key)}`;
			// The registry takes each quote once, so a repeat gets the held result.
			const held = admitted.get(recordKey);
			if (held?.admission.signature === signature && held.memo === memo)
				return c.json({ admission: held.admission });
			const admission = await admitPublishedOwnedSnpKeyRecord({
				registry,
				organizationId,
				signature,
				record,
				policy,
				maxValiditySeconds: deps.maxValiditySeconds,
				verifiedAt: now().toISOString(),
				rpc: (method, params) =>
					rpc(method, params).catch((error: unknown) => {
						throw new TeeUpstreamError(
							error instanceof Error ? error.message : "Solana RPC failed",
						);
					}),
				verifyEvidence: (request) =>
					verifyEvidence(request).catch(() => {
						throw new TeeUpstreamError("AMD evidence verifier could not run");
					}),
			});
			admitted.set(recordKey, { admission, memo });
			return c.json({ admission }, 201);
		} catch (error) {
			return refusal(c, error);
		}
	});

	router.post("/owned-snp/answers/verify", async (c) => {
		const parsed = AnswerSchema.safeParse(await c.req.json().catch(() => null));
		if (!parsed.success) return errorResponse(c, 422, parsed.error.flatten());
		const { organizationId, receipt } = parsed.data;
		const actor = await memberActor(c, organizationId);
		if (actor instanceof Response) return actor;
		const held = admitted.get(
			`${organizationId}:${ownedSnpAnswerKeyHash(receipt.answer_key)}`,
		)?.admission;
		if (!held)
			return errorResponse(
				c,
				404,
				"No admitted key record covers this answer key",
			);
		// The admission is a snapshot, so the measurement is looked up again:
		// revoking it stops every answer, and its approval period bounds signing.
		const measurement = registry.measurement(
			organizationId,
			PLATFORM,
			held.receipt.measurementHash,
		);
		if (measurement?.status !== "ACTIVE")
			return errorResponse(c, 422, "TEE measurement is no longer active");
		if (receipt.signed_at * 1000 >= Date.parse(measurement.validUntil))
			return errorResponse(
				c,
				422,
				"Answer was signed after the measurement approval ended",
			);
		try {
			const verification = verifySignedAnswer({
				receipt,
				answer: parsed.data.answer,
				request: parsed.data.request,
				attestation: held.receipt,
				verifiedAt: now().toISOString(),
			});
			return c.json({
				verification,
				record: {
					signature: held.signature,
					slot: held.slot,
					publishedAt: held.publishedAt,
					expiresAt: held.receipt.expiresAt,
				},
			});
		} catch (error) {
			return refusal(c, error);
		}
	});

	return router;
}
