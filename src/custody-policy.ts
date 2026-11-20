import { randomUUID } from "node:crypto";
import {
	readJsonFile,
	withFileLock,
	writeJsonFileAtomic,
} from "./file-store.js";

export type CustodyCreditPolicy = {
	policyId: string;
	organizationId: string;
	version: string;
	assetClass: string;
	jurisdiction: string;
	advanceRateBps: number;
	liquidityFactorBps: number;
	maxDurationDays: number;
	maxPrincipalCents: number;
	minAprBps?: number;
	maxAprBps?: number;
	status: "draft" | "active" | "retired";
	createdBy: string;
	approvedBy: string;
	approvedBySecond: string;
	createdAt: string;
};

const DEFAULT_POLICIES: CustodyCreditPolicy[] = [
	{
		policyId: "policy_de_art_v1",
		organizationId: "system",
		version: "de-art-v1",
		assetClass: "high_value_art",
		jurisdiction: "DE",
		advanceRateBps: 5_000,
		liquidityFactorBps: 7_000,
		maxDurationDays: 90,
		maxPrincipalCents: 50_000_000,
		minAprBps: 900,
		maxAprBps: 1_800,
		status: "active",
		createdBy: "system:risk-baseline",
		approvedBy: "system:risk-baseline",
		approvedBySecond: "system:legal-baseline",
		createdAt: "2026-07-10T00:00:00.000Z",
	},
	{
		policyId: "policy_fl_vehicle_v1",
		organizationId: "system",
		version: "fl-vehicle-v1",
		assetClass: "titled_vehicle",
		jurisdiction: "US-FL",
		advanceRateBps: 5_000,
		liquidityFactorBps: 6_500,
		maxDurationDays: 60,
		maxPrincipalCents: 25_000_000,
		minAprBps: 1_000,
		maxAprBps: 2_100,
		status: "active",
		createdBy: "system:risk-baseline",
		approvedBy: "system:risk-baseline",
		approvedBySecond: "system:legal-baseline",
		createdAt: "2026-07-10T00:00:00.000Z",
	},
];

type PolicyDb = { policies: CustodyCreditPolicy[] };
const EMPTY_DB: PolicyDb = { policies: [] };

export class CustodyPolicyConflictError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "CustodyPolicyConflictError";
	}
}

function file(): string {
	return process.env.CUSTODY_POLICY_FILE ?? "./data/custody-policies.json";
}

export function listCustodyPolicies(
	organizationId?: string,
): CustodyCreditPolicy[] {
	const db = readJsonFile<PolicyDb>(file(), EMPTY_DB);
	const customPolicies = db.policies.filter(
		(policy) => !organizationId || policy.organizationId === organizationId,
	);
	const customActiveLanes = new Set(
		customPolicies
			.filter((policy) => policy.status === "active")
			.map((policy) => `${policy.assetClass}\u0000${policy.jurisdiction}`),
	);
	const defaults = DEFAULT_POLICIES.map((policy) =>
		customActiveLanes.has(`${policy.assetClass}\u0000${policy.jurisdiction}`)
			? { ...policy, status: "retired" as const }
			: { ...policy },
	);
	return [...defaults, ...customPolicies].sort((a, b) =>
		b.createdAt.localeCompare(a.createdAt),
	);
}

export function getActiveCustodyPolicy(
	assetClass: string,
	jurisdiction: string,
	organizationId?: string,
): CustodyCreditPolicy {
	const db = readJsonFile<PolicyDb>(file(), EMPTY_DB);
	const exactCustom = db.policies
		.filter(
			(policy) =>
				policy.status === "active" &&
				(!organizationId || policy.organizationId === organizationId) &&
				policy.assetClass === assetClass &&
				policy.jurisdiction === jurisdiction,
		)
		.sort((a, b) => b.createdAt.localeCompare(a.createdAt))[0];
	const exactDefault = DEFAULT_POLICIES.find(
		(policy) =>
			policy.status === "active" &&
			policy.assetClass === assetClass &&
			policy.jurisdiction === jurisdiction,
	);
	return (
		exactCustom ??
		exactDefault ?? {
			policyId: "policy_conservative_fallback",
			organizationId: "system",
			version: "conservative-fallback-v1",
			assetClass,
			jurisdiction,
			advanceRateBps: 4_000,
			liquidityFactorBps: 6_000,
			maxDurationDays: 30,
			maxPrincipalCents: 5_000_000,
			minAprBps: 1_200,
			maxAprBps: 2_400,
			status: "active",
			createdBy: "system:risk-fallback",
			approvedBy: "system:risk-fallback",
			approvedBySecond: "system:legal-fallback",
			createdAt: "2026-07-10T00:00:00.000Z",
		}
	);
}

export async function createCustodyPolicyDraft(
	input: Omit<
		CustodyCreditPolicy,
		"policyId" | "createdAt" | "status" | "approvedBy" | "approvedBySecond"
	>,
): Promise<CustodyCreditPolicy> {
	if ((input.minAprBps ?? 1_200) > (input.maxAprBps ?? 2_400))
		throw new CustodyPolicyConflictError(
			"Policy APR bounds are inverted after applying defaults",
		);
	return withFileLock(file(), () => {
		const db = readJsonFile<PolicyDb>(file(), EMPTY_DB);
		const policy: CustodyCreditPolicy = {
			...input,
			policyId: `policy_${randomUUID()}`,
			status: "draft",
			approvedBy: input.createdBy,
			approvedBySecond: "",
			createdAt: new Date().toISOString(),
		};
		db.policies.push(policy);
		writeJsonFileAtomic(file(), db);
		return policy;
	});
}

export async function approveCustodyPolicy(
	policyId: string,
	actorPrincipalId: string,
): Promise<CustodyCreditPolicy> {
	return withFileLock(file(), () => {
		const db = readJsonFile<PolicyDb>(file(), EMPTY_DB);
		const policy = db.policies.find(
			(candidate) => candidate.policyId === policyId,
		);
		if (!policy) throw new CustodyPolicyConflictError("Policy not found");
		if (policy.status !== "draft")
			throw new CustodyPolicyConflictError(
				"Only draft policies can be approved",
			);
		if (policy.createdBy === actorPrincipalId)
			throw new CustodyPolicyConflictError(
				"Policy activation requires a second authenticated principal",
			);
		for (const candidate of db.policies) {
			if (
				candidate.organizationId === policy.organizationId &&
				candidate.assetClass === policy.assetClass &&
				candidate.jurisdiction === policy.jurisdiction &&
				candidate.status === "active"
			)
				candidate.status = "retired";
		}
		policy.status = "active";
		policy.approvedBySecond = actorPrincipalId;
		writeJsonFileAtomic(file(), db);
		return policy;
	});
}
