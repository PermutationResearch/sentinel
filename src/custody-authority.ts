import { randomUUID } from "node:crypto";
import { CustodyPgRepository } from "./custody-pg.js";
import {
	readJsonFile,
	withFileLock,
	writeJsonFileAtomic,
} from "./file-store.js";
import { getPgPool } from "./pg-storage.js";
import { getErrorMessage } from "./utils/errors.js";

export const CUSTODY_AUTHORITY_ROLES = [
	"organization_admin",
	"provider_admin",
	"asset_operator",
	"credit_originator",
	"credit_officer",
	"risk_officer",
	"compliance_officer",
	"security_officer",
	"operations_officer",
	"funding_officer",
	"servicer",
	"model_creator",
	"model_approver",
	"model_promoter",
	"policy_approver",
	"auditor",
] as const;

export type CustodyAuthorityRole = (typeof CUSTODY_AUTHORITY_ROLES)[number];

export type CustodyMembership = {
	membershipId: string;
	organizationId: string;
	principalId: string;
	roles: CustodyAuthorityRole[];
	status: "active" | "suspended" | "revoked";
	grantedByPrincipalId: string;
	createdAt: string;
	updatedAt?: string;
};

type AuthorityDb = { memberships: CustodyMembership[] };
const EMPTY_DB: AuthorityDb = { memberships: [] };

function file(): string {
	return (
		process.env.CUSTODY_AUTHORITY_FILE ?? "./data/custody-authorities.json"
	);
}

export class CustodyAuthorityError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "CustodyAuthorityError";
	}
}

let repositoryPromise: Promise<CustodyPgRepository> | undefined;

async function postgresRepository(): Promise<CustodyPgRepository | null> {
	if (!process.env.DATABASE_URL?.trim()) return null;
	repositoryPromise ??= (async () => {
		const pool = await getPgPool();
		if (!pool)
			throw new CustodyAuthorityError(
				"PostgreSQL organization authority is unavailable",
			);
		const repository = new CustodyPgRepository(pool);
		await repository.initialize();
		return repository;
	})();
	return repositoryPromise;
}

async function authorityOperation<T>(operation: () => Promise<T>): Promise<T> {
	try {
		return await operation();
	} catch (error) {
		if (error instanceof CustodyAuthorityError) throw error;
		throw new CustodyAuthorityError(getErrorMessage(error));
	}
}

export function validateCustodyRoleSet(
	roles: CustodyAuthorityRole[],
): CustodyAuthorityRole[] {
	const unique = [...new Set(roles)];
	if (unique.length === 0)
		throw new CustodyAuthorityError(
			"At least one organization role is required",
		);
	for (const role of unique) {
		if (!(CUSTODY_AUTHORITY_ROLES as readonly string[]).includes(role))
			throw new CustodyAuthorityError(`Unknown organization role: ${role}`);
	}
	if (unique.includes("auditor") && unique.length > 1)
		throw new CustodyAuthorityError(
			"The auditor role is read-only and cannot be combined with an operating role",
		);
	if (
		unique.includes("model_creator") &&
		(unique.includes("model_approver") || unique.includes("model_promoter"))
	)
		throw new CustodyAuthorityError(
			"Model creators cannot approve or promote their own model authority",
		);
	if (
		unique.includes("credit_originator") &&
		(unique.includes("credit_officer") ||
			unique.includes("risk_officer") ||
			unique.includes("funding_officer"))
	)
		throw new CustodyAuthorityError(
			"Credit origination cannot be combined with approval, risk, or funding authority",
		);
	return unique;
}

export async function listCustodyMemberships(
	organizationId?: string,
	requestingPrincipalId?: string,
): Promise<CustodyMembership[]> {
	const repository = await postgresRepository();
	if (repository) {
		if (organizationId) {
			if (!requestingPrincipalId)
				throw new CustodyAuthorityError(
					"Authenticated principal is required to list organization memberships",
				);
			return authorityOperation(
				async () =>
					(await repository.listOrganizationMemberships({
						organizationId,
						requestingPrincipalId,
					})) as CustodyMembership[],
			);
		}
		if (!requestingPrincipalId)
			throw new CustodyAuthorityError(
				"Principal is required for cross-organization membership discovery",
			);
		return authorityOperation(
			async () =>
				(await repository.listPrincipalMemberships(
					requestingPrincipalId,
				)) as CustodyMembership[],
		);
	}
	const memberships = readJsonFile<AuthorityDb>(file(), EMPTY_DB).memberships;
	const scoped = organizationId
		? memberships.filter(
				(membership) => membership.organizationId === organizationId,
			)
		: memberships;
	return requestingPrincipalId && !organizationId
		? scoped.filter(
				(membership) => membership.principalId === requestingPrincipalId,
			)
		: scoped;
}

export async function activeCustodyMembership(
	principalId: string,
	organizationId?: string,
): Promise<CustodyMembership | null> {
	const repository = await postgresRepository();
	if (repository && organizationId)
		return authorityOperation(
			async () =>
				(await repository.activeOrganizationMembership({
					principalId,
					organizationId,
				})) as CustodyMembership | null,
		);
	return (
		(await listCustodyMemberships(organizationId, principalId)).find(
			(membership) =>
				membership.principalId === principalId &&
				membership.status === "active",
		) ?? null
	);
}

export async function requireCustodyAuthority(
	principalId: string,
	organizationId: string,
	role: CustodyAuthorityRole,
): Promise<CustodyMembership> {
	const membership = await activeCustodyMembership(principalId, organizationId);
	if (!membership?.roles.includes(role))
		throw new CustodyAuthorityError(
			`Authenticated principal lacks ${role} in organization ${organizationId}`,
		);
	return membership;
}

export async function grantCustodyMembership(input: {
	organizationId: string;
	principalId: string;
	roles: CustodyAuthorityRole[];
	grantedByPrincipalId: string;
	bootstrap?: boolean;
}): Promise<CustodyMembership> {
	const roles = validateCustodyRoleSet(input.roles);
	const repository = await postgresRepository();
	if (repository)
		return authorityOperation(
			async () =>
				(input.bootstrap
					? repository.bootstrapOrganization({
							organizationId: input.organizationId,
							principalId: input.principalId,
							roles,
						})
					: repository.grantOrganizationMembership({
							organizationId: input.organizationId,
							principalId: input.principalId,
							roles,
							grantedByPrincipalId: input.grantedByPrincipalId,
						})) as Promise<CustodyMembership>,
		);
	if (!input.bootstrap)
		await requireCustodyAuthority(
			input.grantedByPrincipalId,
			input.organizationId,
			"organization_admin",
		);
	return withFileLock(file(), () => {
		const db = readJsonFile<AuthorityDb>(file(), EMPTY_DB);
		// Bootstrap creates an organization. One that has ever had a member
		// exists, whatever that member's status, as in the Postgres repository.
		if (
			input.bootstrap &&
			db.memberships.some(
				(membership) => membership.organizationId === input.organizationId,
			)
		)
			throw new CustodyAuthorityError("Organization already exists");
		const existing = db.memberships.find(
			(membership) =>
				membership.organizationId === input.organizationId &&
				membership.principalId === input.principalId &&
				membership.status === "active",
		);
		if (existing)
			throw new CustodyAuthorityError("Active membership already exists");
		const membership: CustodyMembership = {
			membershipId: `membership_${randomUUID()}`,
			organizationId: input.organizationId,
			principalId: input.principalId,
			roles,
			status: "active",
			grantedByPrincipalId: input.grantedByPrincipalId,
			createdAt: new Date().toISOString(),
		};
		db.memberships.push(membership);
		writeJsonFileAtomic(file(), db);
		return membership;
	});
}

export async function updateCustodyMembership(input: {
	organizationId: string;
	membershipId: string;
	roles?: CustodyAuthorityRole[];
	status?: CustodyMembership["status"];
	changedByPrincipalId: string;
}): Promise<CustodyMembership> {
	if (!input.roles && !input.status)
		throw new CustodyAuthorityError(
			"Membership update requires roles or status",
		);
	const roles = input.roles ? validateCustodyRoleSet(input.roles) : undefined;
	const repository = await postgresRepository();
	if (repository)
		return authorityOperation(
			async () =>
				repository.updateOrganizationMembership({
					...input,
					roles,
				}) as Promise<CustodyMembership>,
		);

	await requireCustodyAuthority(
		input.changedByPrincipalId,
		input.organizationId,
		"organization_admin",
	);
	return withFileLock(file(), () => {
		const db = readJsonFile<AuthorityDb>(file(), EMPTY_DB);
		const membership = db.memberships.find(
			(candidate) =>
				candidate.organizationId === input.organizationId &&
				candidate.membershipId === input.membershipId,
		);
		if (!membership)
			throw new CustodyAuthorityError("Organization membership not found");
		const nextRoles = roles ?? membership.roles;
		const nextStatus = input.status ?? membership.status;
		const removesActiveAdmin =
			membership.status === "active" &&
			membership.roles.includes("organization_admin") &&
			(nextStatus !== "active" || !nextRoles.includes("organization_admin"));
		if (
			removesActiveAdmin &&
			!db.memberships.some(
				(candidate) =>
					candidate.membershipId !== membership.membershipId &&
					candidate.organizationId === input.organizationId &&
					candidate.status === "active" &&
					candidate.roles.includes("organization_admin"),
			)
		)
			throw new CustodyAuthorityError(
				"Cannot remove or suspend the final active organization administrator",
			);
		membership.roles = nextRoles;
		membership.status = nextStatus;
		membership.grantedByPrincipalId = input.changedByPrincipalId;
		membership.updatedAt = new Date().toISOString();
		writeJsonFileAtomic(file(), db);
		return membership;
	});
}
