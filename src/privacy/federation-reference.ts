import { createHmac } from "node:crypto";
import {
	FEDERATION_REFERENCE_EPOCH_DAYS,
	FEDERATION_REFERENCE_SECRET,
} from "../config.js";

const DAY_MS = 86_400_000;

export type FederationActorReference = `far2_${number}_${string}`;
export type FederationContributorReference = `fcr2_${number}_${string}`;
export type FederationEntityReference = `fer2_${number}_${string}`;

function secret(input?: string): string {
	const value = (input ?? FEDERATION_REFERENCE_SECRET).trim();
	if (value.length < 32)
		throw new Error(
			"FEDERATION_REFERENCE_SECRET must contain at least 32 characters",
		);
	return value;
}

export function federationReferenceEpoch(at = Date.now()): number {
	return Math.floor(at / (FEDERATION_REFERENCE_EPOCH_DAYS * DAY_MS));
}

function derive<Prefix extends "far2" | "fcr2" | "fer2">(
	prefix: Prefix,
	value: string,
	at: number,
	secretOverride?: string,
): `${Prefix}_${number}_${string}` {
	const normalized = value.trim();
	if (!normalized) throw new Error("Federation reference input is required");
	const epoch = federationReferenceEpoch(at);
	const token = createHmac("sha256", secret(secretOverride))
		.update(
			`reputation-api:federation-reference:v2\u0000${prefix}\u0000${epoch}\u0000${normalized}`,
		)
		.digest("base64url");
	return `${prefix}_${epoch}_${token}` as `${Prefix}_${number}_${string}`;
}

export function federationActorReference(
	actorId: number | string,
	at = Date.now(),
	secretOverride?: string,
): FederationActorReference {
	if (
		(typeof actorId === "number" &&
			(!Number.isSafeInteger(actorId) || actorId < 0)) ||
		(typeof actorId === "string" && !actorId.trim())
	)
		throw new Error("Federation actor identity is invalid");
	return derive("far2", String(actorId), at, secretOverride);
}

export function federationContributorReference(
	clientId: string,
	at = Date.now(),
	secretOverride?: string,
): FederationContributorReference {
	return derive("fcr2", clientId, at, secretOverride);
}

export function federationEntityReference(
	entity: string,
	at = Date.now(),
	secretOverride?: string,
): FederationEntityReference {
	return derive("fer2", entity, at, secretOverride);
}

export function federationActorReferenceSet(
	actorId: number | string,
	fromMs: number,
	toMs: number,
	secretOverride?: string,
): FederationActorReference[] {
	if (toMs < fromMs) throw new Error("Federation reference window is invalid");
	const epochMs = FEDERATION_REFERENCE_EPOCH_DAYS * DAY_MS;
	const firstEpoch = Math.floor(fromMs / epochMs);
	const lastEpoch = Math.floor(toMs / epochMs);
	const references: FederationActorReference[] = [];
	for (let epoch = firstEpoch; epoch <= lastEpoch; epoch++) {
		const representativeTime = epoch * epochMs;
		references.push(
			federationActorReference(actorId, representativeTime, secretOverride),
		);
	}
	return references;
}

export function federationContributorReferenceSet(
	clientId: string,
	fromMs: number,
	toMs: number,
	secretOverride?: string,
): FederationContributorReference[] {
	if (toMs < fromMs) throw new Error("Federation reference window is invalid");
	const epochMs = FEDERATION_REFERENCE_EPOCH_DAYS * DAY_MS;
	const firstEpoch = Math.floor(fromMs / epochMs);
	const lastEpoch = Math.floor(toMs / epochMs);
	const references: FederationContributorReference[] = [];
	for (let epoch = firstEpoch; epoch <= lastEpoch; epoch++) {
		references.push(
			federationContributorReference(clientId, epoch * epochMs, secretOverride),
		);
	}
	return references;
}

export function isFederationActorReference(
	value: unknown,
): value is FederationActorReference {
	return (
		typeof value === "string" && /^far2_[0-9]+_[A-Za-z0-9_-]{43}$/.test(value)
	);
}
