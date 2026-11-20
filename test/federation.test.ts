import assert from "node:assert/strict";
import test from "node:test";
import { FEDERATION_REFERENCE_EPOCH_DAYS } from "../src/config.js";
import {
	addToGlobalFeed,
	blendReputationScores,
	contributeSignal,
	getNetworkReputation,
	getRecentFederationSignals,
	hashContributor,
	joinFederation,
	leaveFederation,
	type NetworkReputation,
	redactFederationSignal,
} from "../src/federation.js";
import {
	federationActorReference,
	federationActorReferenceSet,
	federationContributorReference,
	federationEntityReference,
} from "../src/privacy/federation-reference.js";

// ─── hashContributor ─────────────────────────────────────────────────────────

test("contributor references are keyed, versioned, and deterministic within an epoch", () => {
	const at = Date.UTC(2026, 0, 10);
	const reference = hashContributor("acme-corp", at);
	assert.match(reference, /^fcr2_[0-9]+_[A-Za-z0-9_-]{43}$/);
	assert.equal(hashContributor("acme-corp", at), reference);
});

test("hashContributor: different clients produce different hashes", () => {
	const at = Date.UTC(2026, 0, 10);
	const a = hashContributor("client-a", at);
	const b = hashContributor("client-b", at);
	assert.notEqual(a, b);
});

test("federation references rotate and do not expose low-entropy source identifiers", () => {
	const epochMs = FEDERATION_REFERENCE_EPOCH_DAYS * 86_400_000;
	const at = epochMs * 100 + 1;
	const contributor = federationContributorReference("secret-tenant-name", at);
	const actor = federationActorReference(42, at);
	const entity = federationEntityReference("192.0.2.1", at);
	assert.equal(contributor.includes("secret"), false);
	assert.equal(actor.split("_").includes("42"), false);
	assert.equal(entity.includes("192.0.2.1"), false);
	assert.notEqual(actor, federationActorReference(42, at + epochMs));
	assert.notEqual(
		federationActorReference(42, at, "a".repeat(32)),
		federationActorReference(42, at, "b".repeat(32)),
	);
	assert.deepEqual(federationActorReferenceSet(42, at, at + epochMs), [
		federationActorReference(42, at),
		federationActorReference(42, at + epochMs),
	]);
});

test("federation v2 stores only rotating references and purges withdrawn contributions", async () => {
	await joinFederation("private-client-alpha", "contributor", true);
	const signal = await contributeSignal(
		"private-client-alpha",
		42,
		"block-threat-intel",
		"high",
		{
			entityRef: "private.example.internal",
			threatTag: "threat-intel:customer-specific-ioc-123",
		},
	);
	await addToGlobalFeed(signal);
	const serialized = JSON.stringify(signal);
	assert.equal(serialized.includes("private-client-alpha"), false);
	assert.equal(serialized.includes('"actorId":42'), false);
	assert.equal(serialized.includes("private.example.internal"), false);
	assert.equal(serialized.includes("customer-specific-ioc-123"), false);
	assert.equal(signal.threatTag, "threat-intel");
	assert.match(signal.actorRef, /^far2_/);
	assert.match(signal.contributorRef, /^fcr2_/);
	assert.equal("contributorRef" in redactFederationSignal(signal), false);
	assert.equal((await getNetworkReputation(42)).totalSignals7d, 1);
	assert.equal((await getRecentFederationSignals()).length, 1);

	await leaveFederation("private-client-alpha");
	assert.equal((await getNetworkReputation(42)).totalSignals7d, 0);
	assert.equal((await getRecentFederationSignals()).length, 0);
});

// ─── blendReputationScores ───────────────────────────────────────────────────

function makeNetworkRep(
	overrides: Partial<NetworkReputation> = {},
): NetworkReputation {
	return {
		actorId: 42,
		networkScore: 0,
		distinctContributors24h: 0,
		totalSignals7d: 0,
		maxSeverity: "none",
		signalBreakdown: {},
		firstSeenAt: null,
		lastSignalAt: null,
		...overrides,
	};
}

test("blendReputationScores: no network signals returns local score unchanged", () => {
	const result = blendReputationScores(50, makeNetworkRep());
	assert.equal(result.combined, 50);
	assert.equal(result.networkWeight, 0);
	assert.equal(result.networkInfluence, 0);
});

test("blendReputationScores: single contributor gives partial network weight", () => {
	const netRep = makeNetworkRep({
		networkScore: -20,
		distinctContributors24h: 1,
		totalSignals7d: 3,
	});
	const result = blendReputationScores(50, netRep);
	// diversityFactor = min(1/3, 1.0) ≈ 0.333
	// networkWeight = 0.333 * 0.4 ≈ 0.133
	// networkInfluence = -20 * 0.133 ≈ -2.67
	// combined ≈ 50 + (-2.67) ≈ 47.33
	assert.ok(result.combined < 50, "Network should pull score down");
	assert.ok(
		result.combined > 45,
		"Single contributor should have modest effect",
	);
	assert.ok(result.networkWeight > 0);
	assert.ok(result.networkWeight < 0.2);
});

test("blendReputationScores: 3+ contributors reaches max network weight", () => {
	const netRep = makeNetworkRep({
		networkScore: -50,
		distinctContributors24h: 5,
		totalSignals7d: 20,
	});
	const result = blendReputationScores(30, netRep);
	// diversityFactor = min(5/3, 1.0) = 1.0
	// networkWeight = 1.0 * 0.4 = 0.4
	// networkInfluence = -50 * 0.4 = -20
	// combined = 30 + (-20) = 10
	assert.equal(result.combined, 10);
	assert.equal(result.networkWeight, 0.4);
	assert.equal(result.networkInfluence, -20);
});

test("blendReputationScores: local score always dominates (≥60% weight)", () => {
	const netRep = makeNetworkRep({
		networkScore: -100,
		distinctContributors24h: 10,
		totalSignals7d: 100,
	});
	const result = blendReputationScores(80, netRep);
	// networkWeight maxes at 0.4, so local keeps 60%+ influence
	assert.ok(result.networkWeight <= 0.4);
	// combined = 80 + (-100 * 0.4) = 80 - 40 = 40
	assert.equal(result.combined, 40);
	assert.ok(
		result.combined > 0,
		"Local positive score should prevent full negative",
	);
});

test("blendReputationScores: positive local + negative network", () => {
	const netRep = makeNetworkRep({
		networkScore: -30,
		distinctContributors24h: 3,
		totalSignals7d: 10,
	});
	const result = blendReputationScores(60, netRep);
	assert.ok(result.combined < 60, "Network should reduce score");
	assert.ok(result.combined > 40, "Local should still dominate");
});

test("blendReputationScores: zero local + negative network", () => {
	const netRep = makeNetworkRep({
		networkScore: -80,
		distinctContributors24h: 4,
		totalSignals7d: 30,
	});
	const result = blendReputationScores(0, netRep);
	assert.ok(
		result.combined < 0,
		"Network negative should push combined below zero",
	);
});

test("blendReputationScores: diversity factor caps at 1.0", () => {
	const netRep = makeNetworkRep({
		networkScore: -10,
		distinctContributors24h: 100, // way more than 3
		totalSignals7d: 500,
	});
	const result = blendReputationScores(50, netRep);
	// diversityFactor = min(100/3, 1.0) = 1.0
	// networkWeight = 1.0 * 0.4 = 0.4 (capped)
	assert.equal(result.networkWeight, 0.4);
});
