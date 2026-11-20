import assert from "node:assert/strict";
import test from "node:test";
import {
	CoSnarkCoordinator,
	expectedCoSnarkShareHash,
} from "../src/co-snark-coordinator.js";
import { privatePaymentDomainHash } from "../src/private-payment-crypto.js";

const hash = (value: string) =>
	privatePaymentDomainHash("co-snark-fixture", value);

test("co-SNARK coordinator seals aborted transcripts and forbids commitment/randomness reuse", () => {
	const coordinator = new CoSnarkCoordinator();
	const base = {
		organizationId: "org_1",
		instructionId: "ppi_1",
		participantIds: ["alice", "bob", "carol"],
		threshold: 2,
		witnessDomainHash: hash("witness-domain"),
		createdAt: "2026-07-14T10:00:00.000Z",
		expiresAt: "2026-07-14T11:00:00.000Z",
	};
	coordinator.createRound({ ...base, roundId: "round-1" });
	for (const participantId of base.participantIds) {
		coordinator.commit({
			organizationId: base.organizationId,
			roundId: "round-1",
			participantId,
			commitmentHash: hash(`commitment-${participantId}`),
			at: "2026-07-14T10:01:00.000Z",
		});
	}
	const randomnessCommitmentHash = hash("randomness-alice-1");
	const sharePayloadHash = hash("share-alice-1");
	coordinator.submitShare({
		organizationId: base.organizationId,
		roundId: "round-1",
		participantId: "alice",
		sharePayloadHash,
		randomnessCommitmentHash,
		shareHash: expectedCoSnarkShareHash({
			roundId: "round-1",
			witnessDomainHash: base.witnessDomainHash,
			participantId: "alice",
			sharePayloadHash,
			randomnessCommitmentHash,
		}),
		at: "2026-07-14T10:02:00.000Z",
	});
	const aborted = coordinator.abort({
		organizationId: base.organizationId,
		roundId: "round-1",
		actorId: "bob",
		reason: "participant unavailable",
		at: "2026-07-14T10:03:00.000Z",
	});
	assert.equal(aborted.state, "ABORTED");
	assert.match(aborted.abortTranscriptHash ?? "", /^sha256:/);
	assert.throws(
		() =>
			coordinator.commit({
				organizationId: base.organizationId,
				roundId: "round-1",
				participantId: "bob",
				commitmentHash: hash("fresh"),
				at: "2026-07-14T10:04:00.000Z",
			}),
		/sealed/,
	);
	coordinator.createRound({ ...base, roundId: "round-2" });
	assert.throws(
		() =>
			coordinator.commit({
				organizationId: base.organizationId,
				roundId: "round-2",
				participantId: "alice",
				commitmentHash: hash("commitment-alice"),
				at: "2026-07-14T10:04:00.000Z",
			}),
		/reuse across rounds/,
	);
	for (const participantId of base.participantIds) {
		coordinator.commit({
			organizationId: base.organizationId,
			roundId: "round-2",
			participantId,
			commitmentHash: hash(`round-2-commitment-${participantId}`),
			at: "2026-07-14T10:05:00.000Z",
		});
	}
	const freshPayload = hash("round-2-share-alice");
	assert.throws(
		() =>
			coordinator.submitShare({
				organizationId: base.organizationId,
				roundId: "round-2",
				participantId: "alice",
				sharePayloadHash: freshPayload,
				randomnessCommitmentHash,
				shareHash: expectedCoSnarkShareHash({
					roundId: "round-2",
					witnessDomainHash: base.witnessDomainHash,
					participantId: "alice",
					sharePayloadHash: freshPayload,
					randomnessCommitmentHash,
				}),
				at: "2026-07-14T10:06:00.000Z",
			}),
		/requires fresh participant randomness/,
	);
});

test("co-SNARK completes only after threshold domain-bound shares", () => {
	const coordinator = new CoSnarkCoordinator();
	const witnessDomainHash = hash("domain-2");
	coordinator.createRound({
		organizationId: "org_1",
		instructionId: "ppi_2",
		roundId: "round-complete",
		participantIds: ["alice", "bob"],
		threshold: 2,
		witnessDomainHash,
		createdAt: "2026-07-14T10:00:00.000Z",
		expiresAt: "2026-07-14T11:00:00.000Z",
	});
	for (const participantId of ["alice", "bob"]) {
		coordinator.commit({
			organizationId: "org_1",
			roundId: "round-complete",
			participantId,
			commitmentHash: hash(`complete-commit-${participantId}`),
			at: "2026-07-14T10:01:00.000Z",
		});
	}
	let finalState = "";
	for (const participantId of ["alice", "bob"]) {
		const sharePayloadHash = hash(`payload-${participantId}`);
		const randomnessCommitmentHash = hash(`randomness-${participantId}`);
		finalState = coordinator.submitShare({
			organizationId: "org_1",
			roundId: "round-complete",
			participantId,
			sharePayloadHash,
			randomnessCommitmentHash,
			shareHash: expectedCoSnarkShareHash({
				roundId: "round-complete",
				witnessDomainHash,
				participantId,
				sharePayloadHash,
				randomnessCommitmentHash,
			}),
			at: "2026-07-14T10:02:00.000Z",
		}).state;
	}
	assert.equal(finalState, "COMPLETED");
	assert.match(
		coordinator.getRound("org_1", "round-complete")?.transcriptHash ?? "",
		/^sha256:/,
	);
});
