import {
	type PrivatePaymentHash,
	privatePaymentDomainHash,
} from "./private-payment-crypto.js";

export type CoSnarkRoundState =
	| "COLLECTING_COMMITMENTS"
	| "COLLECTING_SHARES"
	| "COMPLETED"
	| "ABORTED"
	| "EXPIRED";

export type CoSnarkRound = {
	organizationId: string;
	instructionId: string;
	roundId: string;
	participantIds: string[];
	threshold: number;
	witnessDomainHash: PrivatePaymentHash;
	state: CoSnarkRoundState;
	createdAt: string;
	expiresAt: string;
	commitments: Record<string, PrivatePaymentHash>;
	shares: Record<string, PrivatePaymentHash>;
	randomnessCommitments: Record<string, PrivatePaymentHash>;
	transcriptHash?: PrivatePaymentHash;
	abortTranscriptHash?: PrivatePaymentHash;
	abortReason?: string;
	liveSettlementEnabled: false;
};

function time(value: string, field: string): number {
	const parsed = Date.parse(value);
	if (!Number.isFinite(parsed))
		throw new Error(`${field} must be an ISO timestamp`);
	return parsed;
}

function assertHash(value: string, field: string): void {
	if (!/^sha256:[a-f0-9]{64}$/.test(value))
		throw new Error(`${field} must be a normalized SHA-256 hash`);
}

function key(organizationId: string, roundId: string): string {
	return `${organizationId}:${roundId}`;
}

export function expectedCoSnarkShareHash(input: {
	roundId: string;
	witnessDomainHash: PrivatePaymentHash;
	participantId: string;
	sharePayloadHash: PrivatePaymentHash;
	randomnessCommitmentHash: PrivatePaymentHash;
}): PrivatePaymentHash {
	return privatePaymentDomainHash(
		"co-snark-share",
		input.roundId,
		input.witnessDomainHash,
		input.participantId,
		input.sharePayloadHash,
		input.randomnessCommitmentHash,
	);
}

export class CoSnarkCoordinator {
	private readonly rounds = new Map<string, CoSnarkRound>();
	private readonly usedParticipantCommitments = new Set<PrivatePaymentHash>();
	private readonly usedRandomnessCommitments = new Set<PrivatePaymentHash>();

	createRound(input: {
		organizationId: string;
		instructionId: string;
		roundId: string;
		participantIds: string[];
		threshold: number;
		witnessDomainHash: PrivatePaymentHash;
		createdAt: string;
		expiresAt: string;
	}): CoSnarkRound {
		if (
			!input.organizationId.trim() ||
			!input.instructionId.trim() ||
			!input.roundId.trim()
		)
			throw new Error(
				"Co-SNARK organization, instruction, and round identity are required",
			);
		if (
			input.participantIds.length < 2 ||
			new Set(input.participantIds).size !== input.participantIds.length ||
			input.participantIds.some((participantId) => !participantId.trim())
		)
			throw new Error("Co-SNARK requires distinct participants");
		if (input.threshold < 2 || input.threshold > input.participantIds.length)
			throw new Error("Co-SNARK threshold is invalid");
		if (
			time(input.expiresAt, "expiresAt") <= time(input.createdAt, "createdAt")
		)
			throw new Error("Co-SNARK round validity period is invalid");
		assertHash(input.witnessDomainHash, "witnessDomainHash");
		const roundKey = key(input.organizationId, input.roundId);
		if (this.rounds.has(roundKey))
			throw new Error("Co-SNARK round ID is already used");
		const round: CoSnarkRound = {
			...structuredClone(input),
			state: "COLLECTING_COMMITMENTS",
			commitments: {},
			shares: {},
			randomnessCommitments: {},
			liveSettlementEnabled: false,
		};
		this.rounds.set(roundKey, round);
		return structuredClone(round);
	}

	commit(input: {
		organizationId: string;
		roundId: string;
		participantId: string;
		commitmentHash: PrivatePaymentHash;
		at: string;
	}): CoSnarkRound {
		const round = this.activeRound(
			input.organizationId,
			input.roundId,
			input.at,
		);
		if (round.state !== "COLLECTING_COMMITMENTS")
			throw new Error("Co-SNARK commitment phase is closed");
		if (!round.participantIds.includes(input.participantId))
			throw new Error("Actor is not a round participant");
		if (round.commitments[input.participantId])
			throw new Error("Participant commitment already exists");
		assertHash(input.commitmentHash, "commitmentHash");
		if (this.usedParticipantCommitments.has(input.commitmentHash))
			throw new Error(
				"Participant commitment reuse across rounds is forbidden",
			);
		round.commitments[input.participantId] = input.commitmentHash;
		this.usedParticipantCommitments.add(input.commitmentHash);
		if (Object.keys(round.commitments).length === round.participantIds.length)
			round.state = "COLLECTING_SHARES";
		return structuredClone(round);
	}

	submitShare(input: {
		organizationId: string;
		roundId: string;
		participantId: string;
		sharePayloadHash: PrivatePaymentHash;
		randomnessCommitmentHash: PrivatePaymentHash;
		shareHash: PrivatePaymentHash;
		at: string;
	}): CoSnarkRound {
		const round = this.activeRound(
			input.organizationId,
			input.roundId,
			input.at,
		);
		if (round.state !== "COLLECTING_SHARES")
			throw new Error("Co-SNARK share phase is not active");
		if (!round.commitments[input.participantId])
			throw new Error("Participant has no locked commitment");
		if (round.shares[input.participantId])
			throw new Error("Participant share already exists");
		assertHash(input.sharePayloadHash, "sharePayloadHash");
		assertHash(input.randomnessCommitmentHash, "randomnessCommitmentHash");
		assertHash(input.shareHash, "shareHash");
		if (this.usedRandomnessCommitments.has(input.randomnessCommitmentHash))
			throw new Error("Co-SNARK retry requires fresh participant randomness");
		const expected = expectedCoSnarkShareHash({
			roundId: round.roundId,
			witnessDomainHash: round.witnessDomainHash,
			participantId: input.participantId,
			sharePayloadHash: input.sharePayloadHash,
			randomnessCommitmentHash: input.randomnessCommitmentHash,
		});
		if (expected !== input.shareHash)
			throw new Error("Co-SNARK share domain binding is invalid");
		round.shares[input.participantId] = input.shareHash;
		round.randomnessCommitments[input.participantId] =
			input.randomnessCommitmentHash;
		this.usedRandomnessCommitments.add(input.randomnessCommitmentHash);
		if (Object.keys(round.shares).length >= round.threshold) {
			round.state = "COMPLETED";
			round.transcriptHash = this.transcriptHash(round, "completed");
		}
		return structuredClone(round);
	}

	abort(input: {
		organizationId: string;
		roundId: string;
		actorId: string;
		reason: string;
		at: string;
	}): CoSnarkRound {
		const round = this.activeRound(
			input.organizationId,
			input.roundId,
			input.at,
		);
		if (round.state === "COMPLETED")
			throw new Error("Completed Co-SNARK round cannot be aborted");
		if (!round.participantIds.includes(input.actorId))
			throw new Error("Only a participant may abort the round");
		if (!input.reason.trim())
			throw new Error("Co-SNARK abort reason is required");
		round.state = "ABORTED";
		round.abortReason = input.reason;
		round.abortTranscriptHash = this.transcriptHash(round, "aborted");
		return structuredClone(round);
	}

	getRound(organizationId: string, roundId: string): CoSnarkRound | undefined {
		const round = this.rounds.get(key(organizationId, roundId));
		return round ? structuredClone(round) : undefined;
	}

	private activeRound(
		organizationId: string,
		roundId: string,
		at: string,
	): CoSnarkRound {
		const round = this.rounds.get(key(organizationId, roundId));
		if (!round) throw new Error("Co-SNARK round was not found");
		if (round.state === "ABORTED" || round.state === "EXPIRED")
			throw new Error("Co-SNARK round is sealed");
		if (time(at, "at") >= time(round.expiresAt, "expiresAt")) {
			round.state = "EXPIRED";
			round.abortTranscriptHash = this.transcriptHash(round, "expired");
			throw new Error("Co-SNARK round expired and its transcript was sealed");
		}
		return round;
	}

	private transcriptHash(
		round: CoSnarkRound,
		disposition: string,
	): PrivatePaymentHash {
		return privatePaymentDomainHash(
			"co-snark-transcript",
			round.organizationId,
			round.instructionId,
			round.roundId,
			round.witnessDomainHash,
			disposition,
			...Object.entries(round.commitments).sort().flat(),
			...Object.entries(round.shares).sort().flat(),
		);
	}
}
