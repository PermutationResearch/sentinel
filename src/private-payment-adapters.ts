import {
	buildReferenceMerkleTree,
	EMPTY_REFERENCE_MERKLE_ROOT,
	type PrivatePaymentHash,
	privatePaymentDomainHash,
} from "./private-payment-crypto.js";

export type PrivateRailReceiptState =
	| "SUBMITTED"
	| "INCLUDED"
	| "FINALIZED"
	| "REORGED"
	| "FAILED"
	| "SHADOW_COMPUTED";

export type PrivateRailSubmission = {
	organizationId: string;
	instructionId: string;
	idempotencyKey: string;
	expectedCommitmentRoot: PrivatePaymentHash;
	proofHash: PrivatePaymentHash;
	nullifiers: PrivatePaymentHash[];
	outputCommitments: PrivatePaymentHash[];
};

export type PrivateRailReceipt = {
	receiptId: PrivatePaymentHash;
	rail: "aztec_local" | "shielded_l1_local";
	organizationId: string;
	instructionId: string;
	state: PrivateRailReceiptState;
	submissionHash: PrivatePaymentHash;
	commitmentRoot: PrivatePaymentHash;
	blockNumber?: number;
	confirmations: number;
	liveSettlementEnabled: false;
	settlementAuthority: false;
	failureReason?: string;
};

export interface PrivateSettlementSimulator {
	readonly rail: PrivateRailReceipt["rail"];
	readonly liveSettlementEnabled: false;
	currentRoot(): PrivatePaymentHash;
	submit(submission: PrivateRailSubmission): PrivateRailReceipt;
	mineBlock(): PrivateRailReceipt[];
	reorg(depth: number): PrivateRailReceipt[];
	getReceipt(receiptId: PrivatePaymentHash): PrivateRailReceipt | undefined;
}

type PendingSubmission = {
	submission: PrivateRailSubmission;
	receiptId: PrivatePaymentHash;
};

type SimulatedBlock = {
	blockNumber: number;
	receiptIds: PrivatePaymentHash[];
	outputCommitments: PrivatePaymentHash[];
	nullifiers: PrivatePaymentHash[];
};

function assertHash(
	value: string,
	field: string,
): asserts value is PrivatePaymentHash {
	if (!/^sha256:[a-f0-9]{64}$/.test(value))
		throw new Error(`${field} must be a SHA-256 hash`);
}

function cloneReceipt(receipt: PrivateRailReceipt): PrivateRailReceipt {
	return { ...receipt };
}

abstract class LocalSettlementSimulator implements PrivateSettlementSimulator {
	abstract readonly rail: PrivateRailReceipt["rail"];
	readonly liveSettlementEnabled = false as const;
	private readonly finalityDepth: number;
	private readonly receipts = new Map<PrivatePaymentHash, PrivateRailReceipt>();
	private readonly idempotency = new Map<string, PrivatePaymentHash>();
	private readonly pending: PendingSubmission[] = [];
	private readonly reservedNullifiers = new Set<PrivatePaymentHash>();
	private readonly blocks: SimulatedBlock[] = [];
	private finalizedCommitments: PrivatePaymentHash[] = [];

	constructor(finalityDepth: number) {
		if (!Number.isSafeInteger(finalityDepth) || finalityDepth < 1)
			throw new Error("Finality depth must be a positive integer");
		this.finalityDepth = finalityDepth;
	}

	currentRoot(): PrivatePaymentHash {
		return this.finalizedCommitments.length === 0
			? EMPTY_REFERENCE_MERKLE_ROOT
			: buildReferenceMerkleTree(this.finalizedCommitments).root;
	}

	submit(submission: PrivateRailSubmission): PrivateRailReceipt {
		const idempotencyScope = `${submission.organizationId}:${submission.idempotencyKey}`;
		const existingId = this.idempotency.get(idempotencyScope);
		if (existingId) {
			const existing = this.receipts.get(existingId);
			if (!existing) throw new Error("Idempotency receipt is missing");
			const attemptedHash = this.submissionHash(submission);
			if (attemptedHash !== existing.submissionHash)
				throw new Error(
					"Idempotency key was reused with a different submission",
				);
			return cloneReceipt(existing);
		}
		if (
			!submission.organizationId.trim() ||
			!submission.instructionId.trim() ||
			!submission.idempotencyKey.trim()
		)
			throw new Error(
				"Organization, instruction, and idempotency key are required",
			);
		assertHash(submission.expectedCommitmentRoot, "expectedCommitmentRoot");
		assertHash(submission.proofHash, "proofHash");
		if (submission.expectedCommitmentRoot !== this.currentRoot())
			throw new Error(
				"Proof commitment root does not match the current rail root",
			);
		if (submission.nullifiers.length === 0)
			throw new Error("At least one nullifier is required");
		if (new Set(submission.nullifiers).size !== submission.nullifiers.length)
			throw new Error("Duplicate nullifiers in one submission are forbidden");
		for (const nullifier of submission.nullifiers) {
			assertHash(nullifier, "nullifier");
			if (this.reservedNullifiers.has(nullifier))
				throw new Error("Nullifier was already spent or reserved");
		}
		for (const commitment of submission.outputCommitments)
			assertHash(commitment, "outputCommitment");
		const submissionHash = this.submissionHash(submission);
		const receiptId = privatePaymentDomainHash(
			"rail-receipt",
			this.rail,
			submissionHash,
		);
		const receipt: PrivateRailReceipt = {
			receiptId,
			rail: this.rail,
			organizationId: submission.organizationId,
			instructionId: submission.instructionId,
			state: "SUBMITTED",
			submissionHash,
			commitmentRoot: this.currentRoot(),
			confirmations: 0,
			liveSettlementEnabled: false,
			settlementAuthority: false,
		};
		this.receipts.set(receiptId, receipt);
		this.idempotency.set(idempotencyScope, receiptId);
		this.pending.push({ submission: structuredClone(submission), receiptId });
		for (const nullifier of submission.nullifiers)
			this.reservedNullifiers.add(nullifier);
		return cloneReceipt(receipt);
	}

	mineBlock(): PrivateRailReceipt[] {
		const blockNumber = (this.blocks.at(-1)?.blockNumber ?? 0) + 1;
		const included = this.pending.splice(0);
		const block: SimulatedBlock = {
			blockNumber,
			receiptIds: included.map((item) => item.receiptId),
			outputCommitments: included.flatMap(
				(item) => item.submission.outputCommitments,
			),
			nullifiers: included.flatMap((item) => item.submission.nullifiers),
		};
		this.blocks.push(block);
		this.finalizedCommitments.push(...block.outputCommitments);
		const root = this.currentRoot();
		for (const item of included) {
			const receipt = this.receipts.get(item.receiptId);
			if (!receipt) throw new Error("Pending receipt is missing");
			receipt.state = "INCLUDED";
			receipt.blockNumber = blockNumber;
			receipt.commitmentRoot = root;
		}
		this.refreshConfirmations();
		return included.map((item) => {
			const receipt = this.receipts.get(item.receiptId);
			if (!receipt) throw new Error("Included receipt is missing");
			return cloneReceipt(receipt);
		});
	}

	reorg(depth: number): PrivateRailReceipt[] {
		if (!Number.isSafeInteger(depth) || depth < 1 || depth > this.blocks.length)
			throw new Error("Reorg depth is out of range");
		const removed = this.blocks.splice(this.blocks.length - depth, depth);
		const removedCommitmentCount = removed.reduce(
			(sum, block) => sum + block.outputCommitments.length,
			0,
		);
		this.finalizedCommitments.splice(
			this.finalizedCommitments.length - removedCommitmentCount,
			removedCommitmentCount,
		);
		const changed: PrivateRailReceipt[] = [];
		for (const block of removed) {
			for (const nullifier of block.nullifiers)
				this.reservedNullifiers.delete(nullifier);
			for (const receiptId of block.receiptIds) {
				const receipt = this.receipts.get(receiptId);
				if (!receipt) throw new Error("Reorg receipt is missing");
				receipt.state = "REORGED";
				receipt.confirmations = 0;
				receipt.commitmentRoot = this.currentRoot();
				changed.push(cloneReceipt(receipt));
			}
		}
		this.refreshConfirmations();
		return changed;
	}

	getReceipt(receiptId: PrivatePaymentHash): PrivateRailReceipt | undefined {
		const receipt = this.receipts.get(receiptId);
		return receipt ? cloneReceipt(receipt) : undefined;
	}

	private submissionHash(
		submission: PrivateRailSubmission,
	): PrivatePaymentHash {
		return privatePaymentDomainHash(
			"rail-submission",
			this.rail,
			submission.organizationId,
			submission.instructionId,
			submission.expectedCommitmentRoot,
			submission.proofHash,
			...submission.nullifiers,
			...submission.outputCommitments,
		);
	}

	private refreshConfirmations(): void {
		const head = this.blocks.at(-1)?.blockNumber ?? 0;
		for (const receipt of this.receipts.values()) {
			if (
				receipt.blockNumber === undefined ||
				(receipt.state !== "INCLUDED" && receipt.state !== "FINALIZED")
			)
				continue;
			receipt.confirmations = head - receipt.blockNumber + 1;
			if (receipt.confirmations >= this.finalityDepth)
				receipt.state = "FINALIZED";
		}
	}
}

export class AztecLocalAdapter extends LocalSettlementSimulator {
	readonly rail = "aztec_local" as const;
}

export class ShieldedL1LocalAdapter extends LocalSettlementSimulator {
	readonly rail = "shielded_l1_local" as const;
}

export type FhenixShadowReceipt = {
	receiptId: PrivatePaymentHash;
	rail: "fhenix_shadow";
	organizationId: string;
	instructionId: string;
	state: "SHADOW_COMPUTED";
	encryptedInputHandleHash: PrivatePaymentHash;
	encryptedOutputHandleHash: PrivatePaymentHash;
	operation: "add" | "subtract" | "compare";
	requestHash: PrivatePaymentHash;
	liveSettlementEnabled: false;
	settlementAuthority: false;
	canAuthorizePayment: false;
};

export class FhenixShadowAdapter {
	readonly rail = "fhenix_shadow" as const;
	readonly liveSettlementEnabled = false as const;
	private readonly receipts = new Map<string, FhenixShadowReceipt>();

	compute(input: {
		organizationId: string;
		instructionId: string;
		idempotencyKey: string;
		encryptedInputHandleHash: PrivatePaymentHash;
		operation: FhenixShadowReceipt["operation"];
	}): FhenixShadowReceipt {
		if (
			!input.organizationId.trim() ||
			!input.instructionId.trim() ||
			!input.idempotencyKey.trim()
		)
			throw new Error(
				"Organization, instruction, and idempotency key are required",
			);
		assertHash(input.encryptedInputHandleHash, "encryptedInputHandleHash");
		const scope = `${input.organizationId}:${input.idempotencyKey}`;
		const requestHash = privatePaymentDomainHash(
			"fhenix-shadow-request",
			input.organizationId,
			input.instructionId,
			input.encryptedInputHandleHash,
			input.operation,
		);
		const existing = this.receipts.get(scope);
		if (existing) {
			if (existing.requestHash !== requestHash)
				throw new Error(
					"Fhenix shadow idempotency key was reused with a different request",
				);
			return { ...existing };
		}
		const encryptedOutputHandleHash = privatePaymentDomainHash(
			"fhenix-shadow-output",
			input.organizationId,
			input.instructionId,
			input.encryptedInputHandleHash,
			input.operation,
		);
		const receipt: FhenixShadowReceipt = {
			receiptId: privatePaymentDomainHash(
				"fhenix-shadow-receipt",
				encryptedOutputHandleHash,
			),
			rail: "fhenix_shadow",
			organizationId: input.organizationId,
			instructionId: input.instructionId,
			state: "SHADOW_COMPUTED",
			encryptedInputHandleHash: input.encryptedInputHandleHash,
			encryptedOutputHandleHash,
			operation: input.operation,
			requestHash,
			liveSettlementEnabled: false,
			settlementAuthority: false,
			canAuthorizePayment: false,
		};
		this.receipts.set(scope, receipt);
		return { ...receipt };
	}
}
