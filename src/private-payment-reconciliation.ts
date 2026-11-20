import {
	type PrivatePaymentHash,
	privatePaymentDomainHash,
} from "./private-payment-crypto.js";

export type TreasuryDirection = "OUTBOUND" | "INBOUND";
export type IsoAcknowledgementStatus = "PENDING" | "ACCEPTED" | "REJECTED";
export type ChainSettlementStatus =
	| "NOT_SUBMITTED"
	| "SUBMITTED"
	| "INCLUDED"
	| "FINALIZED"
	| "REORGED"
	| "FAILED";

export type TreasuryJournalLine = {
	account: "shielded_cash" | "treasury_transfer_clearing";
	debitMinor: string;
	creditMinor: string;
};

export type TreasuryJournal = {
	journalId: PrivatePaymentHash;
	kind: "SETTLEMENT" | "REVERSAL";
	currency: string;
	lines: TreasuryJournalLine[];
	isoEventHash: PrivatePaymentHash;
	chainReceiptHash: PrivatePaymentHash;
	postedAt: string;
	postedBy: string;
	reversesJournalId?: PrivatePaymentHash;
};

export type TreasuryReconciliation = {
	organizationId: string;
	instructionId: string;
	direction: TreasuryDirection;
	currency: string;
	amountMinor: string;
	isoMessageHash: PrivatePaymentHash;
	settlementCommitmentHash: PrivatePaymentHash;
	isoStatus: IsoAcknowledgementStatus;
	isoEventHash?: PrivatePaymentHash;
	isoRecordedBy?: string;
	chainStatus: ChainSettlementStatus;
	chainReceiptHash?: PrivatePaymentHash;
	chainConfirmations: number;
	chainRecordedBy?: string;
	journal?: TreasuryJournal;
	reversalJournal?: TreasuryJournal;
	reconciliationStatus: "OPEN" | "MATCHED" | "EXCEPTION" | "REVERSED";
	exceptionCode?:
		| "ISO_REJECTED"
		| "CHAIN_FAILED"
		| "POST_FINALITY_REORG"
		| "AMOUNT_OR_CURRENCY_MISMATCH";
	liveSettlementEnabled: false;
};

export type TreasuryReconciliationRole =
	| "payment_operator"
	| "treasury_accountant"
	| "treasury_reviewer";

export type TreasuryActor = {
	organizationId: string;
	actorId: string;
	roles: readonly TreasuryReconciliationRole[];
};

function requireRole(
	actor: TreasuryActor,
	role: TreasuryReconciliationRole,
): void {
	if (!actor.roles.includes(role))
		throw new Error(`Authenticated role ${role} is required`);
}

function assertAmount(value: string): void {
	if (!/^[1-9][0-9]{0,38}$/.test(value))
		throw new Error("Treasury amount must be a positive integer string");
}

function total(
	lines: TreasuryJournalLine[],
	side: "debitMinor" | "creditMinor",
): bigint {
	return lines.reduce((sum, line) => sum + BigInt(line[side]), 0n);
}

export function assertBalancedTreasuryJournal(journal: TreasuryJournal): void {
	const debits = total(journal.lines, "debitMinor");
	const credits = total(journal.lines, "creditMinor");
	if (debits === 0n || debits !== credits)
		throw new Error("Treasury journal is not balanced");
}

export class TreasuryReconciliationLedger {
	private readonly records = new Map<string, TreasuryReconciliation>();
	private readonly eventKeys = new Set<string>();

	open(input: {
		organizationId: string;
		instructionId: string;
		direction: TreasuryDirection;
		currency: string;
		amountMinor: string;
		isoMessageHash: PrivatePaymentHash;
		settlementCommitmentHash: PrivatePaymentHash;
	}): TreasuryReconciliation {
		assertAmount(input.amountMinor);
		if (!/^[A-Z]{3}$/.test(input.currency))
			throw new Error("ISO 4217 currency is required");
		const recordKey = this.key(input.organizationId, input.instructionId);
		if (this.records.has(recordKey))
			throw new Error("Treasury reconciliation already exists");
		const record: TreasuryReconciliation = {
			...input,
			isoStatus: "PENDING",
			chainStatus: "NOT_SUBMITTED",
			chainConfirmations: 0,
			reconciliationStatus: "OPEN",
			liveSettlementEnabled: false,
		};
		this.records.set(recordKey, record);
		return structuredClone(record);
	}

	recordIsoAcknowledgement(
		actor: TreasuryActor,
		input: {
			instructionId: string;
			status: Exclude<IsoAcknowledgementStatus, "PENDING">;
			isoEventHash: PrivatePaymentHash;
			originalIsoMessageHash: PrivatePaymentHash;
			idempotencyKey: string;
		},
	): TreasuryReconciliation {
		requireRole(actor, "payment_operator");
		const record = this.record(actor.organizationId, input.instructionId);
		if (input.originalIsoMessageHash !== record.isoMessageHash)
			throw new Error(
				"ISO acknowledgement is not bound to the original instruction",
			);
		if (
			!this.once(actor.organizationId, input.idempotencyKey, input.isoEventHash)
		)
			return structuredClone(record);
		record.isoStatus = input.status;
		record.isoEventHash = input.isoEventHash;
		record.isoRecordedBy = actor.actorId;
		if (input.status === "REJECTED") {
			record.reconciliationStatus = "EXCEPTION";
			record.exceptionCode = "ISO_REJECTED";
		}
		return structuredClone(record);
	}

	recordChainStatus(
		actor: TreasuryActor,
		input: {
			instructionId: string;
			status: Exclude<ChainSettlementStatus, "NOT_SUBMITTED">;
			chainReceiptHash: PrivatePaymentHash;
			settlementCommitmentHash: PrivatePaymentHash;
			confirmations: number;
			idempotencyKey: string;
		},
	): TreasuryReconciliation {
		requireRole(actor, "payment_operator");
		if (!Number.isSafeInteger(input.confirmations) || input.confirmations < 0)
			throw new Error("Chain confirmations must be a non-negative integer");
		const record = this.record(actor.organizationId, input.instructionId);
		if (input.settlementCommitmentHash !== record.settlementCommitmentHash)
			throw new Error(
				"Chain receipt is not bound to the instruction settlement commitment",
			);
		if (
			!this.once(
				actor.organizationId,
				input.idempotencyKey,
				input.chainReceiptHash,
			)
		)
			return structuredClone(record);
		record.chainStatus = input.status;
		record.chainReceiptHash = input.chainReceiptHash;
		record.chainConfirmations = input.confirmations;
		record.chainRecordedBy = actor.actorId;
		if (input.status === "FAILED") {
			record.reconciliationStatus = "EXCEPTION";
			record.exceptionCode = "CHAIN_FAILED";
		}
		if (input.status === "REORGED" && record.journal) {
			record.reconciliationStatus = "EXCEPTION";
			record.exceptionCode = "POST_FINALITY_REORG";
		}
		return structuredClone(record);
	}

	postSettlement(
		actor: TreasuryActor,
		input: { instructionId: string; postedAt: string },
	): TreasuryReconciliation {
		requireRole(actor, "treasury_accountant");
		const record = this.record(actor.organizationId, input.instructionId);
		if (record.journal) return structuredClone(record);
		if (
			actor.actorId === record.isoRecordedBy ||
			actor.actorId === record.chainRecordedBy
		)
			throw new Error(
				"Evidence recording and treasury posting require different actors",
			);
		if (!Number.isFinite(Date.parse(input.postedAt)))
			throw new Error("Journal posting time must be an ISO timestamp");
		if (record.isoStatus !== "ACCEPTED" || !record.isoEventHash)
			throw new Error(
				"Accepted ISO acknowledgement is required before posting",
			);
		if (record.chainStatus !== "FINALIZED" || !record.chainReceiptHash)
			throw new Error("Final chain receipt is required before posting");
		const amount = record.amountMinor;
		const lines: TreasuryJournalLine[] =
			record.direction === "OUTBOUND"
				? [
						{
							account: "treasury_transfer_clearing",
							debitMinor: amount,
							creditMinor: "0",
						},
						{ account: "shielded_cash", debitMinor: "0", creditMinor: amount },
					]
				: [
						{ account: "shielded_cash", debitMinor: amount, creditMinor: "0" },
						{
							account: "treasury_transfer_clearing",
							debitMinor: "0",
							creditMinor: amount,
						},
					];
		record.journal = {
			journalId: privatePaymentDomainHash(
				"treasury-settlement-journal",
				record.organizationId,
				record.instructionId,
				record.isoEventHash,
				record.chainReceiptHash,
			),
			kind: "SETTLEMENT",
			currency: record.currency,
			lines,
			isoEventHash: record.isoEventHash,
			chainReceiptHash: record.chainReceiptHash,
			postedAt: input.postedAt,
			postedBy: actor.actorId,
		};
		assertBalancedTreasuryJournal(record.journal);
		record.reconciliationStatus = "MATCHED";
		delete record.exceptionCode;
		return structuredClone(record);
	}

	reverseAfterReorg(
		actor: TreasuryActor,
		input: { instructionId: string; postedAt: string },
	): TreasuryReconciliation {
		requireRole(actor, "treasury_reviewer");
		const record = this.record(actor.organizationId, input.instructionId);
		if (!record.journal || record.exceptionCode !== "POST_FINALITY_REORG")
			throw new Error("A posted settlement with a finality reorg is required");
		if (record.journal.postedBy === actor.actorId)
			throw new Error(
				"Settlement posting and reorg reversal require different actors",
			);
		const lines = record.journal.lines.map((line) => ({
			account: line.account,
			debitMinor: line.creditMinor,
			creditMinor: line.debitMinor,
		}));
		record.reversalJournal = {
			journalId: privatePaymentDomainHash(
				"treasury-reversal-journal",
				record.journal.journalId,
				record.chainReceiptHash ?? "missing-chain-receipt",
			),
			kind: "REVERSAL",
			currency: record.currency,
			lines,
			isoEventHash: record.journal.isoEventHash,
			chainReceiptHash:
				record.chainReceiptHash ?? record.journal.chainReceiptHash,
			postedAt: input.postedAt,
			postedBy: actor.actorId,
			reversesJournalId: record.journal.journalId,
		};
		assertBalancedTreasuryJournal(record.reversalJournal);
		record.reconciliationStatus = "REVERSED";
		return structuredClone(record);
	}

	get(
		organizationId: string,
		instructionId: string,
	): TreasuryReconciliation | undefined {
		const record = this.records.get(this.key(organizationId, instructionId));
		return record ? structuredClone(record) : undefined;
	}

	private key(organizationId: string, instructionId: string): string {
		return `${organizationId}:${instructionId}`;
	}

	private record(
		organizationId: string,
		instructionId: string,
	): TreasuryReconciliation {
		const record = this.records.get(this.key(organizationId, instructionId));
		if (!record) throw new Error("Treasury reconciliation was not found");
		return record;
	}

	private once(
		organizationId: string,
		idempotencyKey: string,
		payloadHash: string,
	): boolean {
		if (!idempotencyKey.trim()) throw new Error("Idempotency key is required");
		const key = `${organizationId}:${idempotencyKey}`;
		if (this.eventKeys.has(`${key}:${payloadHash}`)) return false;
		if ([...this.eventKeys].some((entry) => entry.startsWith(`${key}:`)))
			throw new Error("Idempotency key was reused with a different event");
		this.eventKeys.add(`${key}:${payloadHash}`);
		return true;
	}
}
