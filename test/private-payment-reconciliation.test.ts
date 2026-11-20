import assert from "node:assert/strict";
import test from "node:test";
import { privatePaymentDomainHash } from "../src/private-payment-crypto.js";
import {
	assertBalancedTreasuryJournal,
	TreasuryReconciliationLedger,
} from "../src/private-payment-reconciliation.js";

const hash = (value: string) =>
	privatePaymentDomainHash("reconciliation-fixture", value);
const operator = {
	organizationId: "org_1",
	actorId: "operator",
	roles: ["payment_operator"] as const,
};
const accountant = {
	organizationId: "org_1",
	actorId: "accountant",
	roles: ["treasury_accountant"] as const,
};
const reviewer = {
	organizationId: "org_1",
	actorId: "reviewer",
	roles: ["treasury_reviewer"] as const,
};

test("treasury posts only after ISO acceptance and chain finality, then balances by currency", () => {
	const ledger = new TreasuryReconciliationLedger();
	ledger.open({
		organizationId: "org_1",
		instructionId: "ppi_1",
		direction: "OUTBOUND",
		currency: "USD",
		amountMinor: "12500000",
		isoMessageHash: hash("iso-message"),
		settlementCommitmentHash: hash("settlement-1"),
	});
	assert.throws(
		() =>
			ledger.postSettlement(accountant, {
				instructionId: "ppi_1",
				postedAt: "2026-07-14T10:00:00.000Z",
			}),
		/ISO acknowledgement/,
	);
	ledger.recordIsoAcknowledgement(operator, {
		instructionId: "ppi_1",
		status: "ACCEPTED",
		isoEventHash: hash("pacs-002"),
		originalIsoMessageHash: hash("iso-message"),
		idempotencyKey: "iso-1",
	});
	ledger.recordChainStatus(operator, {
		instructionId: "ppi_1",
		status: "INCLUDED",
		chainReceiptHash: hash("chain-receipt"),
		settlementCommitmentHash: hash("settlement-1"),
		confirmations: 1,
		idempotencyKey: "chain-1",
	});
	assert.throws(
		() =>
			ledger.postSettlement(accountant, {
				instructionId: "ppi_1",
				postedAt: "2026-07-14T10:01:00.000Z",
			}),
		/Final chain receipt/,
	);
	ledger.recordChainStatus(operator, {
		instructionId: "ppi_1",
		status: "FINALIZED",
		chainReceiptHash: hash("chain-receipt-final"),
		settlementCommitmentHash: hash("settlement-1"),
		confirmations: 12,
		idempotencyKey: "chain-2",
	});
	const posted = ledger.postSettlement(accountant, {
		instructionId: "ppi_1",
		postedAt: "2026-07-14T10:02:00.000Z",
	});
	assert.equal(posted.reconciliationStatus, "MATCHED");
	assert.ok(posted.journal);
	assertBalancedTreasuryJournal(posted.journal);
	assert.equal(posted.liveSettlementEnabled, false);
});

test("post-finality reorg creates an exception and requires dual-control reversal", () => {
	const ledger = new TreasuryReconciliationLedger();
	ledger.open({
		organizationId: "org_1",
		instructionId: "ppi_2",
		direction: "INBOUND",
		currency: "EUR",
		amountMinor: "1000",
		isoMessageHash: hash("iso-2"),
		settlementCommitmentHash: hash("settlement-2"),
	});
	ledger.recordIsoAcknowledgement(operator, {
		instructionId: "ppi_2",
		status: "ACCEPTED",
		isoEventHash: hash("iso-ack-2"),
		originalIsoMessageHash: hash("iso-2"),
		idempotencyKey: "iso-2",
	});
	ledger.recordChainStatus(operator, {
		instructionId: "ppi_2",
		status: "FINALIZED",
		chainReceiptHash: hash("chain-final-2"),
		settlementCommitmentHash: hash("settlement-2"),
		confirmations: 20,
		idempotencyKey: "chain-final-2",
	});
	ledger.postSettlement(accountant, {
		instructionId: "ppi_2",
		postedAt: "2026-07-14T10:02:00.000Z",
	});
	const reorged = ledger.recordChainStatus(operator, {
		instructionId: "ppi_2",
		status: "REORGED",
		chainReceiptHash: hash("chain-reorg-2"),
		settlementCommitmentHash: hash("settlement-2"),
		confirmations: 0,
		idempotencyKey: "chain-reorg-2",
	});
	assert.equal(reorged.exceptionCode, "POST_FINALITY_REORG");
	assert.throws(
		() =>
			ledger.reverseAfterReorg(
				{ ...reviewer, actorId: "accountant" },
				{ instructionId: "ppi_2", postedAt: "2026-07-14T10:03:00.000Z" },
			),
		/different actors/,
	);
	const reversed = ledger.reverseAfterReorg(reviewer, {
		instructionId: "ppi_2",
		postedAt: "2026-07-14T10:04:00.000Z",
	});
	assert.equal(reversed.reconciliationStatus, "REVERSED");
	assert.ok(reversed.reversalJournal);
	assertBalancedTreasuryJournal(reversed.reversalJournal);
});
