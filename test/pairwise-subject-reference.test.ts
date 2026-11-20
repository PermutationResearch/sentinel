import assert from "node:assert/strict";
import test from "node:test";
import {
	derivePairwiseSubjectReference,
	derivePairwiseSubjectReferenceSet,
	isPairwiseSubjectReference,
	parsePairwiseSubjectReference,
	verifyPairwiseSubjectReference,
} from "../src/privacy/subject-reference.js";

const SECRET = "test-only-pairwise-subject-secret-at-least-32-bytes";
const SUBJECT = "provider-subject:7a07c349-53a1-46b5-a944-ef3e13f0c015";
const AT = Date.UTC(2026, 6, 14);

test("pairwise subject references are deterministic inside one scope and epoch", () => {
	const input = {
		organizationId: "lender-one",
		context: "regulatory_compliance",
		subjectId: SUBJECT,
		secret: SECRET,
		at: AT,
	};
	const first = derivePairwiseSubjectReference(input);
	const second = derivePairwiseSubjectReference(input);
	assert.equal(first, second);
	assert.equal(isPairwiseSubjectReference(first), true);
	assert.doesNotMatch(first, /provider-subject|7a07c349/);
	assert.equal(
		verifyPairwiseSubjectReference(first, {
			organizationId: input.organizationId,
			context: input.context,
			subjectId: input.subjectId,
			secret: input.secret,
		}),
		true,
	);
});

test("pairwise subject references cannot be correlated across organizations or purposes", () => {
	const base = {
		organizationId: "lender-one",
		context: "regulatory_compliance",
		subjectId: SUBJECT,
		secret: SECRET,
		at: AT,
	};
	const compliance = derivePairwiseSubjectReference(base);
	const otherLender = derivePairwiseSubjectReference({
		...base,
		organizationId: "lender-two",
	});
	const underwriting = derivePairwiseSubjectReference({
		...base,
		context: "credit_underwriting",
	});
	assert.notEqual(compliance, otherLender);
	assert.notEqual(compliance, underwriting);
	assert.equal(
		verifyPairwiseSubjectReference(compliance, {
			...base,
			organizationId: "lender-two",
		}),
		false,
	);
});

test("pairwise subject references rotate and previous epochs can be resolved explicitly", () => {
	const input = {
		organizationId: "lender-one",
		context: "regulatory_compliance",
		subjectId: SUBJECT,
		secret: SECRET,
		at: AT,
	};
	const current = derivePairwiseSubjectReference(input);
	const future = derivePairwiseSubjectReference({
		...input,
		at: AT + 91 * 86_400_000,
	});
	assert.notEqual(current, future);
	const accepted = derivePairwiseSubjectReferenceSet(
		{ ...input, at: AT + 91 * 86_400_000 },
		1,
	);
	assert.deepEqual(accepted, [future, current]);
	assert.notEqual(
		parsePairwiseSubjectReference(current)?.epoch,
		parsePairwiseSubjectReference(future)?.epoch,
	);
});

test("malformed pairwise subject references fail closed", () => {
	assert.equal(isPairwiseSubjectReference("psr1_1_not-long-enough"), false);
	assert.equal(
		verifyPairwiseSubjectReference("psr1_1_not-long-enough", {
			organizationId: "lender-one",
			context: "regulatory_compliance",
			subjectId: SUBJECT,
			secret: SECRET,
		}),
		false,
	);
});
