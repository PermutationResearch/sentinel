import { createHash } from "node:crypto";

export type PrivatePaymentHash = `sha256:${string}`;

export const REFERENCE_PRIVATE_PAYMENT_CRYPTO = {
	implementation: "deterministic-test-model",
	productionSafe: false,
	zeroKnowledge: false,
	requiresIndependentCircuitAudit: true,
} as const;

function encodePart(value: string): string {
	return `${Buffer.byteLength(value, "utf8")}:${value}`;
}

export function privatePaymentDomainHash(
	domain: string,
	...values: string[]
): PrivatePaymentHash {
	const material = ["reputation-private-payments-v1", domain, ...values]
		.map(encodePart)
		.join("|");
	return `sha256:${createHash("sha256").update(material).digest("hex")}`;
}

function assertHash(
	value: string,
	field: string,
): asserts value is PrivatePaymentHash {
	if (!/^sha256:[a-f0-9]{64}$/.test(value))
		throw new Error(`${field} must be a normalized SHA-256 hash`);
}

export type ReferenceNote = {
	ownerPublicKeyHash: PrivatePaymentHash;
	assetIdHash: PrivatePaymentHash;
	amountMinor: string;
	blindingHash: PrivatePaymentHash;
};

export function referenceNoteCommitment(
	note: ReferenceNote,
): PrivatePaymentHash {
	assertHash(note.ownerPublicKeyHash, "ownerPublicKeyHash");
	assertHash(note.assetIdHash, "assetIdHash");
	assertHash(note.blindingHash, "blindingHash");
	if (!/^(?:0|[1-9][0-9]{0,38})$/.test(note.amountMinor))
		throw new Error("amountMinor must be a non-negative integer string");
	return privatePaymentDomainHash(
		"note-commitment",
		note.ownerPublicKeyHash,
		note.assetIdHash,
		note.amountMinor,
		note.blindingHash,
	);
}

export function referenceNullifier(input: {
	noteCommitment: PrivatePaymentHash;
	nullifierKeyHash: PrivatePaymentHash;
	chainId: string;
	spendNonce: string;
}): PrivatePaymentHash {
	assertHash(input.noteCommitment, "noteCommitment");
	assertHash(input.nullifierKeyHash, "nullifierKeyHash");
	if (!input.chainId.trim() || !input.spendNonce.trim())
		throw new Error("Nullifier chain and spend nonce are required");
	return privatePaymentDomainHash(
		"nullifier",
		input.noteCommitment,
		input.nullifierKeyHash,
		input.chainId,
		input.spendNonce,
	);
}

export type ReferenceMerklePathStep = {
	sibling: PrivatePaymentHash;
	position: "left" | "right";
};

export type ReferenceMerkleTree = {
	root: PrivatePaymentHash;
	leaves: PrivatePaymentHash[];
	levels: PrivatePaymentHash[][];
};

export const EMPTY_REFERENCE_MERKLE_ROOT =
	privatePaymentDomainHash("merkle-empty-leaf");

function parentHash(
	left: PrivatePaymentHash,
	right: PrivatePaymentHash,
): PrivatePaymentHash {
	return privatePaymentDomainHash("merkle-parent", left, right);
}

export function buildReferenceMerkleTree(
	inputLeaves: readonly PrivatePaymentHash[],
): ReferenceMerkleTree {
	for (const leaf of inputLeaves) assertHash(leaf, "Merkle leaf");
	const leaves =
		inputLeaves.length > 0 ? [...inputLeaves] : [EMPTY_REFERENCE_MERKLE_ROOT];
	const levels: PrivatePaymentHash[][] = [leaves];
	while ((levels.at(-1)?.length ?? 0) > 1) {
		const current = levels.at(-1);
		if (!current) throw new Error("Merkle tree level is missing");
		const next: PrivatePaymentHash[] = [];
		for (let index = 0; index < current.length; index += 2) {
			const left = current[index];
			if (!left) throw new Error("Merkle tree left node is missing");
			const right = current[index + 1] ?? left;
			next.push(parentHash(left, right));
		}
		levels.push(next);
	}
	const root = levels.at(-1)?.[0];
	if (!root) throw new Error("Merkle tree root is missing");
	return { root, leaves, levels };
}

export function referenceMerklePath(
	tree: ReferenceMerkleTree,
	leafIndex: number,
): ReferenceMerklePathStep[] {
	if (
		!Number.isSafeInteger(leafIndex) ||
		leafIndex < 0 ||
		leafIndex >= tree.leaves.length
	)
		throw new Error("Merkle leaf index is out of range");
	const path: ReferenceMerklePathStep[] = [];
	let index = leafIndex;
	for (
		let levelIndex = 0;
		levelIndex < tree.levels.length - 1;
		levelIndex += 1
	) {
		const level = tree.levels[levelIndex];
		if (!level) throw new Error("Merkle tree level is missing");
		const isRight = index % 2 === 1;
		const sibling = level[isRight ? index - 1 : index + 1] ?? level[index];
		if (!sibling) throw new Error("Merkle sibling is missing");
		path.push({ sibling, position: isRight ? "left" : "right" });
		index = Math.floor(index / 2);
	}
	return path;
}

export function verifyReferenceMerklePath(input: {
	leaf: PrivatePaymentHash;
	path: readonly ReferenceMerklePathStep[];
	root: PrivatePaymentHash;
}): boolean {
	assertHash(input.leaf, "Merkle leaf");
	assertHash(input.root, "Merkle root");
	let current = input.leaf;
	for (const step of input.path) {
		assertHash(step.sibling, "Merkle sibling");
		current =
			step.position === "left"
				? parentHash(step.sibling, current)
				: parentHash(current, step.sibling);
	}
	return current === input.root;
}

export type ReferenceSpendProof = {
	implementation: "test-only-not-zero-knowledge";
	root: PrivatePaymentHash;
	noteCommitment: PrivatePaymentHash;
	nullifierKeyHash: PrivatePaymentHash;
	nullifier: PrivatePaymentHash;
	chainId: string;
	spendNonce: string;
	path: ReferenceMerklePathStep[];
	outputCommitments: PrivatePaymentHash[];
	statementHash: PrivatePaymentHash;
};

export function createReferenceSpendProof(input: {
	allowTestOnly: true;
	tree: ReferenceMerkleTree;
	leafIndex: number;
	nullifierKeyHash: PrivatePaymentHash;
	chainId: string;
	spendNonce: string;
	outputCommitments: PrivatePaymentHash[];
}): ReferenceSpendProof {
	if (input.allowTestOnly !== true)
		throw new Error("Test-only proof opt-in is required");
	const noteCommitment = input.tree.leaves[input.leafIndex];
	if (!noteCommitment) throw new Error("Reference proof input note is missing");
	for (const output of input.outputCommitments)
		assertHash(output, "outputCommitment");
	const nullifier = referenceNullifier({
		noteCommitment,
		nullifierKeyHash: input.nullifierKeyHash,
		chainId: input.chainId,
		spendNonce: input.spendNonce,
	});
	const path = referenceMerklePath(input.tree, input.leafIndex);
	const statementHash = privatePaymentDomainHash(
		"reference-spend-statement",
		input.tree.root,
		nullifier,
		...input.outputCommitments,
	);
	return {
		implementation: "test-only-not-zero-knowledge",
		root: input.tree.root,
		noteCommitment,
		nullifierKeyHash: input.nullifierKeyHash,
		nullifier,
		chainId: input.chainId,
		spendNonce: input.spendNonce,
		path,
		outputCommitments: [...input.outputCommitments],
		statementHash,
	};
}

export function verifyReferenceSpendProof(
	proof: ReferenceSpendProof,
	options: { allowTestOnly: true },
): boolean {
	if (
		options.allowTestOnly !== true ||
		proof.implementation !== "test-only-not-zero-knowledge"
	)
		return false;
	if (
		!verifyReferenceMerklePath({
			leaf: proof.noteCommitment,
			path: proof.path,
			root: proof.root,
		})
	)
		return false;
	const expectedNullifier = referenceNullifier({
		noteCommitment: proof.noteCommitment,
		nullifierKeyHash: proof.nullifierKeyHash,
		chainId: proof.chainId,
		spendNonce: proof.spendNonce,
	});
	if (expectedNullifier !== proof.nullifier) return false;
	return (
		privatePaymentDomainHash(
			"reference-spend-statement",
			proof.root,
			proof.nullifier,
			...proof.outputCommitments,
		) === proof.statementHash
	);
}
