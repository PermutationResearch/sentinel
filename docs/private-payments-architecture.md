# Institutional private-payments architecture

Status: protocol-neutral engineering baseline. Live settlement and real-capital funding remain disabled.

## Implemented control surface

| Control | Implementation | Current authority |
| --- | --- | --- |
| Canonical instruction and lifecycle | `src/private-payments.ts` | Validation and simulation only |
| ISO 20022 interpreter | `src/iso20022.ts` | Bounded structural conformance for approved `pain`, `pacs`, and `camt` profiles |
| Commitment/nullifier model | `src/private-payment-crypto.ts` | Explicitly test-only and not zero knowledge |
| Rail adapters | `src/private-payment-adapters.ts` | Aztec-local and shielded-L1 local simulators; Fhenix computation shadow only |
| TEE attestation | `src/tee-attestation.ts` | Measurement registry and provider-verifier boundary; no vendor production connector |
| Collaborative proving | `src/co-snark-coordinator.ts` | Transcript, threshold, abort, expiry, and retry-leakage controls; no production prover |
| Treasury reconciliation | `src/private-payment-reconciliation.ts` | ISO/commitment/finality binding and balanced simulation journals |
| Transactional persistence | `src/private-payment-pg.ts` | Tenant-RLS event/snapshot/outbox and balanced journal transaction paths |
| Operator workspace | `src/console/private-payments-workspace.ts` | Read-only simulation workspace at `/console/private-payments` |
| Independent audit gates | `src/private-payment-audits.ts` | Fail-closed evidence evaluation; never settlement authority |
| Official schema intake and adapter | `src/iso20022-schema-pack.ts`, `src/iso20022-external-validator.ts` | Offline provenance manifest, root containment, target-namespace and pinned-hash checks, then a non-network `xmllint` boundary; requires licensed official schema packs |
| Auditor handoff pack | `src/private-payment-audit-pack.ts` | Source/test hashes, scope, acceptance criteria, and production-artifact blockers for eight independent workstreams |
| Signed audit-report intake | `src/private-payment-audit-verification.ts` | Ed25519 verification bound to an allowlisted auditor organization, principal, key ID, validity period, and artifact hash |

The ISO interpreter is not a substitute for official ISO 20022 XSD, market-practice, or SWIFT CBPR+ validation. It deliberately enforces a small approved structural profile, size/depth limits, one namespace shape, required identifiers and amounts, and disables DTDs, entities, CDATA, comments, and processing instructions. Official schema packs, usage guidelines, and an independent conformance report remain launch evidence.

Schema packs are imported offline. The operator supplies a bounded JSON provenance manifest with a credential-free HTTPS source reference, license reference, approved namespace-to-relative-XSD mappings, and pinned SHA-256 hashes. Intake resolves real paths under one schema root, rejects DTD/entity/CDATA declarations and unpinned XSD imports or includes, verifies each XSD target namespace, and can require all seven approved profiles. Version 1 therefore accepts self-contained or securely flattened entrypoint schemas only. The `xmllint` adapter rechecks the pinned hash immediately before non-network validation. Test fixtures are deliberately minimal and are not official ISO schemas or CBPR+ conformance material.

Independent audit reports are accepted only after their canonical payload verifies under an Ed25519 key already bound to the named external auditor organization, principal, and key ID. Key status and validity, report scope and validity, artifact hashes, and finding counts fail closed. The database preserves unverified legacy rows as visibly unready; only newly verified signer-bound reports satisfy the gate. Repository fixtures and generated auditor packs are evidence plumbing, not independent audit opinions.

No module in this implementation submits a transaction to a live network, moves capital, decrypts a production balance, or grants funding authority. Protocol vendor SDK connections, production circuits/contracts, key ceremonies, legal opinions, and independent audits remain external release gates.

Authenticated organization members can download the deterministic auditor handoff from `/console/private-payments/audit-pack.json?organizationId=…`. The pack is an evidence index, not an audit opinion: it marks workstreams blocked when the production circuit, contract, enclave, bridge/DA configuration, official ISO schema pack, sanctions configuration, or key-ceremony record is absent.

## Recommended composition

Use a hybrid router, but do not make protocol names part of the treasury ledger. The canonical instruction, encrypted ISO 20022 payload, compliance receipt, disclosure policy, proof envelope, settlement observation, and accounting entries remain stable while adapters change.

- Privacy L2: frequent confidential operations. Aztec is the native private-contract candidate. Fhenix/coFHE is the encrypted-computation candidate and must be assessed as a distinct trust/performance model rather than assumed to be an interchangeable L2 balance system.
- Shielded L1: high-value or anonymity-sensitive transfers using commitments, Merkle membership proofs, and nullifiers. An anonymity set is measurable and cannot be promised from cryptography alone.
- Plasma/validity settlement: an L1 state root is insufficient by itself. Every checkpoint must bind data availability, operator set, L1 block, and a tested forced-exit/exit-game version.
- Regulated securities: ERC-3643 identity-registry and compliance checks are bound to the instruction only when the asset is legally a regulated security. It is not the default token standard for ordinary payments.

## Selective disclosure

The subject keeps a viewing-key reference. Authority access uses multiple escrow key holders, a threshold of at least two, exact field scopes, a legal-authority evidence hash, a validity window, and a signed disclosure receipt. There is no permanent unilateral regulator master key. Emergency or compelled access is auditable and cannot silently broaden future access.

## TEE and collaborative proving

A TEE is an acceleration or witness-protection layer, not a substitute for a publicly verifiable proof. Bind every TEE result to an allowlisted measurement, current TCB status, vendor quote, nonce, short-lived ephemeral public key, proof/public-input hashes, and expiry. Rehearse revocation after a platform advisory.

A co-SNARK flow must bind participant commitments, threshold, transcript, witness domain, circuit, verifier, and public inputs. The implementation must demonstrate that no participant receives the complete witness and that abort/retry behavior does not leak witness shares.

## ISO 20022 boundary

Support `pain.001`/`pain.002`, `pacs.008`/`pacs.009`, and `camt.052`/`053`/`054` through versioned, allowlisted schemas. Parse XML in a hardened isolated service with DTD and external entities disabled. Canonicalize before hashing. Store the full message only in the encrypted evidence vault; the public instruction carries message, business-ID, and end-to-end-ID hashes. An ISO message is an instruction or report—not proof of on-chain settlement. Reconciliation requires chain finality, bank/provider acknowledgement, and balanced ledger entries.

## Launch order

1. Canonical instruction, state machine, encrypted evidence link, ISO hashes, compliance claims, disclosure policy, and reconciliation ledger.
2. Local commitment/nullifier reference implementation and property tests; no deployable value.
3. TEE and co-SNARK adapters in shadow mode with remote-attestation and transcript verification.
4. One L2 adapter and one shielded-L1 adapter on local/dev networks with reorg, replay, nullifier, bridge, and forced-exit tests.
5. ISO 20022 conformance harness and treasury operator UI.
6. Independent circuit, contract, TEE, privacy, ISO, sanctions/travel-rule, bridge/DA, key-ceremony, and reconciliation audits.

Completing these controls can clear evidence gates only. It does not enable live settlement or funding.

## Primary references checked

- [Aztec documentation](https://docs.aztec.network/) describes a privacy-first zkRollup for private smart contracts, notes, nullifiers, and Ethereum messaging.
- [RAILGUN privacy-system documentation](https://docs.railgun.org/wiki/learn/privacy-system) describes private balances, UTXO-style Merkle state, relayers, and zk-SNARK-protected sender, recipient, token, and amount.
- [ERC-3643](https://eips.ethereum.org/EIPS/eip-3643) is a final Ethereum standard for permissioned security tokens with identity-registry and compliance interfaces.
- [Fhenix documentation](https://cofhe-docs.fhenix.zone/) describes privacy-preserving smart-contract computation using fully homomorphic encryption.
