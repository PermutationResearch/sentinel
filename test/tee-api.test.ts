import assert from "node:assert/strict";
import {
	createHash,
	generateKeyPairSync,
	type KeyObject,
	randomBytes,
	sign,
} from "node:crypto";
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { setTimeout as sleep } from "node:timers/promises";
import { createTeeRouter } from "../src/routes/tee.js";
import { TeeMeasurementRegistry } from "../src/tee-attestation.js";
import { createOwnedSnpProcessVerifier } from "../src/tee-owned-snp-verifier.js";
import {
	base58Encode,
	type OwnedSnpKeyRecord,
	ownedSnpKeyRecordMemo,
	SOLANA_MEMO_PROGRAM,
} from "../src/tee-published-record.js";
import type { OwnedSnpAnswerReceipt } from "../src/tee-signed-answer.js";

// Every quote here is synthetic: the "verifier" accepts evidence that starts
// with a marker. These tests cover the API's own rules, not AMD hardware.

const MEASUREMENT = "ab".repeat(48);
const TCB = "72057594037927936";
const ACCEPTED_EVIDENCE = "synthetic-ok";
const T0 = Date.parse("2026-11-20T10:00:00.000Z");

const sha256Hex = (data: string | Buffer) =>
	createHash("sha256").update(data).digest("hex");

type Published = {
	signature: string;
	record: OwnedSnpKeyRecord;
	transaction: unknown;
	sign(
		answer: string,
		request: string,
		signedAt: number,
	): OwnedSnpAnswerReceipt;
};

/** A key record and the Solana transaction a node would return for it. */
function publish(input: {
	blockTime: number;
	validSeconds?: number;
	evidence?: string;
}): Published {
	const { publicKey, privateKey } = generateKeyPairSync("ed25519");
	const answerKey = publicKey
		.export({ format: "der", type: "spki" })
		.subarray(-32)
		.toString("hex");
	const nonce = randomBytes(32);
	const record: OwnedSnpKeyRecord = {
		version: "owned-snp.key-record.v1",
		scope: "amd-sev-snp-cpu",
		measurement: MEASUREMENT,
		attestation: Buffer.concat([
			Buffer.from(input.evidence ?? ACCEPTED_EVIDENCE),
			randomBytes(12),
		]).toString("base64"),
		nonce: nonce.toString("hex"),
		tls_key_sha256: randomBytes(32).toString("hex"),
		answer_key: answerKey,
		valid_until: input.blockTime + (input.validSeconds ?? 3600),
	};
	const signature = base58Encode(randomBytes(64));
	return {
		signature,
		record,
		transaction: {
			blockTime: input.blockTime,
			slot: 1001,
			meta: { err: null },
			transaction: {
				signatures: [signature],
				message: {
					accountKeys: [base58Encode(randomBytes(32)), SOLANA_MEMO_PROGRAM],
					instructions: [
						{
							programIdIndex: 1,
							accounts: [0],
							data: base58Encode(Buffer.from(ownedSnpKeyRecordMemo(record))),
						},
					],
					recentBlockhash: base58Encode(nonce),
				},
			},
		},
		sign: (answer, request, signedAt) =>
			signAnswer(privateKey, record, answer, request, signedAt),
	};
}

function signAnswer(
	privateKey: KeyObject,
	record: OwnedSnpKeyRecord,
	answer: string,
	request: string,
	signedAt: number,
): OwnedSnpAnswerReceipt {
	const time = Buffer.alloc(8);
	time.writeBigInt64BE(BigInt(signedAt));
	return {
		version: "owned-snp.answer-receipt.v1",
		scope: record.scope,
		measurement: record.measurement,
		attestation: record.attestation,
		nonce: record.nonce,
		tls_key_sha256: record.tls_key_sha256,
		answer_key: record.answer_key,
		request_sha256: sha256Hex(request),
		answer_sha256: sha256Hex(answer),
		signed_at: signedAt,
		signature: sign(
			null,
			Buffer.concat([
				Buffer.from("owned-snp-answer-v1\0"),
				Buffer.from(sha256Hex(request), "hex"),
				Buffer.from(sha256Hex(answer), "hex"),
				time,
			]),
			privateKey,
		).toString("base64"),
	};
}

const MEMBERS: Record<
	string,
	{ organizationId: string; actorId: string; roles: string[] }
> = {
	officer: {
		organizationId: "acme",
		actorId: "user:officer",
		roles: ["security_officer"],
	},
	admin: {
		organizationId: "acme",
		actorId: "user:admin",
		roles: ["organization_admin"],
	},
	both: {
		organizationId: "acme",
		actorId: "user:both",
		roles: ["security_officer", "organization_admin"],
	},
	reader: {
		organizationId: "acme",
		actorId: "user:reader",
		roles: ["auditor"],
	},
	rival: {
		organizationId: "beta",
		actorId: "user:rival",
		roles: ["security_officer", "organization_admin"],
	},
};

/** The router with a fake organization directory, Solana node, verifier and clock. */
function harness(
	overrides: Partial<Parameters<typeof createTeeRouter>[0]> = {},
) {
	const transactions = new Map<string, unknown>();
	const clock = { now: T0 };
	const router = createTeeRouter({
		registry: new TeeMeasurementRegistry(),
		resolveMember: async (c, organizationId) => {
			const member = MEMBERS[c.req.header("x-test-member") ?? ""];
			return member?.organizationId === organizationId ? member : null;
		},
		rpc: async (_method, params) => transactions.get(params[0] as string),
		verifyEvidence: async (request) =>
			Buffer.from(request.attestation, "base64")
				.toString()
				.startsWith(ACCEPTED_EVIDENCE),
		maxValiditySeconds: 86_400,
		now: () => new Date(clock.now),
		...overrides,
	});
	const post = async (member: string, path: string, body: unknown) => {
		const response = await router.request(path, {
			method: "POST",
			headers: { "content-type": "application/json", "x-test-member": member },
			body: JSON.stringify(body),
		});
		return { status: response.status, body: await response.json() };
	};
	const policy = (organizationId = "acme") => ({
		organizationId,
		measurement: MEASUREMENT,
		minimumTcb: TCB,
		minimumLaunchTcb: TCB,
	});
	return {
		clock,
		post,
		policy,
		/** Publish a record at the current clock time, on the fake node. */
		publish(input: Partial<Parameters<typeof publish>[0]> = {}) {
			const published = publish({
				blockTime: Math.floor(clock.now / 1000),
				...input,
			});
			transactions.set(published.signature, published.transaction);
			return published;
		},
		async approveMeasurement(validUntil = "2027-01-01T00:00:00.000Z") {
			const registered = await post("officer", "/owned-snp/measurements", {
				...policy(),
				validUntil,
			});
			assert.equal(registered.status, 201, JSON.stringify(registered.body));
			const approved = await post(
				"admin",
				"/owned-snp/measurements/approve",
				policy(),
			);
			assert.equal(approved.status, 200, JSON.stringify(approved.body));
			clock.now += 60_000;
		},
		admit: (published: Published, member = "reader") =>
			post(member, "/owned-snp/key-records", {
				organizationId: MEMBERS[member].organizationId,
				signature: published.signature,
				record: published.record,
			}),
		verify: (
			receipt: OwnedSnpAnswerReceipt,
			answer: string,
			request?: string,
			member = "reader",
		) =>
			post(member, "/owned-snp/answers/verify", {
				organizationId: MEMBERS[member].organizationId,
				receipt,
				answer,
				request,
			}),
	};
}

test("an approved measurement admits a published record and verifies its answers", async () => {
	const h = harness();
	await h.approveMeasurement();
	const published = h.publish();
	h.clock.now += 5_000;

	const admitted = await h.admit(published);
	assert.equal(admitted.status, 201, JSON.stringify(admitted.body));
	assert.equal(admitted.body.admission.signature, published.signature);
	assert.equal(admitted.body.admission.receipt.organizationId, "acme");

	const signedAt = Math.floor(h.clock.now / 1000);
	const receipt = published.sign("The answer.", '{"q":1}', signedAt);
	const verified = await h.verify(receipt, "The answer.", '{"q":1}');
	assert.equal(verified.status, 200, JSON.stringify(verified.body));
	assert.equal(verified.body.verification.status, "verified");
	assert.equal(
		verified.body.verification.attestationReceiptHash,
		admitted.body.admission.receipt.receiptHash,
	);
	assert.equal(verified.body.record.signature, published.signature);

	const altered = await h.verify(receipt, "Another answer.", '{"q":1}');
	assert.equal(altered.status, 422);
	assert.match(altered.body.error, /Answer text does not match/);
	const wrongRequest = await h.verify(receipt, "The answer.", '{"q":2}');
	assert.equal(wrongRequest.status, 422);
	assert.match(wrongRequest.body.error, /Request does not match/);
});

test("registering and approving a measurement need two people with the right roles", async () => {
	const h = harness();
	const registration = {
		...h.policy(),
		validUntil: "2027-01-01T00:00:00.000Z",
	};
	const byAdmin = await h.post(
		"admin",
		"/owned-snp/measurements",
		registration,
	);
	assert.equal(byAdmin.status, 403);
	assert.match(byAdmin.body.error, /security_officer/);
	const byOutsider = await h.post(
		"rival",
		"/owned-snp/measurements",
		registration,
	);
	assert.equal(byOutsider.status, 403, "a member of another organization");

	const registered = await h.post(
		"both",
		"/owned-snp/measurements",
		registration,
	);
	assert.equal(registered.status, 201);
	assert.equal(registered.body.measurement.status, "PENDING_APPROVAL");
	const again = await h.post(
		"officer",
		"/owned-snp/measurements",
		registration,
	);
	assert.equal(again.status, 409);

	const approve = (member: string, body: unknown = h.policy()) =>
		h.post(member, "/owned-snp/measurements/approve", body);
	const byOfficer = await approve("officer");
	assert.equal(byOfficer.status, 403);
	assert.match(byOfficer.body.error, /organization_admin/);
	const bySamePerson = await approve("both");
	assert.equal(bySamePerson.status, 409);
	assert.match(bySamePerson.body.error, /different actors/);
	const otherMinimums = await approve("admin", {
		...h.policy(),
		minimumLaunchTcb: "1",
	});
	assert.equal(otherMinimums.status, 409);
	assert.match(otherMinimums.body.error, /restate the registered TCB minimums/);

	const approved = await approve("admin");
	assert.equal(approved.status, 200);
	assert.equal(approved.body.measurement.status, "ACTIVE");
	assert.equal(approved.body.measurement.approvedBy, "user:admin");
	const twice = await approve("admin");
	assert.equal(twice.status, 409);
	assert.match(twice.body.error, /not pending approval/);
});

test("a record is refused until its measurement is approved", async () => {
	const h = harness();
	const unknown = await h.admit(h.publish());
	assert.equal(unknown.status, 422);
	assert.match(unknown.body.error, /has not registered/);

	await h.post("officer", "/owned-snp/measurements", {
		...h.policy(),
		validUntil: "2027-01-01T00:00:00.000Z",
	});
	const pending = await h.admit(h.publish());
	assert.equal(pending.status, 422);
	assert.match(pending.body.error, /not active and current/);
});

test("a record whose evidence the verifier rejects is refused", async () => {
	const h = harness();
	await h.approveMeasurement();
	const refused = await h.admit(h.publish({ evidence: "forged" }));
	assert.equal(refused.status, 422);
	assert.match(refused.body.error, /signature verification failed/);
});

test("revoking a measurement stops its answers and new records", async () => {
	const h = harness();
	await h.approveMeasurement();
	const published = h.publish();
	assert.equal((await h.admit(published)).status, 201);
	const receipt = published.sign("ok", "{}", Math.floor(h.clock.now / 1000));
	assert.equal((await h.verify(receipt, "ok")).status, 200);

	const revoke = (member: string) =>
		h.post(member, "/owned-snp/measurements/revoke", {
			organizationId: "acme",
			measurement: MEASUREMENT,
			reason: "platform advisory",
		});
	assert.equal((await revoke("admin")).status, 403);
	const revoked = await revoke("officer");
	assert.equal(revoked.status, 200);
	assert.equal(revoked.body.measurement.status, "REVOKED");

	const after = await h.verify(receipt, "ok");
	assert.equal(after.status, 422);
	assert.match(after.body.error, /no longer active/);
	const next = await h.admit(h.publish());
	assert.equal(next.status, 422);
	assert.match(next.body.error, /not active and current/);
	assert.equal((await revoke("officer")).status, 404);
});

test("an answer signed after the measurement approval ended is refused", async () => {
	const h = harness();
	await h.approveMeasurement(new Date(T0 + 30 * 60_000).toISOString());
	const published = h.publish({ validSeconds: 7200 });
	assert.equal((await h.admit(published)).status, 201);

	const during = published.sign("ok", "{}", Math.floor(T0 / 1000) + 600);
	const late = published.sign("ok", "{}", Math.floor(T0 / 1000) + 45 * 60);
	h.clock.now = T0 + 50 * 60_000;
	assert.equal((await h.verify(during, "ok")).status, 200);
	const refused = await h.verify(late, "ok");
	assert.equal(refused.status, 422);
	assert.match(refused.body.error, /after the measurement approval ended/);
});

test("one organization cannot use a record another admitted", async () => {
	const h = harness();
	await h.approveMeasurement();
	const published = h.publish();
	assert.equal((await h.admit(published)).status, 201);
	const receipt = published.sign("ok", "{}", Math.floor(h.clock.now / 1000));

	const elsewhere = await h.verify(receipt, "ok", undefined, "rival");
	assert.equal(elsewhere.status, 404);
	const crossOrganization = await h.post("rival", "/owned-snp/answers/verify", {
		organizationId: "acme",
		receipt,
		answer: "ok",
	});
	assert.equal(crossOrganization.status, 403);
	const unknownKey = await h.verify(
		h.publish().sign("ok", "{}", Math.floor(h.clock.now / 1000)),
		"ok",
	);
	assert.equal(unknownKey.status, 404);
});

test("admitting the same record again returns the held admission", async () => {
	const h = harness();
	await h.approveMeasurement();
	const published = h.publish();
	const first = await h.admit(published);
	const second = await h.admit(published, "officer");
	assert.equal(second.status, 200);
	assert.deepEqual(second.body.admission, first.body.admission);
});

test("admission reports a missing or failing Solana node and verifier", async () => {
	const unconfigured = harness({ rpc: undefined });
	await unconfigured.approveMeasurement();
	const missing = await unconfigured.admit(unconfigured.publish());
	assert.equal(missing.status, 503);

	const down = harness({
		rpc: async () => {
			throw new Error("Solana RPC returned HTTP 429");
		},
	});
	await down.approveMeasurement();
	const nodeDown = await down.admit(down.publish());
	assert.equal(nodeDown.status, 502);
	assert.match(nodeDown.body.error, /HTTP 429/);

	const broken = harness({
		verifyEvidence: async () => {
			throw new Error("spawn ENOENT");
		},
	});
	await broken.approveMeasurement();
	const verifierDown = await broken.admit(broken.publish());
	assert.equal(verifierDown.status, 502);
	assert.match(verifierDown.body.error, /verifier could not run/);

	const notFinal = harness();
	await notFinal.approveMeasurement();
	const unpublished = publish({
		blockTime: Math.floor(notFinal.clock.now / 1000),
	});
	const notFound = await notFinal.admit(unpublished);
	assert.equal(notFound.status, 422);
	assert.match(notFound.body.error, /not found or not yet finalized/);
});

test("malformed bodies are refused before any check runs", async () => {
	const h = harness();
	const badMeasurement = await h.post("officer", "/owned-snp/measurements", {
		...h.policy(),
		measurement: "AB".repeat(48),
		validUntil: "2027-01-01T00:00:00.000Z",
	});
	assert.equal(badMeasurement.status, 422);
	const badRecord = await h.post("reader", "/owned-snp/key-records", {
		organizationId: "acme",
		signature: "x".repeat(88),
		record: { version: "owned-snp.key-record.v0" },
	});
	assert.equal(badRecord.status, 422);
	for (const maxValiditySeconds of [Number.NaN, 0, 1.5])
		assert.throws(
			() =>
				createTeeRouter({
					registry: new TeeMeasurementRegistry(),
					resolveMember: async () => null,
					maxValiditySeconds,
				}),
			/whole number of seconds/,
		);
});

// ─── The verifier program ────────────────────────────────────────────────────

/** A stand-in verifier program that accepts evidence starting with the marker. */
function writeVerifierProgram(dir: string): string {
	const path = join(dir, "synthetic-verifier.mjs");
	writeFileSync(
		path,
		`#!/usr/bin/env node
let input = "";
process.stdin.on("data", (chunk) => (input += chunk));
process.stdin.on("end", () => {
	const request = JSON.parse(input);
	const evidence = Buffer.from(request.attestation, "base64").toString();
	if (!evidence.startsWith(${JSON.stringify(ACCEPTED_EVIDENCE)})) process.exit(1);
	const measurement = evidence.includes("other-code")
		? "cd".repeat(48)
		: request.measurement;
	process.stdout.write(
		JSON.stringify({ status: "verified", scope: "amd-sev-snp-cpu", measurement }),
	);
	if (evidence.includes("then-fails")) process.exitCode = 3;
});
`,
	);
	chmodSync(path, 0o755);
	return path;
}

test("the verifier program decides whether evidence is accepted", async () => {
	const dir = mkdtempSync(join(tmpdir(), "tee-verifier-"));
	try {
		const verify = createOwnedSnpProcessVerifier(writeVerifierProgram(dir));
		const request = (evidence: string) => ({
			attestation: Buffer.from(evidence).toString("base64"),
			nonce: "00".repeat(32),
			tls_key_sha256: "11".repeat(32),
			answer_key: "22".repeat(32),
			measurement: MEASUREMENT,
			minimum_tcb: TCB,
			minimum_launch_tcb: TCB,
		});
		assert.equal(await verify(request(ACCEPTED_EVIDENCE)), true);
		assert.equal(await verify(request("forged")), false, "program exits 1");
		assert.equal(
			await verify(request(`${ACCEPTED_EVIDENCE} other-code`)),
			false,
			"program verified a different measurement",
		);
		assert.equal(
			await verify(request(`${ACCEPTED_EVIDENCE} then-fails`)),
			false,
			"program printed a verdict but exited with an error",
		);
		await assert.rejects(
			createOwnedSnpProcessVerifier(join(dir, "absent"))(
				request(ACCEPTED_EVIDENCE),
			),
			/ENOENT/,
		);
		assert.throws(
			() => createOwnedSnpProcessVerifier("verifier"),
			/absolute path/,
		);
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

// ─── Through the real application ────────────────────────────────────────────

const RPC_URL = "https://solana-node.test/";

test("the application serves the TEE routes behind API keys and organization roles", async () => {
	const dir = mkdtempSync(join(tmpdir(), "tee-api-"));
	const environment: Record<string, string> = {
		DATA_DIR: dir,
		DEV_MODE: "true",
		REPUTATION_BACKEND: "offchain",
		PRIVY_ENABLED: "false",
		REPORTS_ENABLED: "false",
		ADMIN_API_KEY: "test-admin",
		PORT: "8000",
		BASE_URL: "http://localhost:8000",
		USER_DB_FILE: join(dir, "users.json"),
		PROXY_DB_FILE: join(dir, "proxy-clients.json"),
		PROXY_TOKEN_DB_FILE: join(dir, "proxy-tokens.json"),
		REPORTING_DB_FILE: join(dir, "reporting.json"),
		REPUTATION_DB_FILE: join(dir, "reputation.json"),
		IDENTITY_RECORDS_FILE: join(dir, "identity-records.json"),
		FEEDBACK_RECORDS_FILE: join(dir, "feedback-records.json"),
		VALIDATION_RECORDS_FILE: join(dir, "validation-records.json"),
		TRUST_RECEIPTS_FILE: join(dir, "trust-receipts.json"),
		COMPLIANCE_AUDIT_FILE: join(dir, "compliance-audit.json"),
		CUSTODY_AUTHORITY_FILE: join(dir, "custody-authorities.json"),
		CUSTODY_GOVERNANCE_FILE: join(dir, "custody-governance.json"),
		TEE_SOLANA_RPC_URL: RPC_URL,
		TEE_OWNED_SNP_VERIFIER_BINARY: writeVerifierProgram(dir),
	};
	Object.assign(process.env, environment);
	// The Solana node is the one outside service; it is replaced at `fetch`.
	const transactions = new Map<string, unknown>();
	const realFetch = globalThis.fetch;
	globalThis.fetch = async (input, init) => {
		if (String(input) !== RPC_URL) return realFetch(input, init);
		const call = JSON.parse(String(init?.body));
		return Response.json({
			jsonrpc: "2.0",
			id: call.id,
			result: transactions.get(call.params[0]) ?? null,
		});
	};
	try {
		const { app } = (await import(
			`../src/index.ts?t=${Date.now()}`
		)) as typeof import("../src/index.js");
		const call = async (path: string, apiKey: string | null, body: unknown) => {
			const response = await app.request(`http://localhost:8000${path}`, {
				method: "POST",
				headers: {
					"Content-Type": "application/json",
					...(apiKey ? { "x-api-key": apiKey } : {}),
				},
				body: JSON.stringify(body),
			});
			return { status: response.status, body: await response.json() };
		};
		const register = async (email: string) => {
			const { status, body } = await call("/auth/register", null, { email });
			assert.equal(status, 201, JSON.stringify(body));
			return body.apiKey as string;
		};
		const createOrganization = async (
			apiKey: string,
			organizationId: string,
			roles: string[],
		) => {
			const { status, body } = await call(
				"/custody/authority/organizations",
				apiKey,
				{ organizationId, roles },
			);
			assert.equal(status, 201, JSON.stringify(body));
			return body.membership.principalId as string;
		};

		const officer = await register("tee-officer@test.local");
		const admin = await register("tee-admin@test.local");
		const outsider = await register("tee-outsider@test.local");
		await createOrganization(officer, "tee-org", [
			"organization_admin",
			"security_officer",
		]);
		const adminPrincipal = await createOrganization(admin, "tee-admin-home", [
			"organization_admin",
		]);
		// Holding every role in some other organization earns nothing here.
		await createOrganization(outsider, "tee-outsider-home", [
			"organization_admin",
			"security_officer",
		]);
		const takeover = await call("/custody/authority/organizations", outsider, {
			organizationId: "tee-org",
			roles: ["organization_admin", "security_officer"],
		});
		assert.equal(takeover.status, 403, "tee-org already has its members");
		const granted = await call("/custody/authority/memberships", officer, {
			organizationId: "tee-org",
			principalId: adminPrincipal,
			roles: ["organization_admin"],
		});
		assert.equal(granted.status, 201, JSON.stringify(granted.body));

		const policy = {
			organizationId: "tee-org",
			measurement: MEASUREMENT,
			minimumTcb: TCB,
			minimumLaunchTcb: TCB,
		};
		const registration = {
			...policy,
			validUntil: new Date(Date.now() + 86_400_000).toISOString(),
		};
		const anonymous = await call(
			"/tee/owned-snp/measurements",
			null,
			registration,
		);
		assert.equal(anonymous.status, 401);
		const notMember = await call(
			"/tee/owned-snp/measurements",
			outsider,
			registration,
		);
		assert.equal(notMember.status, 403);
		const platformAdmin = await call(
			"/tee/owned-snp/measurements",
			"test-admin",
			registration,
		);
		assert.equal(platformAdmin.status, 403, "the admin key is not a member");

		const registered = await call(
			"/tee/owned-snp/measurements",
			officer,
			registration,
		);
		assert.equal(registered.status, 201, JSON.stringify(registered.body));
		const selfApproved = await call(
			"/tee/owned-snp/measurements/approve",
			officer,
			policy,
		);
		assert.equal(selfApproved.status, 409);
		const approved = await call(
			"/tee/owned-snp/measurements/approve",
			admin,
			policy,
		);
		assert.equal(approved.status, 200, JSON.stringify(approved.body));

		// A record counts only if its block is no older than the approval, and
		// block times are whole seconds, so let the second turn over first.
		await sleep(1100);
		const published = publish({ blockTime: Math.floor(Date.now() / 1000) });
		transactions.set(published.signature, published.transaction);
		const record = {
			organizationId: "tee-org",
			signature: published.signature,
			record: published.record,
		};
		assert.equal(
			(await call("/tee/owned-snp/key-records", outsider, record)).status,
			403,
		);
		const admitted = await call("/tee/owned-snp/key-records", admin, record);
		assert.equal(admitted.status, 201, JSON.stringify(admitted.body));

		const request = '{"messages":[]}';
		const answer = {
			organizationId: "tee-org",
			answer: "Signed inside the guest.",
			request,
			receipt: published.sign(
				"Signed inside the guest.",
				request,
				Math.floor(Date.now() / 1000),
			),
		};
		const verified = await call(
			"/tee/owned-snp/answers/verify",
			officer,
			answer,
		);
		assert.equal(verified.status, 200, JSON.stringify(verified.body));
		assert.equal(verified.body.verification.status, "verified");
		assert.equal(verified.body.record.signature, published.signature);
		assert.equal(
			(await call("/tee/owned-snp/answers/verify", outsider, answer)).status,
			403,
		);

		const forged = publish({
			blockTime: Math.floor(Date.now() / 1000),
			evidence: "forged",
		});
		transactions.set(forged.signature, forged.transaction);
		const refused = await call("/tee/owned-snp/key-records", admin, {
			organizationId: "tee-org",
			signature: forged.signature,
			record: forged.record,
		});
		assert.equal(refused.status, 422, "the verifier program rejected it");
	} finally {
		globalThis.fetch = realFetch;
		for (const name of Object.keys(environment)) delete process.env[name];
		rmSync(dir, { recursive: true, force: true });
	}
});
