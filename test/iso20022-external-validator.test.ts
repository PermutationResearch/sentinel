import assert from "node:assert/strict";
import test from "node:test";
import { ISO20022_PROFILE_NAMESPACES } from "../src/iso20022.js";
import {
	type Iso20022ExternalSchemaValidator,
	validateIso20022Conformance,
	XmllintIso20022Validator,
} from "../src/iso20022-external-validator.js";
import { privatePaymentDomainHash } from "../src/private-payment-crypto.js";

const xml = `<Document xmlns="${ISO20022_PROFILE_NAMESPACES["pacs.008"]}"><FIToFICstmrCdtTrf><GrpHdr><MsgId>M-1</MsgId></GrpHdr><CdtTrfTxInf><PmtId><EndToEndId>E-1</EndToEndId></PmtId><IntrBkSttlmAmt Ccy="USD">1.00</IntrBkSttlmAmt></CdtTrfTxInf></FIToFICstmrCdtTrf></Document>`;

test("external ISO conformance is bound to structural hashes and never settlement authority", async () => {
	const validator: Iso20022ExternalSchemaValidator = {
		async validate(input) {
			assert.equal(input.schemaVersion, "pacs.008.001.13");
			return {
				valid: true,
				validator: "independent-fixture-validator",
				validatorVersion: "2026.1",
				schemaHash: privatePaymentDomainHash("fixture-xsd", input.namespace),
				errors: [],
			};
		},
	};
	const receipt = await validateIso20022Conformance(xml, validator);
	assert.equal(receipt.external.valid, true);
	assert.match(receipt.reportHash, /^sha256:[a-f0-9]{64}$/);
	assert.equal(receipt.liveSettlementEnabled, false);
});

test("xmllint registry rejects absolute schema paths before invoking a validator", async () => {
	const validator = new XmllintIso20022Validator({
		schemaRoot: "/tmp",
		schemas: {
			[ISO20022_PROFILE_NAMESPACES["pacs.008"]]: "/tmp/untrusted.xsd",
		},
		schemaHashes: {
			[ISO20022_PROFILE_NAMESPACES["pacs.008"]]: privatePaymentDomainHash(
				"fixture-xsd",
				"untrusted",
			),
		},
	});
	await assert.rejects(
		() =>
			validator.validate({
				xml,
				namespace: ISO20022_PROFILE_NAMESPACES["pacs.008"],
				schemaVersion: "pacs.008.001.13",
			}),
		/must be relative to schemaRoot/,
	);
});

test("structurally unsafe XML never reaches the external validator", async () => {
	let called = false;
	const validator: Iso20022ExternalSchemaValidator = {
		async validate() {
			called = true;
			throw new Error("must not run");
		},
	};
	await assert.rejects(
		() =>
			validateIso20022Conformance(
				`<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]>${xml}`,
				validator,
			),
		/DTD, entities/,
	);
	assert.equal(called, false);
});
