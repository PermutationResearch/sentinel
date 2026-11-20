import assert from "node:assert/strict";
import test from "node:test";
import {
	ISO20022_PROFILE_NAMESPACES,
	Iso20022ConformanceError,
	interpretIso20022,
} from "../src/iso20022.js";

function pacs008(overrides = ""): string {
	return `<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="${ISO20022_PROFILE_NAMESPACES["pacs.008"]}">
  <FIToFICstmrCdtTrf>
    <GrpHdr><MsgId>MSG-2026-0001</MsgId></GrpHdr>
    <CdtTrfTxInf>
      <PmtId><EndToEndId>E2E-2026-0001</EndToEndId></PmtId>
      <IntrBkSttlmAmt Ccy="USD">125000.00</IntrBkSttlmAmt>
      ${overrides}
    </CdtTrfTxInf>
  </FIToFICstmrCdtTrf>
</Document>`;
}

test("pacs.008 profile returns hashes while keeping exact values confidential", () => {
	const result = interpretIso20022(pacs008());
	assert.equal(result.messageType, "pacs.008");
	assert.equal(result.schemaVersion, "pacs.008.001.13");
	assert.equal(result.transactionCount, 1);
	assert.deepEqual(result.confidential.amounts, [
		{ value: "125000.00", currency: "USD" },
	]);
	assert.match(result.messagePayloadHash, /^sha256:[a-f0-9]{64}$/);
	assert.doesNotMatch(
		JSON.stringify({
			businessMessageIdHash: result.businessMessageIdHash,
			endToEndIdHash: result.endToEndIdHash,
		}),
		/MSG-2026|E2E-2026/,
	);
});

test("ISO interpreter rejects XXE, DTD, processing instructions, and unknown entities", () => {
	for (const malicious of [
		`<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>${pacs008("<X>&xxe;</X>")}`,
		pacs008("<?target secret?>"),
		pacs008("<X>&unknown;</X>"),
	]) {
		assert.throws(() => interpretIso20022(malicious), Iso20022ConformanceError);
	}
});

test("XML boundary is quote-aware and accepts one leading byte-order mark", () => {
	const withGreaterThan = pacs008('<SupplementaryData Note="a > b"/>');
	assert.equal(interpretIso20022(withGreaterThan).messageType, "pacs.008");
	assert.equal(interpretIso20022(`\uFEFF${pacs008()}`).messageType, "pacs.008");
	assert.throws(
		() => interpretIso20022(`${pacs008()}trailing-data`),
		/text is forbidden outside/,
	);
	assert.throws(
		() => interpretIso20022(pacs008('<X Value="raw < value"/>')),
		/less-than sign|Nested less-than/,
	);
});

test("prefixed documents are accepted only with one consistent namespace prefix", () => {
	const namespace = ISO20022_PROFILE_NAMESPACES["pacs.008"];
	const prefixed = pacs008()
		.replace('<?xml version="1.0" encoding="UTF-8"?>\n', "")
		.replaceAll("<Document", "<iso:Document")
		.replaceAll("</Document>", "</iso:Document>")
		.replaceAll("<FIToFICstmrCdtTrf>", "<iso:FIToFICstmrCdtTrf>")
		.replaceAll("</FIToFICstmrCdtTrf>", "</iso:FIToFICstmrCdtTrf>")
		.replaceAll("<GrpHdr>", "<iso:GrpHdr>")
		.replaceAll("</GrpHdr>", "</iso:GrpHdr>")
		.replaceAll("<MsgId>", "<iso:MsgId>")
		.replaceAll("</MsgId>", "</iso:MsgId>")
		.replaceAll("<CdtTrfTxInf>", "<iso:CdtTrfTxInf>")
		.replaceAll("</CdtTrfTxInf>", "</iso:CdtTrfTxInf>")
		.replaceAll("<PmtId>", "<iso:PmtId>")
		.replaceAll("</PmtId>", "</iso:PmtId>")
		.replaceAll("<EndToEndId>", "<iso:EndToEndId>")
		.replaceAll("</EndToEndId>", "</iso:EndToEndId>")
		.replaceAll("<IntrBkSttlmAmt", "<iso:IntrBkSttlmAmt")
		.replaceAll("</IntrBkSttlmAmt>", "</iso:IntrBkSttlmAmt>")
		.replaceAll("<SupplementaryData", "<iso:SupplementaryData")
		.replace('xmlns="', 'xmlns:iso="');
	assert.equal(interpretIso20022(prefixed).namespace, namespace);
	assert.throws(
		() =>
			interpretIso20022(
				prefixed
					.replace("<iso:MsgId>", "<MsgId>")
					.replace("</iso:MsgId>", "</MsgId>"),
			),
		/namespace prefixes/,
	);
});

test("schema profile rejects namespace drift, missing fields, invalid currency, and duplicate IDs", () => {
	assert.throws(
		() =>
			interpretIso20022(
				pacs008().replace("pacs.008.001.13", "pacs.008.001.99"),
			),
		/namespace is not approved/,
	);
	assert.throws(
		() =>
			interpretIso20022(pacs008().replace("<MsgId>MSG-2026-0001</MsgId>", "")),
		/business message ID/,
	);
	assert.throws(
		() => interpretIso20022(pacs008().replace('Ccy="USD"', 'Ccy="usd"')),
		/ISO 4217 currency/,
	);
	assert.throws(
		() => interpretIso20022(pacs008().replace("125000.00", "0.00")),
		/Invalid ISO 20022 amount/,
	);
	assert.throws(
		() => interpretIso20022(pacs008("<X>&#xD800;</X>")),
		/Forbidden XML character entity/,
	);
	assert.throws(
		() =>
			interpretIso20022(
				pacs008().replace(
					"<MsgId>MSG-2026-0001</MsgId>",
					"<MsgId>MSG-2026-0001</MsgId><MsgId>MSG-2</MsgId>",
				),
			),
		/Duplicate singleton element/,
	);
	const duplicate = pacs008().replace(
		"</FIToFICstmrCdtTrf>",
		`<CdtTrfTxInf><PmtId><EndToEndId>E2E-2026-0001</EndToEndId></PmtId><IntrBkSttlmAmt Ccy="USD">1.00</IntrBkSttlmAmt></CdtTrfTxInf></FIToFICstmrCdtTrf>`,
	);
	assert.throws(() => interpretIso20022(duplicate), /Duplicate end-to-end ID/);
});

test("pain and camt approved profiles conform to their required message shapes", () => {
	const pain = `<Document xmlns="${ISO20022_PROFILE_NAMESPACES["pain.001"]}"><CstmrCdtTrfInitn><GrpHdr><MsgId>P-1</MsgId></GrpHdr><CdtTrfTxInf><PmtId><EndToEndId>P-E2E-1</EndToEndId></PmtId><Amt><InstdAmt Ccy="EUR">10.00</InstdAmt></Amt></CdtTrfTxInf></CstmrCdtTrfInitn></Document>`;
	assert.equal(interpretIso20022(pain).messageType, "pain.001");
	const camt = `<Document xmlns="${ISO20022_PROFILE_NAMESPACES["camt.053"]}"><BkToCstmrStmt><GrpHdr><MsgId>C-1</MsgId></GrpHdr><Stmt><Id>STMT-1</Id></Stmt></BkToCstmrStmt></Document>`;
	const report = interpretIso20022(camt);
	assert.equal(report.messageType, "camt.053");
	assert.equal(report.confidential.endToEndIds[0], "STMT-1");
});
