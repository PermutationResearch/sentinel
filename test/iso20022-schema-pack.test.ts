import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { ISO20022_PROFILE_NAMESPACES } from "../src/iso20022.js";
import { verifyIso20022SchemaPack } from "../src/iso20022-schema-pack.js";

test("offline ISO schema pack requires provenance, approved namespaces, and pinned hashes", async () => {
	const directory = mkdtempSync(join(tmpdir(), "iso-pack-"));
	try {
		const schema = Buffer.from(
			`<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" targetNamespace="${ISO20022_PROFILE_NAMESPACES["pacs.008"]}"/>`,
		);
		const schemaHash = `sha256:${createHash("sha256").update(schema).digest("hex")}`;
		writeFileSync(join(directory, "pacs.008.001.13.xsd"), schema);
		writeFileSync(
			join(directory, "manifest.json"),
			JSON.stringify({
				version: "iso20022-schema-pack-v1",
				packId: "official-pack-fixture",
				distributor: "fixture-only",
				sourceUrl: "https://www.iso20022.org/",
				licenseReference: "test fixture; not an official schema",
				retrievedAt: "2026-07-14T10:00:00.000Z",
				schemas: {
					[ISO20022_PROFILE_NAMESPACES["pacs.008"]]: {
						path: "pacs.008.001.13.xsd",
						sha256: schemaHash,
					},
				},
			}),
		);
		const verified = await verifyIso20022SchemaPack({ schemaRoot: directory });
		assert.equal(verified.completeApprovedProfileSet, false);
		assert.equal(verified.liveSettlementEnabled, false);
		await assert.rejects(
			verifyIso20022SchemaPack({
				schemaRoot: directory,
				requireCompleteApprovedProfileSet: true,
			}),
			/does not cover every approved/,
		);
		writeFileSync(
			join(directory, "pacs.008.001.13.xsd"),
			`${schema.toString()}tamper`,
		);
		await assert.rejects(
			verifyIso20022SchemaPack({ schemaRoot: directory }),
			/hash mismatch/,
		);
		writeFileSync(
			join(directory, "pacs.008.001.13.xsd"),
			Buffer.from(
				'<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" targetNamespace="urn:wrong"/>',
			),
		);
		const wrongNamespaceBytes = readFileSync(
			join(directory, "pacs.008.001.13.xsd"),
		);
		const wrongNamespaceHash = `sha256:${createHash("sha256").update(wrongNamespaceBytes).digest("hex")}`;
		const manifest = JSON.parse(
			readFileSync(join(directory, "manifest.json"), "utf8"),
		);
		manifest.schemas[ISO20022_PROFILE_NAMESPACES["pacs.008"]].sha256 =
			wrongNamespaceHash;
		writeFileSync(join(directory, "manifest.json"), JSON.stringify(manifest));
		await assert.rejects(
			verifyIso20022SchemaPack({ schemaRoot: directory }),
			/target namespace does not match/,
		);
	} finally {
		rmSync(directory, { recursive: true, force: true });
	}
});

test("offline ISO schema pack rejects unpinned XSD dependencies", async () => {
	const directory = mkdtempSync(join(tmpdir(), "iso-pack-dependency-"));
	try {
		const namespace = ISO20022_PROFILE_NAMESPACES["pacs.008"];
		const schema = Buffer.from(
			`<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" targetNamespace="${namespace}"><xs:include schemaLocation="untracked.xsd"/></xs:schema>`,
		);
		writeFileSync(join(directory, "entrypoint.xsd"), schema);
		writeFileSync(join(directory, "untracked.xsd"), "<xs:schema/>");
		writeFileSync(
			join(directory, "manifest.json"),
			JSON.stringify({
				version: "iso20022-schema-pack-v1",
				packId: "dependency-fixture",
				distributor: "fixture-only",
				sourceUrl: "https://www.iso20022.org/",
				licenseReference: "test fixture; not an official schema",
				retrievedAt: "2026-07-14T10:00:00.000Z",
				schemas: {
					[namespace]: {
						path: "entrypoint.xsd",
						sha256: `sha256:${createHash("sha256").update(schema).digest("hex")}`,
					},
				},
			}),
		);
		await assert.rejects(
			verifyIso20022SchemaPack({ schemaRoot: directory }),
			/unpinned external dependency/,
		);
	} finally {
		rmSync(directory, { recursive: true, force: true });
	}
});
