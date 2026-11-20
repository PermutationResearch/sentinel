import { createHash } from "node:crypto";
import { readFile, realpath, stat } from "node:fs/promises";
import { isAbsolute, relative, resolve } from "node:path";
import { ISO20022_PROFILE_NAMESPACES } from "./iso20022.js";
import type { PrivatePaymentHash } from "./private-payment-crypto.js";

export type Iso20022SchemaPackManifest = {
	version: "iso20022-schema-pack-v1";
	packId: string;
	distributor: string;
	sourceUrl: string;
	licenseReference: string;
	retrievedAt: string;
	schemas: Record<
		string,
		{
			path: string;
			sha256: PrivatePaymentHash;
		}
	>;
};

export type VerifiedIso20022SchemaPack = {
	manifest: Iso20022SchemaPackManifest;
	manifestHash: PrivatePaymentHash;
	schemaRoot: string;
	schemas: Record<string, string>;
	verifiedSchemaHashes: Record<string, PrivatePaymentHash>;
	completeApprovedProfileSet: boolean;
	liveSettlementEnabled: false;
};

const APPROVED_NAMESPACES: ReadonlySet<string> = new Set(
	Object.values(ISO20022_PROFILE_NAMESPACES),
);

function hash(bytes: Buffer | string): PrivatePaymentHash {
	return `sha256:${createHash("sha256").update(bytes).digest("hex")}`;
}

function stable(value: unknown): string {
	if (Array.isArray(value)) return `[${value.map(stable).join(",")}]`;
	if (value && typeof value === "object") {
		const record = value as Record<string, unknown>;
		return `{${Object.keys(record)
			.sort()
			.map((key) => `${JSON.stringify(key)}:${stable(record[key])}`)
			.join(",")}}`;
	}
	return JSON.stringify(value);
}

function assertManifest(
	value: unknown,
): asserts value is Iso20022SchemaPackManifest {
	if (!value || typeof value !== "object")
		throw new Error("ISO schema-pack manifest must be an object");
	const manifest = value as Partial<Iso20022SchemaPackManifest>;
	if (
		manifest.version !== "iso20022-schema-pack-v1" ||
		!manifest.packId?.trim() ||
		!manifest.distributor?.trim() ||
		typeof manifest.sourceUrl !== "string" ||
		!manifest.licenseReference?.trim() ||
		!manifest.retrievedAt ||
		!Number.isFinite(Date.parse(manifest.retrievedAt)) ||
		!manifest.schemas ||
		typeof manifest.schemas !== "object"
	)
		throw new Error("ISO schema-pack provenance manifest is incomplete");
	let sourceUrl: URL;
	try {
		sourceUrl = new URL(manifest.sourceUrl);
	} catch {
		throw new Error("ISO schema-pack source URL is invalid");
	}
	if (
		sourceUrl.protocol !== "https:" ||
		!sourceUrl.hostname ||
		sourceUrl.username ||
		sourceUrl.password
	)
		throw new Error("ISO schema-pack source URL must be credential-free HTTPS");
	if (
		Array.isArray(manifest.schemas) ||
		Object.keys(manifest.schemas).length === 0
	)
		throw new Error("ISO schema-pack manifest must list at least one schema");
}

export async function verifyIso20022SchemaPack(input: {
	schemaRoot: string;
	manifestPath?: string;
	requireCompleteApprovedProfileSet?: boolean;
}): Promise<VerifiedIso20022SchemaPack> {
	const root = await realpath(resolve(input.schemaRoot));
	const manifestRelative = input.manifestPath ?? "manifest.json";
	if (isAbsolute(manifestRelative))
		throw new Error("ISO manifest path must be relative to schemaRoot");
	const manifestFile = await realpath(resolve(root, manifestRelative));
	const manifestTraversal = relative(root, manifestFile);
	if (manifestTraversal.startsWith("..") || isAbsolute(manifestTraversal))
		throw new Error("ISO manifest path escapes schemaRoot");
	const manifestMetadata = await stat(manifestFile);
	if (!manifestMetadata.isFile() || manifestMetadata.size > 1_000_000)
		throw new Error("ISO schema-pack manifest is missing or exceeds 1 MB");
	const manifestBytes = await readFile(manifestFile);
	let decoded: unknown;
	try {
		decoded = JSON.parse(manifestBytes.toString("utf8"));
	} catch {
		throw new Error("ISO schema-pack manifest is not valid JSON");
	}
	assertManifest(decoded);
	const manifest = decoded;
	const schemas: Record<string, string> = {};
	const verifiedSchemaHashes: Record<string, PrivatePaymentHash> = {};
	for (const [namespace, entry] of Object.entries(manifest.schemas)) {
		if (!APPROVED_NAMESPACES.has(namespace))
			throw new Error(
				`Schema pack contains an unapproved namespace: ${namespace}`,
			);
		if (
			!entry ||
			typeof entry !== "object" ||
			typeof entry.path !== "string" ||
			typeof entry.sha256 !== "string" ||
			isAbsolute(entry.path) ||
			!entry.path.toLowerCase().endsWith(".xsd") ||
			!/^sha256:[a-f0-9]{64}$/.test(entry.sha256)
		)
			throw new Error(`Schema-pack entry is invalid for ${namespace}`);
		const file = await realpath(resolve(root, entry.path));
		const traversal = relative(root, file);
		if (traversal.startsWith("..") || isAbsolute(traversal))
			throw new Error(`ISO schema path escapes schemaRoot: ${entry.path}`);
		const metadata = await stat(file);
		if (!metadata.isFile() || metadata.size > 10_000_000)
			throw new Error(
				`ISO schema file is missing or exceeds 10 MB: ${entry.path}`,
			);
		const schemaBytes = await readFile(file);
		const actualHash = hash(schemaBytes);
		if (actualHash !== entry.sha256)
			throw new Error(`ISO schema hash mismatch for ${namespace}`);
		let schemaText: string;
		try {
			schemaText = new TextDecoder("utf-8", { fatal: true }).decode(
				schemaBytes,
			);
		} catch {
			throw new Error(`ISO schema is not valid UTF-8: ${entry.path}`);
		}
		if (/<!DOCTYPE\b|<!ENTITY\b/i.test(schemaText))
			throw new Error(
				`ISO schema contains a forbidden DTD or entity: ${entry.path}`,
			);
		if (/<!\[CDATA\[/i.test(schemaText))
			throw new Error(`ISO schema contains forbidden CDATA: ${entry.path}`);
		const structuralSchema = schemaText
			.replace(/<!--[\s\S]*?-->/g, "")
			.replace(/<\?[\s\S]*?\?>/g, "");
		const schemaElement = structuralSchema.match(
			/^\uFEFF?\s*<(?:[A-Za-z_][A-Za-z0-9_.-]*:)?schema\b([^>]*)>/i,
		);
		const targetNamespace = schemaElement?.[1]?.match(
			/\btargetNamespace\s*=\s*(["'])(.*?)\1/i,
		)?.[2];
		if (targetNamespace !== namespace)
			throw new Error(
				`ISO schema target namespace does not match manifest: ${entry.path}`,
			);
		if (
			/<(?:[A-Za-z_][A-Za-z0-9_.-]*:)?(?:include|import|redefine|override)\b/i.test(
				structuralSchema,
			)
		)
			throw new Error(
				`ISO schema has an unpinned external dependency: ${entry.path}`,
			);
		schemas[namespace] = entry.path;
		verifiedSchemaHashes[namespace] = actualHash;
	}
	const completeApprovedProfileSet = [...APPROVED_NAMESPACES].every(
		(namespace) => schemas[namespace],
	);
	if (input.requireCompleteApprovedProfileSet && !completeApprovedProfileSet)
		throw new Error(
			"ISO schema pack does not cover every approved payment profile",
		);
	return {
		manifest: structuredClone(manifest),
		manifestHash: hash(stable(manifest)),
		schemaRoot: root,
		schemas,
		verifiedSchemaHashes,
		completeApprovedProfileSet,
		liveSettlementEnabled: false,
	};
}
