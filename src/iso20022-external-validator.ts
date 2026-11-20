import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { readFile, realpath, stat } from "node:fs/promises";
import { isAbsolute, relative, resolve } from "node:path";
import { type Iso20022Interpretation, interpretIso20022 } from "./iso20022.js";
import {
	type PrivatePaymentHash,
	privatePaymentDomainHash,
} from "./private-payment-crypto.js";

export type Iso20022ExternalValidationResult = {
	valid: boolean;
	validator: string;
	validatorVersion: string;
	schemaHash: PrivatePaymentHash;
	errors: string[];
};

export interface Iso20022ExternalSchemaValidator {
	validate(input: {
		xml: string;
		namespace: string;
		schemaVersion: string;
	}): Promise<Iso20022ExternalValidationResult>;
}

export type Iso20022ConformanceReceipt = {
	structuralInterpretation: Iso20022Interpretation;
	external: Iso20022ExternalValidationResult;
	reportHash: PrivatePaymentHash;
	liveSettlementEnabled: false;
};

export async function validateIso20022Conformance(
	xml: string,
	validator: Iso20022ExternalSchemaValidator,
): Promise<Iso20022ConformanceReceipt> {
	const structuralInterpretation = interpretIso20022(xml);
	const external = await validator.validate({
		xml,
		namespace: structuralInterpretation.namespace,
		schemaVersion: structuralInterpretation.schemaVersion,
	});
	if (!external.validator.trim() || !external.validatorVersion.trim())
		throw new Error("External ISO validator identity and version are required");
	if (
		external.validator.length > 200 ||
		external.validatorVersion.length > 200 ||
		!Array.isArray(external.errors) ||
		external.errors.length > 50 ||
		external.errors.some(
			(error) => typeof error !== "string" || error.length > 1_000,
		)
	)
		throw new Error("External ISO validator result exceeds evidence bounds");
	if (!/^sha256:[a-f0-9]{64}$/.test(external.schemaHash))
		throw new Error("External ISO schema hash is invalid");
	if (external.valid && external.errors.length > 0)
		throw new Error("Valid external ISO result cannot contain errors");
	const reportHash = privatePaymentDomainHash(
		"iso20022-external-conformance",
		structuralInterpretation.messagePayloadHash,
		structuralInterpretation.canonicalPayloadHash,
		external.validator,
		external.validatorVersion,
		external.schemaHash,
		external.valid ? "valid" : "invalid",
		...external.errors,
	);
	return {
		structuralInterpretation,
		external: { ...external, errors: [...external.errors] },
		reportHash,
		liveSettlementEnabled: false,
	};
}

type XmllintSchemaRegistry = Readonly<Record<string, string>>;

function normalizedErrors(value: string): string[] {
	return value
		.split(/\r?\n/)
		.map((line) => line.trim())
		.filter(Boolean)
		.slice(0, 50)
		.map((line) => line.slice(0, 1_000));
}

async function runXmllint(input: {
	binary: string;
	schemaPath: string;
	xml: string;
	timeoutMs: number;
}): Promise<{ exitCode: number; stderr: string }> {
	return await new Promise((resolvePromise, reject) => {
		const child = spawn(
			input.binary,
			["--nonet", "--noout", "--schema", input.schemaPath, "-"],
			{ shell: false, stdio: ["pipe", "ignore", "pipe"] },
		);
		let stderr = "";
		let settled = false;
		const finish = (callback: () => void): void => {
			if (settled) return;
			settled = true;
			clearTimeout(timer);
			callback();
		};
		const timer = setTimeout(() => {
			child.kill("SIGKILL");
			finish(() => reject(new Error("xmllint ISO validation timed out")));
		}, input.timeoutMs);
		child.stderr.setEncoding("utf8");
		child.stderr.on("data", (chunk: string) => {
			if (stderr.length < 64_000)
				stderr += chunk.slice(0, 64_000 - stderr.length);
		});
		child.on("error", (error) => finish(() => reject(error)));
		child.on("close", (code) =>
			finish(() => resolvePromise({ exitCode: code ?? 1, stderr })),
		);
		child.stdin.on("error", (error) => finish(() => reject(error)));
		child.stdin.end(input.xml, "utf8");
	});
}

export class XmllintIso20022Validator
	implements Iso20022ExternalSchemaValidator
{
	private readonly schemaRoot: string;
	private readonly schemas: XmllintSchemaRegistry;
	private readonly schemaHashes: Readonly<Record<string, PrivatePaymentHash>>;
	private readonly binary: string;
	private readonly timeoutMs: number;

	constructor(input: {
		schemaRoot: string;
		schemas: XmllintSchemaRegistry;
		schemaHashes: Readonly<Record<string, PrivatePaymentHash>>;
		binary?: string;
		timeoutMs?: number;
	}) {
		this.schemaRoot = resolve(input.schemaRoot);
		this.schemas = input.schemas;
		this.schemaHashes = input.schemaHashes;
		this.binary = input.binary ?? "/usr/bin/xmllint";
		this.timeoutMs = Math.max(500, Math.min(30_000, input.timeoutMs ?? 5_000));
	}

	async validate(input: {
		xml: string;
		namespace: string;
		schemaVersion: string;
	}): Promise<Iso20022ExternalValidationResult> {
		const configured = this.schemas[input.namespace];
		const expectedSchemaHash = this.schemaHashes[input.namespace];
		if (!configured)
			throw new Error(`No official XSD configured for ${input.schemaVersion}`);
		if (
			!expectedSchemaHash ||
			!/^sha256:[a-f0-9]{64}$/.test(expectedSchemaHash)
		)
			throw new Error(
				`No pinned official XSD hash configured for ${input.schemaVersion}`,
			);
		if (isAbsolute(configured))
			throw new Error(
				"ISO schema registry entries must be relative to schemaRoot",
			);
		const root = await realpath(this.schemaRoot);
		const schemaPath = await realpath(resolve(root, configured));
		const traversal = relative(root, schemaPath);
		if (traversal.startsWith("..") || isAbsolute(traversal))
			throw new Error("ISO schema path escapes the configured schema root");
		const metadata = await stat(schemaPath);
		if (!metadata.isFile() || metadata.size > 10_000_000)
			throw new Error("ISO schema is missing or exceeds 10 MB");
		const schema = await readFile(schemaPath);
		const schemaHash =
			`sha256:${createHash("sha256").update(schema).digest("hex")}` as const;
		if (schemaHash !== expectedSchemaHash)
			throw new Error(
				"ISO schema hash no longer matches the verified schema pack",
			);
		const result = await runXmllint({
			binary: this.binary,
			schemaPath,
			xml: input.xml,
			timeoutMs: this.timeoutMs,
		});
		const errors = result.exitCode === 0 ? [] : normalizedErrors(result.stderr);
		return {
			valid: result.exitCode === 0,
			validator: "xmllint",
			validatorVersion: "libxml2-cli",
			schemaHash,
			errors,
		};
	}
}
