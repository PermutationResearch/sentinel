import { createHash } from "node:crypto";
import { createReadStream } from "node:fs";
import { readFile, stat } from "node:fs/promises";
import { isAbsolute, relative, resolve } from "node:path";

type PreservedArtifact = {
	role: string;
	path: string;
	bytes: number;
	sha256: string;
};

type PreservationManifest = {
	schemaVersion: number;
	candidateId: string;
	status: string;
	bestCheckpoint: string;
	canonicalModel: string;
	canonicalModelMatchesBestCheckpoint: boolean;
	artifacts: PreservedArtifact[];
};

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parseManifest(value: unknown): PreservationManifest {
	if (!isRecord(value) || !Array.isArray(value.artifacts)) {
		throw new Error("Invalid preservation manifest");
	}
	const artifacts = value.artifacts.map((artifact, index) => {
		if (
			!isRecord(artifact) ||
			typeof artifact.role !== "string" ||
			typeof artifact.path !== "string" ||
			typeof artifact.bytes !== "number" ||
			typeof artifact.sha256 !== "string"
		) {
			throw new Error(`Invalid artifact at index ${index}`);
		}
		return artifact as PreservedArtifact;
	});
	if (
		typeof value.schemaVersion !== "number" ||
		typeof value.candidateId !== "string" ||
		typeof value.status !== "string" ||
		typeof value.bestCheckpoint !== "string" ||
		typeof value.canonicalModel !== "string" ||
		typeof value.canonicalModelMatchesBestCheckpoint !== "boolean"
	) {
		throw new Error("Invalid preservation metadata");
	}
	return {
		schemaVersion: value.schemaVersion,
		candidateId: value.candidateId,
		status: value.status,
		bestCheckpoint: value.bestCheckpoint,
		canonicalModel: value.canonicalModel,
		canonicalModelMatchesBestCheckpoint:
			value.canonicalModelMatchesBestCheckpoint,
		artifacts,
	};
}

function repositoryPath(root: string, candidatePath: string): string {
	const fullPath = resolve(root, candidatePath);
	const fromRoot = relative(root, fullPath);
	if (fromRoot.startsWith("..") || isAbsolute(fromRoot)) {
		throw new Error(`Artifact escapes repository root: ${candidatePath}`);
	}
	return fullPath;
}

async function sha256(path: string): Promise<string> {
	const hash = createHash("sha256");
	for await (const chunk of createReadStream(path)) hash.update(chunk);
	return hash.digest("hex");
}

const root = process.cwd();
const manifestPath = repositoryPath(
	root,
	process.argv[2] ?? "docs/veilstream-v3b-preservation.json",
);
const manifest = parseManifest(
	JSON.parse(await readFile(manifestPath, "utf8")) as unknown,
);
const failures: string[] = [];

for (const artifact of manifest.artifacts) {
	try {
		const fullPath = repositoryPath(root, artifact.path);
		const file = await stat(fullPath);
		if (!file.isFile()) {
			failures.push(`${artifact.role}: not a file (${artifact.path})`);
			continue;
		}
		if (file.size !== artifact.bytes) {
			failures.push(
				`${artifact.role}: expected ${artifact.bytes} bytes, found ${file.size}`,
			);
			continue;
		}
		const digest = await sha256(fullPath);
		if (digest !== artifact.sha256) {
			failures.push(
				`${artifact.role}: SHA-256 mismatch (${digest} != ${artifact.sha256})`,
			);
		}
	} catch (error) {
		failures.push(
			`${artifact.role}: ${error instanceof Error ? error.message : String(error)}`,
		);
	}
}

if (manifest.canonicalModelMatchesBestCheckpoint) {
	const canonical = manifest.artifacts.find(
		(artifact) => artifact.role === "canonical-pytorch-model",
	);
	const checkpoint = manifest.artifacts.find(
		(artifact) => artifact.role === "best-training-checkpoint",
	);
	if (!canonical || !checkpoint || canonical.sha256 !== checkpoint.sha256) {
		failures.push(
			"Canonical model no longer matches the declared best training checkpoint",
		);
	}
}

if (failures.length > 0) {
	console.error(
		`Preservation verification failed for ${manifest.candidateId}:\n${failures.map((failure) => `- ${failure}`).join("\n")}`,
	);
	process.exitCode = 1;
} else {
	console.log(
		`Preservation verified: ${manifest.candidateId} (${manifest.artifacts.length} artifacts)`,
	);
}
