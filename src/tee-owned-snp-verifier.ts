import { spawn } from "node:child_process";
import { isAbsolute } from "node:path";
import type { OwnedSnpEvidenceVerifier } from "./tee-signed-answer.js";

// Runs the separately built go-sev-guest verifier, the same program Research
// Chat's owned-SNP route uses. It reads one JSON request on stdin, checks the
// AMD signature chain, the measurement and the TCB minimums, and writes one
// JSON result on stdout. Sentinel does not ship that program; an operator
// builds it and names it in TEE_OWNED_SNP_VERIFIER_BINARY.

const OWNED_SNP_SCOPE = "amd-sev-snp-cpu";
/** The verifier fetches AMD certificates and revocation lists, so it is given time. */
const VERIFIER_TIMEOUT_MS = 35_000;
const MAX_OUTPUT_CHARS = 4096;

/**
 * An evidence verifier backed by the program at `binaryPath`. It resolves false
 * when the program rejects the evidence, exits abnormally or times out, and
 * rejects when the program cannot be started at all.
 */
export function createOwnedSnpProcessVerifier(
	binaryPath: string,
): OwnedSnpEvidenceVerifier {
	if (!isAbsolute(binaryPath))
		throw new Error("The owned-SNP verifier needs an absolute path");
	return (request) =>
		new Promise((resolve, reject) => {
			const child = spawn(binaryPath, [], {
				stdio: ["pipe", "pipe", "ignore"],
				timeout: VERIFIER_TIMEOUT_MS,
			});
			let output = "";
			let overflow = false;
			child.stdout.setEncoding("utf8");
			child.stdout.on("data", (chunk: string) => {
				output += chunk;
				if (output.length > MAX_OUTPUT_CHARS) {
					overflow = true;
					child.kill();
				}
			});
			child.on("error", reject);
			// A program that exits before reading its input closes the pipe.
			child.stdin.on("error", () => {});
			child.on("close", (code) => {
				if (code !== 0 || overflow) return resolve(false);
				try {
					const result = JSON.parse(output) as Record<string, unknown>;
					resolve(
						result?.status === "verified" &&
							result.scope === OWNED_SNP_SCOPE &&
							result.measurement === request.measurement,
					);
				} catch {
					resolve(false);
				}
			});
			child.stdin.end(
				JSON.stringify({
					attestation: request.attestation,
					nonce: request.nonce,
					tls_key_sha256: request.tls_key_sha256,
					answer_key: request.answer_key,
					measurement: request.measurement,
					minimum_tcb: request.minimum_tcb,
					minimum_launch_tcb: request.minimum_launch_tcb,
				}),
			);
		});
}
