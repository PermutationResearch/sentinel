/**
 * Browser bundle entry for Tinfoil: verifies the enclave and encrypts whole
 * request bodies to it. Built by scripts/build-chat-secure.ts; never imported
 * by the server.
 */
// The package's main entry also pulls in a full OpenAI client, which the page
// does not use. Importing this one module keeps what browsers download small.
import { SecureClient } from "../../node_modules/tinfoil/dist/secure-client.js";
import type {
	ChatSecureConnection,
	ChatSecureLibrary,
} from "./secure-types.js";

async function connect(): Promise<ChatSecureConnection> {
	// The verifier only takes its evidence over HTTPS. On a development machine
	// without HTTPS it fetches from the provider directly.
	const client = new SecureClient({
		baseURL: `${location.origin}/chat/e2e/v1/`,
		...(location.protocol === "https:"
			? { attestationBundleURL: `${location.origin}/chat/e2e` }
			: {}),
	});
	await client.ready();
	const evidence = client.getVerificationDocument();
	if (evidence.securityVerified !== true)
		throw new Error("The enclave did not verify");
	const facts: [string, string | undefined][] = [
		["Enclave", evidence.enclaveHost],
		["Code", evidence.configRepo],
		["Measurement", evidence.codeFingerprint],
		["Checked", evidence.verifiedAt],
	];
	return {
		fetch: (path, init) => client.fetch(path, init),
		facts: facts.filter((fact): fact is [string, string] => Boolean(fact[1])),
		checked:
			"Checked in this browser: the hardware's signed report, the public signature on the released code, that the two match, and that the encryption key belongs to that hardware.",
		notChecked:
			"Not checked: how recent the report is, or whether it has been revoked.",
	};
}

(globalThis as unknown as { ChatSecure: ChatSecureLibrary }).ChatSecure = {
	connect,
};
