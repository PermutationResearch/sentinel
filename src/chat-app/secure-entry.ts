/**
 * Entry point for the browser bundle that verifies the enclave and encrypts
 * chat requests. Built by scripts/build-chat-secure.ts into
 * secure-bundle.generated.ts; never imported by the server.
 */
// The package's main entry also pulls in a full OpenAI client, which the page
// does not use. Importing this one module keeps what browsers download small.
import { SecureClient } from "../../node_modules/tinfoil/dist/secure-client.js";

(globalThis as unknown as { TinfoilSecure: unknown }).TinfoilSecure = {
	SecureClient,
};
