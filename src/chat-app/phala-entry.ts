/**
 * Browser bundle entry for Phala: verifies the gateway's hardware in the
 * browser and seals chat text to it (every check is in phala-connect.ts).
 *
 * Built by scripts/build-chat-secure.ts; never imported by the server.
 */

import { connectPhala } from "./phala-connect.js";
import type { ChatSecureLibrary } from "./secure-types.js";

(globalThis as unknown as { ChatSecure: ChatSecureLibrary }).ChatSecure = {
	connect: () =>
		connectPhala({
			relay: `${location.origin}/chat/e2e`,
			signIn: { credentials: "same-origin" },
		}),
};
