/** The encryption bundle (/chat/secure.js) sets window.ChatSecure. */
export type SecureConnection = {
	fetch(path: string, init?: RequestInit): Promise<Response>;
	facts: [string, string][];
	checked: string;
	notChecked: string;
};

export type PrivacyState =
	| { state: "checking"; detail: string }
	| { state: "verified"; detail: string; connection: SecureConnection }
	| { state: "failed"; detail: string };

/**
 * Verifies the hardware and returns a sender that encrypts to it. Until this
 * succeeds nothing can be sent: there is no unencrypted fallback.
 */
export async function connectSecure(): Promise<PrivacyState> {
	const library = (
		window as unknown as {
			ChatSecure?: { connect(): Promise<SecureConnection> };
		}
	).ChatSecure;
	if (!library)
		return {
			state: "failed",
			detail: "Not verified: the encryption code did not load.",
		};
	try {
		const connection = await library.connect();
		return {
			state: "verified",
			detail: "Encrypted · hardware verified",
			connection,
		};
	} catch (error) {
		const reason = error instanceof Error ? error.message : "unknown error";
		return {
			state: "failed",
			detail: `Not verified, so nothing will be sent. ${reason}`,
		};
	}
}
