/**
 * What a provider's browser bundle gives the chat page. Each bundle sets
 * `globalThis.ChatSecure` to one of these.
 */
export type ChatSecureConnection = {
	/** Sends a chat request so that only the verified enclave can read it. */
	fetch(path: string, init?: RequestInit): Promise<Response>;
	/** What was established, as label and value, for the person to read. */
	facts: [string, string][];
	checked: string;
	notChecked: string;
};

export type ChatSecureLibrary = {
	/** Verifies the enclave. Rejects unless every check passes. */
	connect(): Promise<ChatSecureConnection>;
};
