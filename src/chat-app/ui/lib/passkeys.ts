import { api, errorText } from "./api";

type DescriptorJSON = {
	id: string;
	type: "public-key";
	transports?: AuthenticatorTransport[];
};
type CreationJSON = Omit<
	PublicKeyCredentialCreationOptions,
	"challenge" | "user" | "excludeCredentials"
> & {
	challenge: string;
	user: { id: string; name: string; displayName: string };
	excludeCredentials?: DescriptorJSON[];
};
type RequestJSON = Omit<
	PublicKeyCredentialRequestOptions,
	"challenge" | "allowCredentials"
> & {
	challenge: string;
	allowCredentials?: DescriptorJSON[];
};

const fromBase64url = (text: string): ArrayBuffer => {
	const base64 = text.replace(/-/g, "+").replace(/_/g, "/");
	const binary = atob(base64 + "=".repeat((4 - (base64.length % 4)) % 4));
	const bytes = new Uint8Array(binary.length);
	for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
	return bytes.buffer;
};
const toBase64url = (buffer: ArrayBuffer): string => {
	let binary = "";
	for (const byte of new Uint8Array(buffer))
		binary += String.fromCharCode(byte);
	return btoa(binary)
		.replace(/\+/g, "-")
		.replace(/\//g, "_")
		.replace(/=+$/, "");
};
const descriptors = (list?: DescriptorJSON[]) =>
	(list ?? []).map((item) => ({ ...item, id: fromBase64url(item.id) }));

/** Passkeys are tied to the server's host name; elsewhere the browser refuses them. */
export function passkeysWork(host: string): boolean {
	return (
		typeof window.PublicKeyCredential === "function" &&
		host !== "" &&
		location.hostname === host
	);
}

/** What the browser's refusal means, in words. */
export function passkeyRefusal(error: unknown): string {
	const name = error instanceof DOMException ? error.name : "";
	if (name === "NotAllowedError")
		return "The passkey request was cancelled or timed out.";
	if (name === "InvalidStateError")
		return "Your password manager already has a passkey for this account.";
	return "This browser could not use a passkey.";
}

/** Creates a passkey for the signed-in account; throws with a readable message. */
export async function createPasskey(): Promise<void> {
	const start = await api("/chat/passkeys/options", {});
	if (!start.ok)
		throw new Error(
			await errorText(start, "Passkeys are not available right now."),
		);
	const options = (await start.json()) as CreationJSON;
	let credential: PublicKeyCredential;
	try {
		credential = (await navigator.credentials.create({
			publicKey: {
				...options,
				challenge: fromBase64url(options.challenge),
				user: { ...options.user, id: fromBase64url(options.user.id) },
				excludeCredentials: descriptors(options.excludeCredentials),
			},
		})) as PublicKeyCredential;
	} catch (error) {
		throw new Error(passkeyRefusal(error));
	}
	const attestation = credential.response as AuthenticatorAttestationResponse;
	const finish = await api("/chat/passkeys/verify", {
		response: {
			id: credential.id,
			rawId: toBase64url(credential.rawId),
			type: credential.type,
			authenticatorAttachment: credential.authenticatorAttachment ?? undefined,
			clientExtensionResults: credential.getClientExtensionResults(),
			response: {
				clientDataJSON: toBase64url(attestation.clientDataJSON),
				attestationObject: toBase64url(attestation.attestationObject),
				transports: attestation.getTransports?.() ?? [],
			},
		},
	});
	if (!finish.ok)
		throw new Error(await errorText(finish, "The passkey could not be added."));
}

/** Signs in with a passkey; throws with a readable message. */
export async function signInWithPasskey(): Promise<void> {
	const start = await api("/chat/passkey-login/options", {});
	if (!start.ok)
		throw new Error(
			await errorText(start, "Passkey sign-in is not available right now."),
		);
	const options = (await start.json()) as RequestJSON;
	let credential: PublicKeyCredential;
	try {
		credential = (await navigator.credentials.get({
			publicKey: {
				...options,
				challenge: fromBase64url(options.challenge),
				allowCredentials: descriptors(options.allowCredentials),
			},
		})) as PublicKeyCredential;
	} catch (error) {
		throw new Error(passkeyRefusal(error));
	}
	const assertion = credential.response as AuthenticatorAssertionResponse;
	const finish = await api("/chat/passkey-login/verify", {
		response: {
			id: credential.id,
			rawId: toBase64url(credential.rawId),
			type: credential.type,
			authenticatorAttachment: credential.authenticatorAttachment ?? undefined,
			clientExtensionResults: credential.getClientExtensionResults(),
			response: {
				clientDataJSON: toBase64url(assertion.clientDataJSON),
				authenticatorData: toBase64url(assertion.authenticatorData),
				signature: toBase64url(assertion.signature),
				userHandle: assertion.userHandle
					? toBase64url(assertion.userHandle)
					: undefined,
			},
		},
	});
	if (!finish.ok)
		throw new Error(await errorText(finish, "That passkey did not work."));
}

/** Tells the password manager a removed passkey no longer works here, where supported. */
export function forgetPasskey(host: string, credentialId: string): void {
	const signal = (
		window.PublicKeyCredential as unknown as {
			signalUnknownCredential?: (options: {
				rpId: string;
				credentialId: string;
			}) => Promise<void>;
		}
	).signalUnknownCredential;
	void signal
		?.call(window.PublicKeyCredential, { rpId: host, credentialId })
		.catch(() => undefined);
}
