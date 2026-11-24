/** What the server tells the page, read once from the root element's data attributes. */
export type ChatConfig = {
	name: string;
	/** "10 free prompts every 24 hours. No card." */
	offer: string;
	/** Set when chats are sealed in the browser for a verified enclave. */
	encrypted: boolean;
	model: string;
	/** The host passkeys are tied to; empty turns them off. */
	passkeyHost: string;
	search: boolean;
	turnstileSiteKey: string;
};

export function readConfig(root: HTMLElement): ChatConfig {
	const data = root.dataset;
	return {
		name: data.name ?? "Private Chat",
		offer: data.offer ?? "",
		encrypted: data.encrypted === "true",
		model: data.model ?? "",
		passkeyHost: data.passkeyHost ?? "",
		search: data.search === "true",
		turnstileSiteKey: data.turnstileSiteKey ?? "",
	};
}
