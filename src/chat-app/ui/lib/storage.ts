import type { Chat } from "./types";

// Everything here lives in this browser only. Storage can be blocked or full;
// then choices last for this visit.

export function readPref(key: string): string | null {
	try {
		return localStorage.getItem(key);
	} catch {
		return null;
	}
}

export function writePref(key: string, value: string | null): void {
	try {
		if (value === null) localStorage.removeItem(key);
		else localStorage.setItem(key, value);
	} catch {
		// Storage blocked: the choice lasts for this visit.
	}
}

export const PREF = {
	theme: "private-chat.theme.v1",
	enterSends: "private-chat.enter-sends.v1",
	sideHidden: "private-chat.sidebar.v1",
	sideWidth: "private-chat.sidebar-width.v1",
	instructions: "private-chat.instructions.v1",
	passkeyOffer: "private-chat.passkey-offer.v1",
} as const;

/** History is kept per account, so people sharing a browser never see each other's chats. */
export const chatsKey = (account: string) => `private-chat.chats.v1:${account}`;

export function loadChats(account: string): Chat[] {
	if (!account) return [];
	try {
		const stored: unknown = JSON.parse(
			localStorage.getItem(chatsKey(account)) ?? "[]",
		);
		if (!Array.isArray(stored)) return [];
		return (stored as Chat[]).map((chat) => ({
			...chat,
			messages: chat.messages.map((message) =>
				message.id ? message : { ...message, id: crypto.randomUUID() },
			),
		}));
	} catch {
		return [];
	}
}

export function saveChats(account: string, chats: Chat[]): void {
	if (!account) return;
	try {
		localStorage.setItem(chatsKey(account), JSON.stringify(chats));
	} catch {
		// Storage is full or blocked: the chats last for this visit only.
	}
}
