export type SearchResult = { title: string; url: string; snippet: string };

export type Message = {
	/** Stable across renders and saves; older saved messages get one on load. */
	id: string;
	role: "user" | "assistant";
	content: string;
	/** A reply written from a web search: what was looked up and found. */
	search?: { query: string; results: SearchResult[] };
};

export type Chat = {
	id: string;
	title: string;
	updatedAt: number;
	messages: Message[];
	pinned?: boolean;
};

export type Allowance = {
	limit: number;
	used: number;
	remaining: number;
	resetsAt: string | null;
};

export type Plan = {
	id: string;
	name: string;
	monthlyPrice: number;
	promptsPerDay: number;
};

export type PlanList = {
	current: string;
	devMode: boolean;
	canManage: boolean;
	plans: Plan[];
};

export type PasskeyInfo = {
	id: string;
	createdAt: number;
	lastUsedAt: number | null;
	synced: boolean;
};
