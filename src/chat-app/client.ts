/**
 * The chat page's browser code.
 *
 * It is served as text (see page.ts), so everything it needs must be inside
 * this one function: no imports, nothing from module scope.
 *
 * Model output is only ever placed with `textContent`, never as HTML.
 * Chats are kept in this browser's localStorage and nowhere else.
 */
export function chatClient(): void {
	type SearchResult = { title: string; url: string; snippet: string };
	type Message = {
		role: "user" | "assistant";
		content: string;
		/** A reply written from a web search: what was looked up and found. */
		search?: { query: string; results: SearchResult[] };
	};
	type Chat = {
		id: string;
		title: string;
		updatedAt: number;
		messages: Message[];
		pinned?: boolean;
	};
	type Allowance = {
		limit: number;
		used: number;
		remaining: number;
		resetsAt: string | null;
	};

	const STORE = "private-chat.chats.v1";
	const byId = <T extends HTMLElement>(id: string) =>
		document.getElementById(id) as T;
	const make = <K extends keyof HTMLElementTagNameMap>(
		tag: K,
		className: string,
		text?: string,
	): HTMLElementTagNameMap[K] => {
		const node = document.createElement(tag);
		node.className = className;
		if (text !== undefined) node.textContent = text;
		return node;
	};

	// Icons are built from path data with DOM calls; the page never parses HTML.
	// The SVG namespace is read from an icon already in the page.
	const SVG_NS = document.querySelector("#hide-side svg")?.namespaceURI ?? "";
	const icon = (paths: string[]): SVGSVGElement => {
		const svg = document.createElementNS(SVG_NS, "svg") as SVGSVGElement;
		svg.setAttribute("viewBox", "0 0 24 24");
		svg.setAttribute("aria-hidden", "true");
		for (const d of paths) {
			const path = document.createElementNS(SVG_NS, "path");
			path.setAttribute("d", d);
			svg.append(path);
		}
		return svg;
	};
	const ICONS = {
		chat: [
			"M20 11.5a7.5 7.5 0 0 1-10.9 6.7L4 19.5l1.3-4.6A7.5 7.5 0 1 1 20 11.5Z",
		],
		more: ["M5 12h.01", "M12 12h.01", "M19 12h.01"],
		rename: ["M12 20h8", "M16.4 3.6a2 2 0 0 1 2.9 2.9L7.5 18.3 4 19.2l.9-3.5Z"],
		pin: [
			"M12 17v5",
			"M9 10.8a2 2 0 0 1-1.1 1.8l-1.8.9A2 2 0 0 0 5 15.2V16a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1v-.8a2 2 0 0 0-1.1-1.8l-1.8-.9a2 2 0 0 1-1.1-1.8V7a1 1 0 0 1 1-1 2 2 0 0 0 0-4H8a2 2 0 0 0 0 4 1 1 0 0 1 1 1Z",
		],
		check: ["M20 6 9 17l-5-5"],
		alert: ["M12 2a10 10 0 1 0 0 20a10 10 0 1 0 0-20", "M12 8v4", "M12 16h.01"],
		globe: [
			"M12 2a10 10 0 1 0 0 20a10 10 0 1 0 0-20",
			"M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20",
			"M2 12h20",
		],
		chevron: ["m9 18 6-6-6-6"],
		close: ["M18 6 6 18", "m6 6 12 12"],
		trash: [
			"M3 6h18",
			"M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6",
			"M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2",
		],
	};

	const app = byId<HTMLDivElement>("app");
	const authView = byId<HTMLElement>("auth");
	const chatView = byId<HTMLElement>("chat");
	const plansView = byId<HTMLElement>("plans");
	const thread = byId<HTMLDivElement>("thread");
	const chatList = byId<HTMLElement>("chats");
	const promptBox = byId<HTMLTextAreaElement>("prompt");
	const sendButton = byId<HTMLButtonElement>("send");
	const notice = byId<HTMLDivElement>("notice");
	const meter = byId<HTMLDivElement>("allowance");
	const authError = byId<HTMLDivElement>("auth-error");
	const clearButton = byId<HTMLButtonElement>("clear-chats");
	const assistantName = app.dataset.name ?? "Assistant";
	// Encrypted mode: prompts are sealed in this browser for a verified enclave.
	const encrypted = app.dataset.encrypted === "true";
	const model = app.dataset.model ?? "";
	const privacyStatus = byId<HTMLDivElement>("privacy-status");
	const privacyFacts = byId<HTMLDListElement>("privacy-facts");

	type SecureConnection = {
		fetch(path: string, init?: RequestInit): Promise<Response>;
		facts: [string, string][];
		checked: string;
		notChecked: string;
	};
	let secure: SecureConnection | null = null;

	// History is kept per account, so people sharing a browser never see each
	// other's chats. Nothing is loaded until an account is signed in.
	let storeKey = "";
	// The signed-in address, lower-cased: keys this account's browser settings.
	let accountKey = "";
	let chats: Chat[] = [];
	let active: Chat | null = null;
	let allowance: Allowance | null = null;
	let streaming: AbortController | null = null;

	function loadChats(): Chat[] {
		try {
			if (!storeKey) return [];
			const stored: unknown = JSON.parse(
				localStorage.getItem(storeKey) ?? "[]",
			);
			return Array.isArray(stored) ? (stored as Chat[]) : [];
		} catch {
			return [];
		}
	}

	function saveChats(): void {
		try {
			if (storeKey) localStorage.setItem(storeKey, JSON.stringify(chats));
		} catch {
			// Storage is full or blocked: the chats last for this visit only.
		}
	}

	async function api(
		path: string,
		body?: unknown,
		signal?: AbortSignal,
		method?: "DELETE",
	): Promise<Response> {
		return fetch(path, {
			method: method ?? (body === undefined ? "GET" : "POST"),
			credentials: "same-origin",
			headers: { "content-type": "application/json" },
			body: body === undefined ? undefined : JSON.stringify(body),
			signal,
		});
	}

	async function errorText(response: Response, fallback: string) {
		try {
			const body = (await response.json()) as { error?: unknown };
			return typeof body.error === "string" ? body.error : fallback;
		} catch {
			return fallback;
		}
	}

	// ─── Enclave verification ─────────────────────────────────────────────────

	function showPrivacy(
		state: "checking" | "verified" | "failed",
		detail: string,
		connection?: SecureConnection,
	): void {
		for (const target of [
			privacyStatus,
			byId<HTMLElement>("privacy-detail-status"),
		]) {
			target.dataset.state = state;
			target.textContent = detail;
		}
		// The composer's strip says it in two words.
		const strip = byId<HTMLButtonElement>("strip-status");
		strip.dataset.state = state;
		byId<HTMLElement>("strip-status-text").textContent =
			state === "verified"
				? "Encrypted"
				: state === "checking"
					? "Checking hardware"
					: "Not verified";
		privacyFacts.replaceChildren();
		for (const [label, value] of connection?.facts ?? [])
			privacyFacts.append(make("dt", "", label), make("dd", "", value));
		byId<HTMLElement>("privacy-checked").textContent =
			connection?.checked ?? "";
		byId<HTMLElement>("privacy-limits").textContent =
			connection?.notChecked ?? "";
	}

	/**
	 * Verify the hardware and get a sender that encrypts to it. Until this
	 * succeeds nothing can be sent: there is no unencrypted fallback.
	 */
	async function connectSecure(): Promise<void> {
		secure = null;
		showPrivacy("checking", "Checking the hardware…");
		const library = (
			window as unknown as {
				ChatSecure?: { connect(): Promise<SecureConnection> };
			}
		).ChatSecure;
		if (!library) {
			showPrivacy("failed", "Not verified: the encryption code did not load.");
			return;
		}
		try {
			secure = await library.connect();
			showPrivacy("verified", "Encrypted · hardware verified", secure);
		} catch (error) {
			const reason = error instanceof Error ? error.message : "unknown error";
			showPrivacy("failed", `Not verified, so nothing will be sent. ${reason}`);
		}
	}

	// ─── Allowance ────────────────────────────────────────────────────────────

	function timeLeft(resetsAt: string): string {
		const minutes = Math.max(
			0,
			Math.ceil((Date.parse(resetsAt) - Date.now()) / 60_000),
		);
		const hours = Math.floor(minutes / 60);
		if (hours === 0) return `${minutes} min`;
		return minutes % 60 === 0 ? `${hours} h` : `${hours} h ${minutes % 60} min`;
	}

	function showAllowance(): void {
		if (!allowance) {
			meter.textContent = "";
			return;
		}
		if (allowance.resetsAt && Date.parse(allowance.resetsAt) <= Date.now()) {
			void refreshAllowance();
			return;
		}
		const left = `${allowance.remaining} of ${allowance.limit} prompts left today`;
		meter.textContent = allowance.resetsAt
			? `${left} · resets in ${timeLeft(allowance.resetsAt)}`
			: left;
		meter.dataset.empty = String(allowance.remaining === 0);
	}

	async function refreshAllowance(): Promise<boolean> {
		const response = await api("/chat/v1/allowance");
		if (!response.ok) return false;
		allowance = ((await response.json()) as { allowance: Allowance }).allowance;
		showAllowance();
		return true;
	}

	function noteAllowance(response: Response): void {
		const limit = Number(response.headers.get("X-Free-Prompts-Limit"));
		const remaining = Number(response.headers.get("X-Free-Prompts-Remaining"));
		if (!response.headers.has("X-Free-Prompts-Remaining")) return;
		allowance = {
			limit,
			remaining,
			used: limit - remaining,
			resetsAt: response.headers.get("X-Free-Prompts-Reset"),
		};
		showAllowance();
	}

	// ─── Rendering ────────────────────────────────────────────────────────────

	/** A link to a web page, or null for anything that is not one. */
	function webLink(raw: string): string | null {
		try {
			const url = new URL(raw);
			return url.protocol === "https:" || url.protocol === "http:"
				? url.toString()
				: null;
		} catch {
			return null;
		}
	}

	/** Prose in which [1], [2]… become links to the numbered sources. */
	function citedProse(text: string, sources: SearchResult[]): HTMLElement {
		const prose = make("div", "prose");
		text.split(/\[(\d{1,2})\]/).forEach((part, index) => {
			if (index % 2 === 0) {
				if (part) prose.append(document.createTextNode(part));
				return;
			}
			const source = sources[Number(part) - 1];
			const href = source ? webLink(source.url) : null;
			if (!source || !href) {
				prose.append(document.createTextNode(`[${part}]`));
				return;
			}
			const link = make("a", "cite", part);
			link.href = href;
			link.target = "_blank";
			link.rel = "noopener noreferrer";
			link.title = source.title;
			prose.append(link);
		});
		return prose;
	}

	/** Plain text with fenced code blocks; nothing is interpreted as HTML. */
	function renderText(
		target: HTMLElement,
		text: string,
		sources: SearchResult[] = [],
	): void {
		target.replaceChildren();
		text.split("```").forEach((part, index) => {
			if (index % 2 === 1) {
				const newline = part.indexOf("\n");
				const code = newline >= 0 ? part.slice(newline + 1) : part;
				target.append(make("pre", "code", code.replace(/\n$/, "")));
			} else if (part.trim()) {
				target.append(
					sources.length > 0
						? citedProse(part.trim(), sources)
						: make("div", "prose", part.trim()),
				);
			}
		});
	}

	// Where a search reply is while it works; null once it has finished.
	type SearchStage = "searching" | "reading" | "writing";
	let searchProgress: { reply: Message; stage: SearchStage } | null = null;
	const STAGES: SearchStage[] = ["searching", "reading", "writing"];

	/** The three steps of a search reply, from where it is now. */
	function searchSteps(message: Message) {
		const found = message.search?.results.length ?? 0;
		const at =
			searchProgress?.reply === message
				? STAGES.indexOf(searchProgress.stage)
				: STAGES.length;
		const status = (step: number) =>
			step < at ? "done" : step === at ? "running" : "pending";
		return [
			{
				label: at > 0 ? "Searched the web" : "Searching the web",
				status: status(0),
				detail: message.search?.query ?? "",
			},
			{
				label:
					at > 1
						? `Read ${found} ${found === 1 ? "source" : "sources"}`
						: "Reading the results",
				status: status(1),
				detail: "",
			},
			{
				label: at > 2 ? "Wrote the answer" : "Writing the answer",
				status: status(2),
				detail: "",
			},
		];
	}

	function renderSteps(message: Message): HTMLOListElement {
		const list = make("ol", "steps");
		for (const step of searchSteps(message)) {
			const item = make("li", "step");
			item.dataset.status = step.status;
			const mark = make("span", "step-icon");
			if (step.status === "done") mark.append(icon(ICONS.check));
			const text = make("div", "", step.label);
			if (step.detail) text.append(make("span", "step-detail", step.detail));
			item.append(mark, text);
			list.append(item);
		}
		return list;
	}

	/** A finished search, folded into one row that opens to its steps. */
	function renderToolCall(message: Message): HTMLElement {
		const wrap = make("div", "");
		const found = message.search?.results.length ?? 0;
		const row = make("button", "tool-call");
		row.type = "button";
		row.setAttribute("aria-expanded", "false");
		row.append(
			icon(ICONS.globe),
			make("strong", "", "Searched the web"),
			make("span", "tool-detail", message.search?.query ?? ""),
			make(
				"span",
				"tool-result",
				`${found} ${found === 1 ? "result" : "results"}`,
			),
		);
		const chevron = icon(ICONS.chevron);
		chevron.classList.add("chevron");
		row.append(chevron);
		const steps = renderSteps(message);
		steps.hidden = true;
		row.addEventListener("click", () => {
			steps.hidden = !steps.hidden;
			row.setAttribute("aria-expanded", String(!steps.hidden));
		});
		wrap.append(row, steps);
		return wrap;
	}

	function renderSources(results: SearchResult[]): HTMLElement {
		const box = make("div", "sources");
		results.forEach((result, index) => {
			const href = webLink(result.url);
			if (!href) return;
			const link = make("a", "source");
			link.href = href;
			link.target = "_blank";
			link.rel = "noopener noreferrer";
			link.title = result.title;
			link.append(
				make("span", "source-n", String(index + 1)),
				make("span", "source-title", result.title),
				make(
					"span",
					"source-host",
					new URL(href).hostname.replace(/^www\./, ""),
				),
			);
			box.append(link);
		});
		return box;
	}

	function renderThread(): void {
		thread.replaceChildren();
		if (!active || active.messages.length === 0) {
			const empty = make("div", "empty");
			empty.append(
				make("div", "empty-title", "Ask anything."),
				make("div", "empty-note", "This chat is saved in this browser only."),
			);
			thread.append(empty);
			return;
		}
		for (const message of active.messages) {
			const row = make("div", `msg msg-${message.role}`);
			row.append(
				make("div", "who", message.role === "user" ? "You" : assistantName),
			);
			const working = searchProgress?.reply === message;
			if (message.search)
				row.append(working ? renderSteps(message) : renderToolCall(message));
			const body = make("div", "body");
			const results = message.search?.results ?? [];
			if (message.content) renderText(body, message.content, results);
			else if (!working) body.append(make("span", "typing", "Thinking"));
			row.append(body);
			if (message.content && results.length > 0 && !working)
				row.append(renderSources(results));
			thread.append(row);
		}
		thread.scrollTop = thread.scrollHeight;
	}

	// ─── Sidebar ──────────────────────────────────────────────────────────────

	let renaming: Chat | null = null;
	let menu: { box: HTMLDivElement; owner: HTMLButtonElement } | null = null;

	function closeMenu(returnFocus = false): void {
		if (!menu) return;
		const { box, owner } = menu;
		menu = null;
		box.remove();
		owner.setAttribute("aria-expanded", "false");
		if (returnFocus && owner.isConnected) owner.focus();
	}

	// ─── Toasts ───────────────────────────────────────────────────────────────

	type ToastStatus = "loading" | "success" | "error";
	type ToastOptions = {
		status: ToastStatus;
		title: string;
		body?: string;
		action?: { label: string; run: () => void };
	};
	const toastBox = byId<HTMLDivElement>("toasts");

	/**
	 * Shows what an action did. A settled toast leaves after five seconds,
	 * unless the pointer is on it; one that is working stays until updated.
	 */
	function toast(first: ToastOptions) {
		const box = make("div", "toast");
		box.setAttribute("role", "status");
		let current = first;
		let timer = 0;
		let hovered = false;
		const dismiss = () => {
			clearTimeout(timer);
			box.remove();
		};
		const schedule = () => {
			clearTimeout(timer);
			if (current.status !== "loading" && !hovered)
				timer = window.setTimeout(dismiss, 5_000);
		};
		const draw = () => {
			box.dataset.status = current.status;
			const mark = make("span", "toast-icon");
			if (current.status === "success") mark.append(icon(ICONS.check));
			if (current.status === "error") mark.append(icon(ICONS.alert));
			const text = make("div", "toast-text");
			text.append(make("strong", "", current.title));
			if (current.body) text.append(make("span", "", current.body));
			box.replaceChildren(mark, text);
			const action = current.action;
			if (action) {
				const button = make("button", "toast-action", action.label);
				button.type = "button";
				button.addEventListener("click", () => {
					dismiss();
					action.run();
				});
				box.append(button);
			}
			const close = make("button", "toast-close");
			close.type = "button";
			close.setAttribute("aria-label", "Dismiss");
			close.append(icon(ICONS.close));
			close.addEventListener("click", dismiss);
			box.append(close);
		};
		box.addEventListener("pointerenter", () => {
			hovered = true;
			clearTimeout(timer);
		});
		box.addEventListener("pointerleave", () => {
			hovered = false;
			schedule();
		});
		box.addEventListener("keydown", (event) => {
			if (event.key === "Escape") dismiss();
		});
		draw();
		toastBox.append(box);
		while (toastBox.children.length > 3) toastBox.firstElementChild?.remove();
		schedule();
		return {
			update(next: ToastOptions) {
				current = next;
				draw();
				schedule();
			},
		};
	}

	/** Deletes at once and offers Undo, which puts the chat back where it was. */
	function deleteChat(chat: Chat): void {
		const position = chats.indexOf(chat);
		chats = chats.filter((other) => other !== chat);
		if (active === chat) active = null;
		saveChats();
		render();
		const owner = storeKey;
		toast({
			status: "success",
			title: "Chat deleted",
			body: chat.title,
			action: {
				label: "Undo",
				run: () => {
					if (storeKey !== owner || chats.includes(chat)) return;
					chats.splice(Math.min(position, chats.length), 0, chat);
					saveChats();
					render();
				},
			},
		});
	}

	function openMenu(chat: Chat, owner: HTMLButtonElement): void {
		closeMenu();
		const box = make("div", "chat-menu");
		box.setAttribute("role", "menu");
		box.setAttribute("aria-label", `Actions for ${chat.title}`);
		const item = (
			label: string,
			paths: string[],
			action: (button: HTMLButtonElement) => void,
			danger = false,
		): HTMLButtonElement => {
			const button = make(
				"button",
				danger ? "chat-menu-item danger" : "chat-menu-item",
			);
			button.type = "button";
			button.setAttribute("role", "menuitem");
			button.append(icon(paths), make("span", "", label));
			button.addEventListener("click", () => action(button));
			return button;
		};
		const remove = item(
			"Delete",
			ICONS.trash,
			() => {
				// Deleting is undone from the toast it leaves.
				closeMenu();
				deleteChat(chat);
			},
			true,
		);
		// A chat that is still answering cannot be deleted.
		remove.disabled = streaming !== null && chat === active;
		box.append(
			item("Rename", ICONS.rename, () => {
				closeMenu();
				renaming = chat;
				renameDraft = chat.title;
				renderChats();
			}),
			item(chat.pinned ? "Unpin" : "Pin", ICONS.pin, () => {
				closeMenu(true);
				chat.pinned = !chat.pinned;
				saveChats();
				renderChats();
			}),
			make("div", "chat-menu-sep"),
			remove,
		);
		box.addEventListener("keydown", (event) => {
			const items = [
				...box.querySelectorAll<HTMLButtonElement>(
					".chat-menu-item:not(:disabled)",
				),
			];
			const at = items.indexOf(document.activeElement as HTMLButtonElement);
			if (event.key === "ArrowDown" || event.key === "ArrowUp") {
				event.preventDefault();
				const step = event.key === "ArrowDown" ? 1 : -1;
				items[(at + step + items.length) % items.length]?.focus();
			} else if (event.key === "Escape") {
				event.preventDefault();
				event.stopPropagation();
				closeMenu(true);
			} else if (event.key === "Tab") {
				closeMenu();
			}
		});
		document.body.append(box);
		const anchor = owner.getBoundingClientRect();
		const below = anchor.bottom + 4;
		box.style.left = `${Math.max(8, Math.min(anchor.left, innerWidth - box.offsetWidth - 8))}px`;
		box.style.top = `${below + box.offsetHeight > innerHeight - 8 ? anchor.top - box.offsetHeight - 4 : below}px`;
		owner.setAttribute("aria-expanded", "true");
		menu = { box, owner };
		box.querySelector<HTMLButtonElement>(".chat-menu-item")?.focus();
	}

	// The name being typed survives a redraw of the list (a reply finishing).
	let renameDraft = "";
	let redrawing = false;

	function renameRow(chat: Chat): HTMLInputElement {
		const field = make("input", "chat-rename");
		field.value = renameDraft;
		field.maxLength = 120;
		field.setAttribute("aria-label", "Chat name");
		const finish = (save: boolean) => {
			if (renaming !== chat) return;
			renaming = null;
			const title = field.value.trim();
			if (save && title && title !== chat.title) {
				chat.title = title;
				saveChats();
			}
			renderChats();
		};
		field.addEventListener("input", () => {
			renameDraft = field.value;
		});
		field.addEventListener("keydown", (event) => {
			if (event.key === "Enter") finish(true);
			else if (event.key === "Escape") {
				event.stopPropagation();
				finish(false);
			}
		});
		field.addEventListener("blur", () => {
			if (!redrawing) finish(true);
		});
		return field;
	}

	function renderChats(): void {
		closeMenu();
		redrawing = true;
		chatList.replaceChildren();
		redrawing = false;
		const ordered = [
			...chats.filter((chat) => chat.pinned),
			...chats.filter((chat) => !chat.pinned),
		];
		for (const chat of ordered) {
			const row = make("div", "chat-row");
			row.dataset.active = String(chat === active);
			row.dataset.pinned = String(Boolean(chat.pinned));
			if (chat === renaming) {
				const field = renameRow(chat);
				row.append(field);
				chatList.append(row);
				field.focus();
				field.select();
				continue;
			}
			const open = make("button", "chat-open");
			open.type = "button";
			open.title = chat.title;
			open.append(
				icon(chat.pinned ? ICONS.pin : ICONS.chat),
				make("span", "", chat.title),
			);
			if (chat === active) open.setAttribute("aria-current", "true");
			open.addEventListener("click", () => {
				if (streaming) return;
				active = chat;
				render();
				closeDrawer();
			});
			const more = make("button", "chat-more");
			more.type = "button";
			more.setAttribute("aria-label", `More actions for ${chat.title}`);
			more.setAttribute("aria-haspopup", "menu");
			more.setAttribute("aria-expanded", "false");
			more.append(icon(ICONS.more));
			more.addEventListener("click", (event) => {
				event.stopPropagation();
				if (menu?.owner === more) closeMenu();
				else openMenu(chat, more);
			});
			row.append(open, more);
			chatList.append(row);
		}
	}

	// The sidebar's width and whether it is hidden are remembered in this
	// browser. On a phone it is a drawer that opens over the page instead.
	const SIDE_PREF = "private-chat.sidebar.v1";
	const SIDE_WIDTH_PREF = "private-chat.sidebar-width.v1";
	const SIDE_DEFAULT = 272;
	const SIDE_MIN = 220;
	const SIDE_MAX = 400;
	// Dragging the edge past half the minimum hides the sidebar; coming back
	// past a slightly larger width in the same drag shows it again, so a
	// pointer resting near the line cannot make it flicker.
	const COLLAPSE_BELOW = 110;
	const REOPEN_ABOVE = 130;
	const narrow = window.matchMedia("(max-width: 720px)");
	const scrim = byId<HTMLDivElement>("scrim");
	const side = byId<HTMLElement>("side");
	const edge = byId<HTMLDivElement>("side-resize");
	let sideHidden = false;
	let sideWidth = SIDE_DEFAULT;
	try {
		sideHidden = localStorage.getItem(SIDE_PREF) === "hidden";
		const saved = Number(localStorage.getItem(SIDE_WIDTH_PREF));
		if (saved >= SIDE_MIN && saved <= SIDE_MAX) sideWidth = saved;
	} catch {
		// Storage blocked: the sidebar starts open at its usual width.
	}

	type SideDrag = {
		start: number;
		from: number;
		live: number;
		hidden: boolean;
		wasHidden: boolean;
		wasWidth: number;
		moved: boolean;
		narrow: boolean;
		closing: boolean;
	};
	let drag: SideDrag | null = null;
	let animateTimer = 0;

	const sideMax = () =>
		Math.max(SIDE_MIN, Math.min(SIDE_MAX, innerWidth - 320));

	function applySide(): void {
		// A phone's drawer covers the page, so only the desktop width leaves
		// room for the chat; the stylesheet caps the drawer at 85% of the screen.
		const width = narrow.matches
			? sideWidth
			: drag
				? drag.live
				: Math.min(sideWidth, sideMax());
		app.style.setProperty("--side-w", `${width}px`);
		app.classList.toggle("side-collapsed", sideHidden && !narrow.matches);
		edge.setAttribute("aria-valuenow", String(Math.min(sideWidth, sideMax())));
		if (!narrow.matches) {
			app.classList.remove("side-open");
			scrim.hidden = true;
		}
	}

	function saveSide(): void {
		try {
			localStorage.setItem(SIDE_PREF, sideHidden ? "hidden" : "shown");
			localStorage.setItem(SIDE_WIDTH_PREF, String(sideWidth));
		} catch {
			// Storage blocked: the choice lasts for this visit.
		}
	}

	function closeDrawer(): void {
		if (!narrow.matches) return;
		app.classList.remove("side-open");
		scrim.hidden = true;
	}

	function setSide(open: boolean): void {
		closeMenu();
		if (narrow.matches) {
			app.classList.toggle("side-open", open);
			scrim.hidden = !open;
			byId<HTMLButtonElement>(open ? "new-chat" : "show-side").focus();
			return;
		}
		sideHidden = !open;
		applySide();
		saveSide();
		byId<HTMLButtonElement>(open ? "hide-side" : "show-side").focus();
	}

	/** Hiding or showing in the middle of a drag slides; resizing follows the pointer. */
	function animateSide(): void {
		app.classList.add("side-animating");
		clearTimeout(animateTimer);
		animateTimer = window.setTimeout(
			() => app.classList.remove("side-animating"),
			240,
		);
	}

	edge.addEventListener("pointerdown", (event) => {
		if (event.button !== 0) return;
		closeMenu();
		const shown = side.getBoundingClientRect().width;
		drag = {
			start: event.clientX,
			from: shown,
			live: Math.max(SIDE_MIN, Math.min(sideWidth, shown || sideWidth)),
			hidden: sideHidden,
			wasHidden: sideHidden,
			wasWidth: sideWidth,
			moved: false,
			narrow: narrow.matches,
			closing: false,
		};
		edge.setPointerCapture(event.pointerId);
		app.classList.add("is-resizing");
		event.preventDefault();
	});

	edge.addEventListener("pointermove", (event) => {
		if (!drag) return;
		const dx = event.clientX - drag.start;
		if (Math.abs(dx) > 2) drag.moved = true;
		if (drag.narrow) {
			// The drawer follows the finger to the left, and shuts on release
			// once it has gone far enough.
			const shift = Math.min(0, dx);
			side.style.transform = `translateX(${shift}px)`;
			drag.closing = shift < -Math.min(120, drag.from * 0.3);
			return;
		}
		const requested = drag.from + dx;
		drag.hidden = drag.hidden
			? requested <= REOPEN_ABOVE
			: requested < COLLAPSE_BELOW;
		if (!drag.hidden)
			drag.live = Math.max(SIDE_MIN, Math.min(sideMax(), requested));
		if (sideHidden !== drag.hidden) animateSide();
		sideHidden = drag.hidden;
		applySide();
	});

	function finishDrag(pointerId: number, cancelled = false): void {
		if (!drag) return;
		const done = drag;
		drag = null;
		app.classList.remove("is-resizing");
		if (edge.hasPointerCapture(pointerId))
			edge.releasePointerCapture(pointerId);
		if (done.narrow) {
			side.style.transform = "";
			if (!cancelled && done.closing) setSide(false);
			return;
		}
		if (cancelled || !done.moved) {
			sideHidden = done.wasHidden;
			sideWidth = done.wasWidth;
		} else {
			sideHidden = done.hidden;
			if (!done.hidden) sideWidth = done.live;
		}
		applySide();
		saveSide();
	}

	edge.addEventListener("pointerup", (event) => finishDrag(event.pointerId));
	edge.addEventListener("pointercancel", (event) =>
		finishDrag(event.pointerId, true),
	);
	edge.addEventListener("lostpointercapture", (event) =>
		finishDrag(event.pointerId),
	);
	// A drag never outlives the window losing focus, so the cursor cannot stick.
	window.addEventListener("blur", () => finishDrag(-1));
	edge.addEventListener("dblclick", () => {
		sideWidth = SIDE_DEFAULT;
		sideHidden = false;
		applySide();
		saveSide();
	});
	edge.addEventListener("keydown", (event) => {
		if (narrow.matches) return;
		if (event.key !== "ArrowLeft" && event.key !== "ArrowRight") return;
		event.preventDefault();
		const left = event.key === "ArrowLeft";
		if (left && !sideHidden && sideWidth <= SIDE_MIN) sideHidden = true;
		else if (!left && sideHidden) sideHidden = false;
		else if (!sideHidden)
			sideWidth = Math.max(
				SIDE_MIN,
				Math.min(sideMax(), sideWidth + (left ? -10 : 10)),
			);
		applySide();
		saveSide();
		if (sideHidden) byId<HTMLButtonElement>("show-side").focus();
	});

	applySide();
	// Animate only changes made after the page has drawn.
	requestAnimationFrame(() => app.classList.add("side-ready"));
	narrow.addEventListener("change", applySide);
	window.addEventListener("resize", () => {
		if (!drag) applySide();
	});
	byId<HTMLButtonElement>("hide-side").addEventListener("click", () =>
		setSide(false),
	);
	byId<HTMLButtonElement>("show-side").addEventListener("click", () =>
		setSide(true),
	);
	scrim.addEventListener("click", () => setSide(false));
	document.addEventListener("pointerdown", (event) => {
		if (menu && !menu.box.contains(event.target as Node)) {
			if (!menu.owner.contains(event.target as Node)) closeMenu();
		}
	});
	document.addEventListener("keydown", (event) => {
		if (event.key === "Escape" && !menu && app.classList.contains("side-open"))
			setSide(false);
		// Cmd/Ctrl+B hides or shows the sidebar, as in Research Chat.
		if (
			(event.metaKey || event.ctrlKey) &&
			!event.altKey &&
			event.key.toLowerCase() === "b"
		) {
			event.preventDefault();
			setSide(
				narrow.matches ? !app.classList.contains("side-open") : sideHidden,
			);
		}
	});
	window.addEventListener("resize", () => closeMenu());
	chatList.addEventListener("scroll", () => closeMenu());

	function render(): void {
		renderChats();
		renderThread();
		renderSuggestions();
		sendButton.dataset.state = streaming ? "stop" : "send";
		sendButton.setAttribute("aria-label", streaming ? "Stop" : "Send");
	}

	/** The message box grows with its text, up to its maximum height. */
	function fitPrompt(): void {
		promptBox.style.height = "auto";
		promptBox.style.height = `${promptBox.scrollHeight}px`;
	}
	promptBox.addEventListener("input", fitPrompt);

	// Starter prompts under a new chat. Choosing one fills the box; nothing is
	// sent, so no prompt is spent by accident.
	const SUGGESTIONS: { label: string; text: string; icon: string[] }[] = [
		{
			label: "Write a difficult email",
			text: "Help me write a difficult email. The situation: ",
			icon: [
				"M4 4h16a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2z",
				"m22 7-8.99 5.73a2 2 0 0 1-2.02 0L2 7",
			],
		},
		{
			label: "Explain it simply",
			text: "Explain this to me like I am new to it: ",
			icon: [
				"M15 14c.2-1 .7-1.7 1.5-2.5 1-.9 1.5-2.2 1.5-3.5A6 6 0 0 0 6 8c0 1 .2 2.2 1.5 3.5.7.7 1.3 1.5 1.5 2.5",
				"M9 18h6",
				"M10 22h4",
			],
		},
		{
			label: "Plan my week",
			text: "Help me plan my week. What I need to get done: ",
			icon: [
				"M5 4h14a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2z",
				"M8 2v4",
				"M16 2v4",
				"M3 10h18",
			],
		},
		{
			label: "Summarize a text",
			text: "Summarize this in a few points:\n\n",
			icon: [
				"M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z",
				"M14 2v4a2 2 0 0 0 2 2h4",
				"M16 13H8",
				"M16 17H8",
			],
		},
		{
			label: "Think through a decision",
			text: "Help me think through a decision. The options are: ",
			icon: [
				"M7.9 20A9 9 0 1 0 4 16.1L2 22Z",
				"M9.09 9a3 3 0 0 1 5.83 1c0 2-3 3-3 3",
				"M12 17h.01",
			],
		},
		{
			label: "Review my code",
			text: "Review this code and point out problems:\n\n",
			icon: ["m16 18 6-6-6-6", "m8 6-6 6 6 6"],
		},
		{
			label: "Translate something",
			text: "Translate this into English, keeping the tone: ",
			icon: [
				"m5 8 6 6",
				"m4 14 6-6 2-3",
				"M2 5h12",
				"M7 2h1",
				"m22 22-5-10-5 10",
				"M14 18h6",
			],
		},
		{
			label: "Prepare for a conversation",
			text: "Help me prepare for a conversation with ",
			icon: [
				"M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2",
				"M5 7a4 4 0 1 0 8 0a4 4 0 1 0-8 0",
				"M22 21v-2a4 4 0 0 0-3-3.87",
				"M16 3.13a4 4 0 0 1 0 7.75",
			],
		},
	];
	const suggestionBox = byId<HTMLDivElement>("suggestions");
	let allSuggestions = false;

	function renderSuggestions(): void {
		suggestionBox.replaceChildren();
		if (streaming || (active && active.messages.length > 0)) return;
		const shown = allSuggestions ? SUGGESTIONS : SUGGESTIONS.slice(0, 3);
		for (const suggestion of shown) {
			const chip = make("button", "chip");
			chip.type = "button";
			chip.append(icon(suggestion.icon), make("span", "", suggestion.label));
			chip.addEventListener("click", () => {
				promptBox.value = suggestion.text;
				fitPrompt();
				promptBox.focus();
				promptBox.setSelectionRange(
					promptBox.value.length,
					promptBox.value.length,
				);
			});
			suggestionBox.append(chip);
		}
		if (!allSuggestions) {
			const more = make("button", "chip chip-more");
			more.type = "button";
			more.setAttribute("aria-label", "More suggestions");
			more.title = "More suggestions";
			more.append(icon(ICONS.more));
			more.addEventListener("click", () => {
				allSuggestions = true;
				renderSuggestions();
				(suggestionBox.children[3] as HTMLElement | undefined)?.focus();
			});
			suggestionBox.append(more);
		}
	}

	function show(view: "auth" | "chat" | "plans"): void {
		authView.hidden = view !== "auth";
		chatView.hidden = view !== "chat";
		plansView.hidden = view !== "plans";
		app.dataset.state = view;
		if (view === "chat") promptBox.focus();
	}

	// ─── Sending ──────────────────────────────────────────────────────────────

	async function readReply(response: Response, reply: Message): Promise<void> {
		if (!response.headers.get("content-type")?.includes("event-stream")) {
			const body = (await response.json()) as {
				choices?: { message?: { content?: string } }[];
			};
			reply.content = body.choices?.[0]?.message?.content ?? "";
			return;
		}
		const reader = response.body?.getReader();
		if (!reader) return;
		const decoder = new TextDecoder();
		let pending = "";
		for (;;) {
			const { done, value } = await reader.read();
			if (done) break;
			pending += decoder.decode(value, { stream: true });
			const lines = pending.split("\n");
			pending = lines.pop() ?? "";
			for (const line of lines) {
				if (!line.startsWith("data:")) continue;
				const data = line.slice(5).trim();
				if (!data || data === "[DONE]") continue;
				try {
					const chunk = JSON.parse(data) as {
						choices?: { delta?: { content?: string } }[];
					};
					reply.content += chunk.choices?.[0]?.delta?.content ?? "";
				} catch {
					// A partial or non-JSON line: skip it.
				}
			}
			renderThread();
		}
	}

	async function send(text: string): Promise<void> {
		notice.textContent = "";
		if (!active) {
			active = {
				id: crypto.randomUUID(),
				title: text.length > 48 ? `${text.slice(0, 48)}…` : text,
				updatedAt: Date.now(),
				messages: [],
			};
			chats.unshift(active);
		}
		const chat = active;
		const searching = searchOn && searchAvailable;
		const reply: Message = searching
			? { role: "assistant", content: "", search: { query: text, results: [] } }
			: { role: "assistant", content: "" };
		chat.messages.push({ role: "user", content: text }, reply);
		streaming = new AbortController();
		searchProgress = searching ? { reply, stage: "searching" } : null;
		render();
		let failure = "";
		try {
			let searchNote: string | null = null;
			if (reply.search) {
				const found = await api(
					"/chat/search",
					{ query: text },
					streaming.signal,
				);
				if (!found.ok)
					throw new Error(
						await errorText(found, "The web search did not work."),
					);
				reply.search.results = (
					(await found.json()) as { results: SearchResult[] }
				).results;
				searchProgress = { reply, stage: "reading" };
				render();
				searchNote = searchPrompt(reply.search.results);
				searchProgress = { reply, stage: "writing" };
				render();
			}
			// Custom instructions lead every request, then any search results,
			// then the conversation as roles and text only.
			const messages = [
				...(instructions ? [{ role: "system", content: instructions }] : []),
				...(searchNote ? [{ role: "system", content: searchNote }] : []),
				...chat.messages
					.slice(0, -1)
					.map(({ role, content }) => ({ role, content })),
			];
			if (encrypted && !secure) await connectSecure();
			if (encrypted && !secure)
				throw new Error(
					"The hardware could not be verified. Nothing was sent.",
				);
			const response = secure
				? await secure.fetch("chat/completions", {
						method: "POST",
						headers: {
							"content-type": "application/json",
							accept: "text/event-stream",
						},
						body: JSON.stringify({ model, messages, stream: true }),
						signal: streaming.signal,
					})
				: await api(
						"/chat/v1/chat/completions",
						{ messages, stream: true },
						streaming.signal,
					);
			noteAllowance(response);
			if (response.ok) await readReply(response, reply);
			else if (response.status === 401) show("auth");
			else if (response.status === 429)
				failure = allowance?.resetsAt
					? `Today's prompts are used up. They reset in ${timeLeft(allowance.resetsAt)}, or see Plans for more.`
					: "Today's prompts are used up. See Plans for more.";
			else if (response.status === 413)
				failure = "This chat is too long to send. Start a new chat.";
			else failure = await errorText(response, "The model could not answer.");
		} catch (error) {
			if (encrypted && !streaming.signal.aborted) secure = null;
			if (!streaming.signal.aborted)
				failure =
					(encrypted || reply.search) && error instanceof Error
						? error.message
						: "The connection was lost. Try again.";
		}
		streaming = null;
		searchProgress = null;
		if (!reply.content) {
			// Nothing came back: take the unanswered turn out and hand the text back.
			chat.messages.splice(-2, 2);
			if (failure || !promptBox.value) promptBox.value = text;
			fitPrompt();
			if (chat.messages.length === 0) {
				chats = chats.filter((other) => other !== chat);
				active = null;
			}
		}
		chat.updatedAt = Date.now();
		notice.textContent = failure;
		saveChats();
		render();
		void refreshAllowance();
	}

	/** Tells the model to answer from the results and cite them by number. */
	function searchPrompt(results: SearchResult[]): string {
		if (results.length === 0)
			return "A web search for the user's last message found nothing. Say so, then answer from what you know and say that it does not come from the search.";
		const list = results
			.map(
				(result, index) =>
					`[${index + 1}] ${result.title}\n${result.url}\n${result.snippet}`,
			)
			.join("\n\n");
		return `Answer the user's last message using these web search results. Cite them inline by number, like [1] or [2][3], right after the facts they support. If they do not answer the question, say so.\n\n${list}`;
	}

	// Search mode: the next messages are answered from a web search.
	const searchAvailable = app.dataset.search === "true";
	const searchChip = byId<HTMLButtonElement>("search-mode");
	let searchOn = false;
	searchChip.hidden = !searchAvailable;

	function setSearch(on: boolean): void {
		searchOn = on && searchAvailable;
		searchChip.setAttribute("aria-pressed", String(searchOn));
		byId<HTMLElement>("strip-mode").hidden = !searchOn;
		const card = promptBox.closest<HTMLElement>(".composer-card");
		if (card) card.dataset.mode = searchOn ? "search" : "chat";
		promptBox.placeholder = searchOn ? "Look something up…" : "Ask anything…";
	}
	searchChip.addEventListener("click", () => {
		setSearch(!searchOn);
		promptBox.focus();
	});

	byId<HTMLFormElement>("composer").addEventListener("submit", (event) => {
		event.preventDefault();
		if (streaming) {
			streaming.abort();
			return;
		}
		const text = promptBox.value.trim();
		if (!text) return;
		promptBox.value = "";
		fitPrompt();
		void send(text);
	});

	promptBox.addEventListener("keydown", (event) => {
		// "/" in an empty box turns search mode on or off.
		if (event.key === "/" && searchAvailable && promptBox.value === "") {
			event.preventDefault();
			setSearch(!searchOn);
			return;
		}
		if (event.key !== "Enter" || event.isComposing) return;
		// Settings → General decides whether Enter alone sends.
		const sends = enterSends ? !event.shiftKey : event.metaKey || event.ctrlKey;
		if (!sends) return;
		event.preventDefault();
		byId<HTMLFormElement>("composer").requestSubmit();
	});

	byId<HTMLButtonElement>("new-chat").addEventListener("click", () => {
		if (streaming) return;
		active = null;
		notice.textContent = "";
		render();
		closeDrawer();
		promptBox.focus();
	});

	clearButton.addEventListener("click", () => {
		if (clearButton.dataset.armed !== "true") {
			clearButton.dataset.armed = "true";
			clearButton.textContent = "Click again to delete";
			return;
		}
		const removed = chats;
		const owner = storeKey;
		chats = [];
		active = null;
		saveChats();
		clearButton.dataset.armed = "false";
		clearButton.textContent = "Delete all";
		render();
		toast({
			status: "success",
			title: `${removed.length} ${removed.length === 1 ? "chat" : "chats"} deleted`,
			body: "From this browser",
			action: {
				label: "Undo",
				run: () => {
					if (storeKey !== owner) return;
					chats = [...removed, ...chats];
					saveChats();
					render();
				},
			},
		});
	});

	// ─── Account ──────────────────────────────────────────────────────────────

	async function enter(): Promise<void> {
		const response = await api("/chat/session");
		const session = response.ok
			? ((await response.json()) as { signedIn: boolean; email?: string })
			: { signedIn: false };
		if (!session.signedIn) {
			show("auth");
			return;
		}
		byId<HTMLSpanElement>("account").textContent = session.email ?? "Signed in";
		accountKey = (session.email ?? "account").toLowerCase();
		storeKey = `${STORE}:${accountKey}`;
		for (const avatar of document.querySelectorAll<HTMLElement>(
			"[data-avatar]",
		))
			avatar.textContent = (session.email ?? "?").charAt(0);
		byId<HTMLElement>("settings-email").textContent =
			session.email ?? "No email on this account";
		loadInstructions();
		void offerPasskey();
		chats = loadChats();
		active = null;
		await Promise.all([refreshAllowance(), loadPlans()]);
		render();
		show("chat");
		if (encrypted) void connectSecure();
	}

	async function signIn(apiKey: string): Promise<boolean> {
		const response = await api("/chat/session", { apiKey });
		if (response.ok) return true;
		authError.textContent = await errorText(response, "That key did not work.");
		return false;
	}

	byId<HTMLFormElement>("email-form").addEventListener(
		"submit",
		async (event) => {
			event.preventDefault();
			authError.textContent = "";
			const email = byId<HTMLInputElement>("email").value.trim();
			const captcha = document.querySelector<HTMLInputElement>(
				'[name="cf-turnstile-response"]',
			);
			const response = await api("/chat/login", {
				email,
				captchaToken: captcha?.value || undefined,
			});
			// A check token works once.
			(
				window as unknown as { turnstile?: { reset(): void } }
			).turnstile?.reset();
			if (!response.ok) {
				authError.textContent = await errorText(
					response,
					"The link could not be sent.",
				);
				return;
			}
			const sent = (await response.json()) as {
				message?: string;
				devLink?: string;
			};
			byId<HTMLElement>("link-sent-text").textContent =
				sent.message ?? "A sign-in link is on its way.";
			const devLink = byId<HTMLAnchorElement>("dev-link");
			devLink.hidden = !sent.devLink;
			if (sent.devLink) devLink.href = sent.devLink;
			byId<HTMLElement>("auth-forms").hidden = true;
			byId<HTMLElement>("link-sent").hidden = false;
		},
	);

	byId<HTMLButtonElement>("link-again").addEventListener("click", () => {
		byId<HTMLElement>("link-sent").hidden = true;
		byId<HTMLElement>("auth-forms").hidden = false;
	});

	/** A sign-in link puts its token after "#", which never reaches a server. */
	async function redeemLink(): Promise<void> {
		const token = new URLSearchParams(location.hash.slice(1)).get("login");
		if (!token) return;
		history.replaceState(null, "", location.pathname + location.search);
		const response = await api("/chat/login/verify", { token });
		if (!response.ok)
			authError.textContent = await errorText(
				response,
				"This sign-in link did not work.",
			);
	}

	byId<HTMLFormElement>("key-form").addEventListener(
		"submit",
		async (event) => {
			event.preventDefault();
			authError.textContent = "";
			const field = byId<HTMLInputElement>("key");
			if (await signIn(field.value.trim())) {
				field.value = "";
				await enter();
			}
		},
	);

	byId<HTMLButtonElement>("sign-out").addEventListener("click", async () => {
		streaming?.abort();
		await api("/chat/session/logout", {});
		if (settings.open) settings.close();
		toastBox.replaceChildren();
		passkeyOffer.hidden = true;
		allowance = null;
		storeKey = "";
		accountKey = "";
		loadInstructions();
		chats = [];
		active = null;
		render();
		showAllowance();
		show("auth");
	});

	// ─── Plans ────────────────────────────────────────────────────────────────

	type Plan = {
		id: string;
		name: string;
		monthlyPrice: number;
		promptsPerDay: number;
	};
	type PlanList = {
		current: string;
		devMode: boolean;
		canManage: boolean;
		plans: Plan[];
	};
	const planGrid = byId<HTMLDivElement>("plan-grid");
	const plansError = byId<HTMLDivElement>("plans-error");

	async function goTo(path: string, body: unknown): Promise<void> {
		plansError.textContent = "";
		const response = await api(path, body);
		const result = (await response.json().catch(() => ({}))) as {
			url?: string;
			applied?: boolean;
			error?: unknown;
		};
		if (!response.ok) {
			plansError.textContent =
				typeof result.error === "string" ? result.error : "That did not work.";
			return;
		}
		if (result.url) {
			// Stripe's own page; it sends the browser back here afterwards.
			location.assign(result.url);
			return;
		}
		if (result.applied) {
			await Promise.all([loadPlans(), refreshAllowance()]);
			show("chat");
		}
	}

	function renderPlans(list: PlanList): void {
		const current = list.plans.find((plan) => plan.id === list.current);
		byId<HTMLSpanElement>("plan-name").textContent = current
			? `${current.name} plan`
			: "";
		byId<HTMLElement>("settings-plan").textContent = current
			? `${current.name} plan · ${current.promptsPerDay} prompts a day`
			: "";
		planGrid.replaceChildren();
		const subscribed = list.current !== "free";
		// The composer's strip: on the free plan, the most a plan offers.
		const best = [...list.plans].sort(
			(a, b) => b.promptsPerDay - a.promptsPerDay,
		)[0];
		const upsell = !subscribed && best !== undefined && best.id !== "free";
		byId<HTMLButtonElement>("strip-upsell").hidden = !upsell;
		byId<HTMLElement>("strip-upsell-text").textContent = upsell
			? `Get ${best.promptsPerDay} prompts a day with ${best.name}`
			: "";
		byId<HTMLElement>("strip-plan").textContent =
			!upsell && current ? `${current.name} plan` : "";
		for (const plan of list.plans) {
			const card = make("div", "plan-card");
			card.dataset.current = String(plan.id === list.current);
			card.append(
				make("div", "plan-title", plan.name),
				make("div", "plan-price", `$${plan.monthlyPrice} / month`),
				make("div", "plan-detail", `${plan.promptsPerDay} prompts a day`),
			);
			const button = make("button", "btn btn-block");
			button.type = "button";
			if (plan.id === list.current) {
				button.textContent = "Your plan";
				button.disabled = true;
			} else if (subscribed && !list.devMode) {
				// Changing or cancelling a subscription happens on Stripe's page.
				button.textContent = "Change in Manage subscription";
				button.disabled = true;
			} else if (plan.id === "free" && !list.devMode) {
				button.textContent = "Included";
				button.disabled = true;
			} else {
				button.textContent = `Choose ${plan.name}`;
				if (plan.monthlyPrice > 0) button.classList.add("btn-primary");
				button.addEventListener("click", () => {
					button.disabled = true;
					void goTo("/chat/billing/checkout", { plan: plan.id }).finally(() => {
						button.disabled = false;
					});
				});
			}
			card.append(button);
			planGrid.append(card);
		}
		if (list.canManage) {
			const manage = make("button", "btn", "Manage subscription");
			manage.type = "button";
			manage.addEventListener("click", () => {
				void goTo("/chat/billing/portal", {});
			});
			planGrid.append(manage);
		}
		byId<HTMLParagraphElement>("plans-note").textContent = list.devMode
			? "Development mode: choosing a plan switches it at once, with no payment."
			: "Payment is handled by Stripe. Your chats are not linked to your payment and stay encrypted.";
	}

	async function loadPlans(): Promise<void> {
		const response = await api("/chat/billing/plans");
		if (response.ok) renderPlans((await response.json()) as PlanList);
	}

	function openPlans(): void {
		if (streaming) return;
		plansError.textContent = "";
		void loadPlans();
		show("plans");
	}
	byId<HTMLButtonElement>("open-plans").addEventListener("click", openPlans);
	byId<HTMLButtonElement>("close-plans").addEventListener("click", () => {
		show("chat");
	});

	// Back from Stripe's payment page.
	const billing = new URLSearchParams(location.search).get("billing");
	if (billing) {
		notice.textContent =
			billing === "success"
				? "Payment received. Your plan updates within a minute."
				: "Payment cancelled. Nothing was charged.";
		history.replaceState(null, "", location.pathname);
	}

	// ─── Settings ─────────────────────────────────────────────────────────────

	const settings = byId<HTMLDialogElement>("settings");
	const settingsTabs = [
		...settings.querySelectorAll<HTMLButtonElement>(".settings-tab"),
	];
	const settingsPanels = [
		...settings.querySelectorAll<HTMLElement>(".settings-panel"),
	];
	let settingsSection = "account";

	function showSection(section: string): void {
		settingsSection = section;
		for (const tab of settingsTabs) {
			if (tab.dataset.section === section)
				tab.setAttribute("aria-current", "page");
			else tab.removeAttribute("aria-current");
		}
		for (const panel of settingsPanels)
			panel.hidden = panel.dataset.panel !== section;
		const tab = settingsTabs.find((each) => each.dataset.section === section);
		byId<HTMLElement>("settings-section-title").textContent =
			tab?.querySelector("span:last-child")?.textContent ?? "";
		if (section === "account") void refreshPasskeys();
	}

	function openSettings(section = settingsSection): void {
		closeMenu();
		closeDrawer();
		showSection(section);
		if (!settings.open) settings.showModal();
	}
	byId<HTMLButtonElement>("open-settings").addEventListener("click", () =>
		openSettings(),
	);
	byId<HTMLButtonElement>("strip-status").addEventListener("click", () =>
		openSettings("safeguards"),
	);
	byId<HTMLButtonElement>("strip-upsell").addEventListener("click", openPlans);
	byId<HTMLButtonElement>("close-settings").addEventListener("click", () =>
		settings.close(),
	);
	// A click on the dimmed backdrop lands on the dialog itself.
	settings.addEventListener("click", (event) => {
		if (event.target === settings) settings.close();
	});
	for (const tab of settingsTabs)
		tab.addEventListener("click", () =>
			showSection(tab.dataset.section ?? "account"),
		);
	byId<HTMLButtonElement>("settings-plans").addEventListener("click", () => {
		settings.close();
		openPlans();
	});

	// Theme and Enter are this browser's preferences, for every account.
	const THEME_PREF = "private-chat.theme.v1";
	const ENTER_PREF = "private-chat.enter-sends.v1";
	const INSTRUCTIONS_PREF = "private-chat.instructions.v1";
	const OFFER_PREF = "private-chat.passkey-offer.v1";
	const readPref = (key: string): string | null => {
		try {
			return localStorage.getItem(key);
		} catch {
			return null;
		}
	};
	const writePref = (key: string, value: string | null): void => {
		try {
			if (value === null) localStorage.removeItem(key);
			else localStorage.setItem(key, value);
		} catch {
			// Storage blocked: the choice lasts for this visit.
		}
	};

	function applyTheme(theme: string): void {
		if (theme === "light" || theme === "dark")
			document.documentElement.dataset.theme = theme;
		else delete document.documentElement.dataset.theme;
	}
	const savedTheme = readPref(THEME_PREF) ?? "system";
	applyTheme(savedTheme);
	for (const input of settings.querySelectorAll<HTMLInputElement>(
		'input[name="theme"]',
	)) {
		input.checked = input.value === savedTheme;
		input.addEventListener("change", () => {
			if (!input.checked) return;
			applyTheme(input.value);
			writePref(THEME_PREF, input.value === "system" ? null : input.value);
		});
	}

	let enterSends = readPref(ENTER_PREF) !== "off";
	const enterBox = byId<HTMLInputElement>("enter-sends");
	enterBox.checked = enterSends;
	enterBox.addEventListener("change", () => {
		enterSends = enterBox.checked;
		writePref(ENTER_PREF, enterSends ? null : "off");
	});

	// Custom instructions belong to the account, in this browser only.
	const instructionsBox = byId<HTMLTextAreaElement>("instructions");
	const instructionsStatus = byId<HTMLElement>("instructions-status");
	let instructions = "";

	function countInstructions(): void {
		byId<HTMLElement>("instructions-count").textContent =
			`${instructionsBox.value.length} / ${instructionsBox.maxLength}`;
	}

	function loadInstructions(): void {
		instructions = accountKey
			? (readPref(`${INSTRUCTIONS_PREF}:${accountKey}`) ?? "")
			: "";
		instructionsBox.value = instructions;
		instructionsStatus.textContent = "";
		countInstructions();
	}

	instructionsBox.addEventListener("input", () => {
		countInstructions();
		instructionsStatus.textContent = "";
	});
	byId<HTMLButtonElement>("save-instructions").addEventListener("click", () => {
		if (!accountKey) return;
		instructions = instructionsBox.value.trim();
		instructionsBox.value = instructions;
		countInstructions();
		writePref(`${INSTRUCTIONS_PREF}:${accountKey}`, instructions || null);
		instructionsStatus.textContent = instructions
			? "Saved. Your next message includes them."
			: "Cleared.";
	});

	byId<HTMLButtonElement>("export-chats").addEventListener("click", () => {
		const file = new Blob(
			[
				JSON.stringify(
					{ exportedAt: new Date().toISOString(), chats },
					null,
					2,
				),
			],
			{ type: "application/json" },
		);
		const link = document.createElement("a");
		link.href = URL.createObjectURL(file);
		link.download = `chats-${new Date().toISOString().slice(0, 10)}.json`;
		link.click();
		setTimeout(() => URL.revokeObjectURL(link.href), 1_000);
		toast({
			status: "success",
			title: "Chats downloaded",
			body: link.download,
		});
	});

	// ─── Passkeys ─────────────────────────────────────────────────────────────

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
	> & { challenge: string; allowCredentials?: DescriptorJSON[] };
	type PasskeyInfo = {
		id: string;
		createdAt: number;
		lastUsedAt: number | null;
		synced: boolean;
	};

	// Passkeys are tied to the server's host name; elsewhere (a raw IP address
	// in development) the browser would refuse them, so they are not offered.
	const passkeyHost = app.dataset.passkeyHost ?? "";
	const passkeysWork =
		typeof window.PublicKeyCredential === "function" &&
		passkeyHost !== "" &&
		location.hostname === passkeyHost;
	const passkeyOffer = byId<HTMLElement>("passkey-offer");
	const passkeyError = byId<HTMLElement>("passkey-error");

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

	/** What the browser's refusal means, in words. */
	function passkeyRefusal(error: unknown): string {
		const name = error instanceof DOMException ? error.name : "";
		if (name === "NotAllowedError")
			return "The passkey request was cancelled or timed out.";
		if (name === "InvalidStateError")
			return "Your password manager already has a passkey for this account.";
		return "This browser could not use a passkey.";
	}

	/** Creates a passkey for the signed-in account; returns why it failed. */
	async function createPasskey(): Promise<string | null> {
		const start = await api("/chat/passkeys/options", {});
		if (!start.ok)
			return errorText(start, "Passkeys are not available right now.");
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
			return passkeyRefusal(error);
		}
		const attestation = credential.response as AuthenticatorAttestationResponse;
		const finish = await api("/chat/passkeys/verify", {
			response: {
				id: credential.id,
				rawId: toBase64url(credential.rawId),
				type: credential.type,
				authenticatorAttachment:
					credential.authenticatorAttachment ?? undefined,
				clientExtensionResults: credential.getClientExtensionResults(),
				response: {
					clientDataJSON: toBase64url(attestation.clientDataJSON),
					attestationObject: toBase64url(attestation.attestationObject),
					transports: attestation.getTransports?.() ?? [],
				},
			},
		});
		if (!finish.ok) return errorText(finish, "The passkey could not be added.");
		return null;
	}

	const shortDate = (ms: number) =>
		new Date(ms).toLocaleDateString(undefined, {
			year: "numeric",
			month: "short",
			day: "numeric",
		});

	async function refreshPasskeys(): Promise<void> {
		const list = byId<HTMLUListElement>("passkey-list");
		byId<HTMLElement>("passkey-unsupported").hidden = passkeysWork;
		byId<HTMLButtonElement>("add-passkey").hidden = !passkeysWork;
		const response = await api("/chat/passkeys");
		if (!response.ok) return;
		const { passkeys } = (await response.json()) as { passkeys: PasskeyInfo[] };
		list.replaceChildren();
		for (const passkey of passkeys) {
			const item = make("li", "passkey-item");
			const text = make("div", "");
			text.append(
				make(
					"div",
					"",
					passkey.synced ? "Synced passkey" : "Passkey on one device",
				),
				make(
					"div",
					"fine",
					`Added ${shortDate(passkey.createdAt)} · ${
						passkey.lastUsedAt
							? `last used ${shortDate(passkey.lastUsedAt)}`
							: "not used yet"
					}`,
				),
			);
			const remove = make("button", "btn btn-danger", "Remove");
			remove.type = "button";
			remove.addEventListener("click", async () => {
				if (remove.dataset.armed !== "true") {
					remove.dataset.armed = "true";
					remove.textContent = "Click again to remove";
					return;
				}
				remove.disabled = true;
				const gone = await api(
					`/chat/passkeys/${encodeURIComponent(passkey.id)}`,
					undefined,
					undefined,
					"DELETE",
				);
				if (!gone.ok) {
					passkeyError.textContent = await errorText(
						gone,
						"The passkey could not be removed.",
					);
					remove.disabled = false;
					return;
				}
				// Where the browser supports it, tell the password manager the
				// passkey no longer works here, so it can stop offering it.
				const signal = (
					window.PublicKeyCredential as unknown as {
						signalUnknownCredential?: (options: {
							rpId: string;
							credentialId: string;
						}) => Promise<void>;
					}
				).signalUnknownCredential;
				void signal
					?.call(window.PublicKeyCredential, {
						rpId: passkeyHost,
						credentialId: passkey.id,
					})
					.catch(() => undefined);
				toast({
					status: "success",
					title: "Passkey removed",
					body: "Delete it from your password manager too.",
				});
				void refreshPasskeys();
			});
			item.append(text, remove);
			list.append(item);
		}
	}

	/** Saves a passkey, telling the person how it went in a toast. */
	async function savePasskey(button: HTMLButtonElement): Promise<void> {
		passkeyError.textContent = "";
		button.disabled = true;
		const progress = toast({
			status: "loading",
			title: "Saving passkey",
			body: "Follow your password manager's prompt",
		});
		const failure = await createPasskey();
		button.disabled = false;
		if (failure) {
			progress.update({
				status: "error",
				title: "Passkey not saved",
				body: failure,
				action: { label: "Retry", run: () => void savePasskey(button) },
			});
			return;
		}
		progress.update({
			status: "success",
			title: "Passkey saved",
			body: "Next time, choose Sign in with a passkey",
		});
		passkeyOffer.hidden = true;
		void refreshPasskeys();
	}

	byId<HTMLButtonElement>("add-passkey").addEventListener("click", () => {
		void savePasskey(byId<HTMLButtonElement>("add-passkey"));
	});

	/**
	 * After sign-in, offer a passkey to an account that has none. Nothing is
	 * created unless the person chooses to; "Not now" is remembered.
	 */
	async function offerPasskey(): Promise<void> {
		passkeyOffer.hidden = true;
		if (!passkeysWork || readPref(`${OFFER_PREF}:${accountKey}`) === "declined")
			return;
		const response = await api("/chat/passkeys");
		if (!response.ok) return;
		const { passkeys } = (await response.json()) as { passkeys: PasskeyInfo[] };
		passkeyOffer.hidden = passkeys.length > 0;
	}

	byId<HTMLButtonElement>("offer-accept").addEventListener("click", () => {
		void savePasskey(byId<HTMLButtonElement>("offer-accept"));
	});
	byId<HTMLButtonElement>("offer-dismiss").addEventListener("click", () => {
		writePref(`${OFFER_PREF}:${accountKey}`, "declined");
		passkeyOffer.hidden = true;
	});

	byId<HTMLElement>("passkey-signin").hidden = !passkeysWork;
	byId<HTMLButtonElement>("passkey-login").addEventListener(
		"click",
		async () => {
			const button = byId<HTMLButtonElement>("passkey-login");
			authError.textContent = "";
			button.disabled = true;
			try {
				const start = await api("/chat/passkey-login/options", {});
				if (!start.ok) {
					authError.textContent = await errorText(
						start,
						"Passkey sign-in is not available right now.",
					);
					return;
				}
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
					authError.textContent = passkeyRefusal(error);
					return;
				}
				const assertion = credential.response as AuthenticatorAssertionResponse;
				const finish = await api("/chat/passkey-login/verify", {
					response: {
						id: credential.id,
						rawId: toBase64url(credential.rawId),
						type: credential.type,
						authenticatorAttachment:
							credential.authenticatorAttachment ?? undefined,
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
				if (!finish.ok) {
					authError.textContent = await errorText(
						finish,
						"That passkey did not work.",
					);
					return;
				}
				await enter();
			} finally {
				button.disabled = false;
			}
		},
	);

	setInterval(showAllowance, 30_000);
	void redeemLink().then(enter);
	// A link opened while this page is already showing changes only the "#".
	window.addEventListener("hashchange", () => {
		if (location.hash.startsWith("#login=")) void redeemLink().then(enter);
	});
}
