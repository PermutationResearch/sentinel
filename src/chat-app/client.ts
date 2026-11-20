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
	type Message = { role: "user" | "assistant"; content: string };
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
	): Promise<Response> {
		return fetch(path, {
			method: body === undefined ? "GET" : "POST",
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
		privacyStatus.dataset.state = state;
		privacyStatus.textContent = detail;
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

	/** Plain text with fenced code blocks; nothing is interpreted as HTML. */
	function renderText(target: HTMLElement, text: string): void {
		target.replaceChildren();
		text.split("```").forEach((part, index) => {
			if (index % 2 === 1) {
				const newline = part.indexOf("\n");
				const code = newline >= 0 ? part.slice(newline + 1) : part;
				target.append(make("pre", "code", code.replace(/\n$/, "")));
			} else if (part.trim()) {
				target.append(make("div", "prose", part.trim()));
			}
		});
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
			const body = make("div", "body");
			if (message.content) renderText(body, message.content);
			else body.append(make("span", "typing", "Thinking"));
			row.append(body);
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

	function deleteChat(chat: Chat): void {
		chats = chats.filter((other) => other !== chat);
		if (active === chat) active = null;
		saveChats();
		render();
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
			(button) => {
				// Chats live only in this browser, so deleting asks twice.
				if (button.dataset.armed !== "true") {
					button.dataset.armed = "true";
					(button.lastChild as HTMLElement).textContent =
						"Click again to delete";
					return;
				}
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
		sendButton.textContent = streaming ? "Stop" : "Send";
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
		const reply: Message = { role: "assistant", content: "" };
		chat.messages.push({ role: "user", content: text }, reply);
		streaming = new AbortController();
		render();
		let failure = "";
		try {
			const messages = chat.messages.slice(0, -1);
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
					encrypted && error instanceof Error
						? error.message
						: "The connection was lost. Try again.";
		}
		streaming = null;
		if (!reply.content) {
			// Nothing came back: take the unanswered turn out and hand the text back.
			chat.messages.splice(-2, 2);
			if (failure || !promptBox.value) promptBox.value = text;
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

	byId<HTMLFormElement>("composer").addEventListener("submit", (event) => {
		event.preventDefault();
		if (streaming) {
			streaming.abort();
			return;
		}
		const text = promptBox.value.trim();
		if (!text) return;
		promptBox.value = "";
		void send(text);
	});

	promptBox.addEventListener("keydown", (event) => {
		if (event.key === "Enter" && !event.shiftKey && !event.isComposing) {
			event.preventDefault();
			byId<HTMLFormElement>("composer").requestSubmit();
		}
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
			clearButton.textContent = "Click again to delete all chats";
			return;
		}
		chats = [];
		active = null;
		saveChats();
		clearButton.dataset.armed = "false";
		clearButton.textContent = "Delete chats from this browser";
		render();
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
		storeKey = `${STORE}:${(session.email ?? "account").toLowerCase()}`;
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
		allowance = null;
		storeKey = "";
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
		planGrid.replaceChildren();
		const subscribed = list.current !== "free";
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

	byId<HTMLButtonElement>("open-plans").addEventListener("click", () => {
		if (streaming) return;
		plansError.textContent = "";
		void loadPlans();
		show("plans");
	});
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

	setInterval(showAllowance, 30_000);
	void redeemLink().then(enter);
	// A link opened while this page is already showing changes only the "#".
	window.addEventListener("hashchange", () => {
		if (location.hash.startsWith("#login=")) void redeemLink().then(enter);
	});
}
