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

	const app = byId<HTMLDivElement>("app");
	const authView = byId<HTMLElement>("auth");
	const chatView = byId<HTMLElement>("chat");
	const thread = byId<HTMLDivElement>("thread");
	const chatList = byId<HTMLElement>("chats");
	const promptBox = byId<HTMLTextAreaElement>("prompt");
	const sendButton = byId<HTMLButtonElement>("send");
	const notice = byId<HTMLDivElement>("notice");
	const meter = byId<HTMLDivElement>("allowance");
	const authError = byId<HTMLDivElement>("auth-error");
	const reveal = byId<HTMLDivElement>("reveal");
	const clearButton = byId<HTMLButtonElement>("clear-chats");
	const assistantName = app.dataset.name ?? "Assistant";
	// Encrypted mode: prompts are sealed in this browser for a verified enclave.
	const encrypted = app.dataset.encrypted === "true";
	const model = app.dataset.model ?? "";
	const privacyStatus = byId<HTMLDivElement>("privacy-status");
	const privacyFacts = byId<HTMLDListElement>("privacy-facts");

	type VerificationDocument = {
		securityVerified?: boolean;
		enclaveHost?: string;
		configRepo?: string;
		codeFingerprint?: string;
		verifiedAt?: string;
	};
	type SecureClient = {
		ready(): Promise<void>;
		fetch(input: string, init?: RequestInit): Promise<Response>;
		getVerificationDocument(): VerificationDocument;
	};
	let secure: SecureClient | null = null;

	let chats = loadChats();
	let active: Chat | null = null;
	let allowance: Allowance | null = null;
	let streaming: AbortController | null = null;

	function loadChats(): Chat[] {
		try {
			const stored: unknown = JSON.parse(localStorage.getItem(STORE) ?? "[]");
			return Array.isArray(stored) ? (stored as Chat[]) : [];
		} catch {
			return [];
		}
	}

	function saveChats(): void {
		try {
			localStorage.setItem(STORE, JSON.stringify(chats));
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
		document_?: VerificationDocument,
	): void {
		privacyStatus.dataset.state = state;
		privacyStatus.textContent = detail;
		privacyFacts.replaceChildren();
		const facts: [string, string | undefined][] = [
			["Enclave", document_?.enclaveHost],
			["Code", document_?.configRepo],
			["Measurement", document_?.codeFingerprint],
			["Checked", document_?.verifiedAt],
		];
		for (const [label, value] of facts) {
			if (!value) continue;
			privacyFacts.append(make("dt", "", label), make("dd", "", value));
		}
	}

	/**
	 * Verify the enclave and get a sender that encrypts to it. Until this
	 * succeeds nothing can be sent: there is no unencrypted fallback.
	 */
	async function connectSecure(): Promise<void> {
		secure = null;
		showPrivacy("checking", "Checking the enclave…");
		const library = (
			window as unknown as {
				TinfoilSecure?: {
					SecureClient: new (options: Record<string, string>) => SecureClient;
				};
			}
		).TinfoilSecure;
		if (!library) {
			showPrivacy("failed", "Not verified: the encryption code did not load.");
			return;
		}
		// The verifier only takes its evidence over HTTPS. On a development
		// machine without HTTPS it fetches from the provider directly.
		const client = new library.SecureClient({
			baseURL: `${location.origin}/chat/e2e/v1/`,
			...(location.protocol === "https:"
				? { attestationBundleURL: `${location.origin}/chat/e2e` }
				: {}),
		});
		try {
			await client.ready();
			const evidence = client.getVerificationDocument();
			if (evidence.securityVerified !== true) throw new Error("not verified");
			secure = client;
			showPrivacy("verified", "Encrypted · enclave verified", evidence);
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
		const left = `${allowance.remaining} of ${allowance.limit} free prompts left`;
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

	function renderChats(): void {
		chatList.replaceChildren();
		for (const chat of chats) {
			const row = make("div", "chat-row");
			row.dataset.active = String(chat === active);
			const open = make("button", "chat-open", chat.title);
			open.type = "button";
			open.addEventListener("click", () => {
				if (streaming) return;
				active = chat;
				render();
			});
			const remove = make("button", "chat-remove", "×");
			remove.type = "button";
			remove.setAttribute("aria-label", `Delete chat: ${chat.title}`);
			remove.addEventListener("click", () => {
				if (streaming) return;
				chats = chats.filter((other) => other !== chat);
				if (active === chat) active = null;
				saveChats();
				render();
			});
			row.append(open, remove);
			chatList.append(row);
		}
	}

	function render(): void {
		renderChats();
		renderThread();
		sendButton.textContent = streaming ? "Stop" : "Send";
	}

	function show(view: "auth" | "chat"): void {
		authView.hidden = view !== "auth";
		chatView.hidden = view !== "chat";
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
				throw new Error("The enclave could not be verified. Nothing was sent.");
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
					? `Free prompts are used up. They reset in ${timeLeft(allowance.resetsAt)}.`
					: "Free prompts are used up for now.";
			else if (response.status === 413)
				failure = "This chat is too long to send. Start a new chat.";
			else failure = await errorText(response, "The model could not answer.");
		} catch (error) {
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
		await refreshAllowance();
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

	byId<HTMLFormElement>("signup-form").addEventListener(
		"submit",
		async (event) => {
			event.preventDefault();
			authError.textContent = "";
			const email = byId<HTMLInputElement>("email").value.trim();
			const response = await api("/auth/register", { email });
			if (!response.ok) {
				authError.textContent = await errorText(
					response,
					"The account could not be created.",
				);
				return;
			}
			const created = (await response.json()) as {
				apiKey?: string;
				message?: string;
			};
			if (!created.apiKey) {
				authError.textContent =
					created.message ??
					"Check your email to activate the account, then sign in with your key.";
				return;
			}
			if (!(await signIn(created.apiKey))) return;
			byId<HTMLElement>("reveal-key").textContent = created.apiKey;
			byId<HTMLElement>("auth-forms").hidden = true;
			reveal.hidden = false;
		},
	);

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

	byId<HTMLButtonElement>("reveal-continue").addEventListener("click", () => {
		byId<HTMLElement>("reveal-key").textContent = "";
		reveal.hidden = true;
		byId<HTMLElement>("auth-forms").hidden = false;
		void enter();
	});

	byId<HTMLButtonElement>("sign-out").addEventListener("click", async () => {
		streaming?.abort();
		await api("/chat/session/logout", {});
		allowance = null;
		showAllowance();
		show("auth");
	});

	setInterval(showAllowance, 30_000);
	void enter();
}
