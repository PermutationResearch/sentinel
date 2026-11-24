import { useCallback, useEffect, useRef, useState } from "react";
import { AuthView } from "./components/AuthView";
import { Composer } from "./components/Composer";
import { PlansView } from "./components/PlansView";
import {
	type Section,
	SettingsDialog,
	type Theme,
} from "./components/SettingsDialog";
import { Sidebar } from "./components/Sidebar";
import { type SearchStage, Thread } from "./components/Thread";
import { Toaster, usePromiseToast } from "./kokonut/promise-toast";
import { api, errorText } from "./lib/api";
import type { ChatConfig } from "./lib/config";
import { createPasskey, passkeysWork } from "./lib/passkeys";
import { searchPrompt } from "./lib/search";
import {
	connectSecure,
	type PrivacyState,
	type SecureConnection,
} from "./lib/secure";
import {
	chatsKey,
	loadChats,
	PREF,
	readPref,
	saveChats,
	writePref,
} from "./lib/storage";
import { readReply } from "./lib/stream";
import type {
	Allowance,
	Chat,
	Message,
	PlanList,
	SearchResult,
} from "./lib/types";

type View = "loading" | "auth" | "chat" | "plans";
type Account = { email: string | null; key: string };

function timeLeft(resetsAt: string): string {
	const minutes = Math.max(
		0,
		Math.ceil((Date.parse(resetsAt) - Date.now()) / 60_000),
	);
	const hours = Math.floor(minutes / 60);
	if (hours === 0) return `${minutes} min`;
	return minutes % 60 === 0 ? `${hours} h` : `${hours} h ${minutes % 60} min`;
}

const readTheme = (): Theme => {
	const saved = readPref(PREF.theme);
	return saved === "light" || saved === "dark" ? saved : "system";
};

export function App({ config }: { config: ChatConfig }) {
	const toaster = usePromiseToast();
	const [view, setView] = useState<View>("loading");
	const [authError, setAuthError] = useState("");
	const [account, setAccount] = useState<Account | null>(null);
	const accountRef = useRef<Account | null>(null);
	const [chats, setChats] = useState<Chat[]>([]);
	const [activeId, setActiveId] = useState<string | null>(null);
	const [allowance, setAllowance] = useState<Allowance | null>(null);
	const [plans, setPlans] = useState<PlanList | null>(null);
	const [privacy, setPrivacy] = useState<PrivacyState>({
		state: "checking",
		detail: "Checking the hardware…",
	});
	const secure = useRef<SecureConnection | null>(null);
	const controller = useRef<AbortController | null>(null);
	const [streaming, setStreaming] = useState(false);
	const [progress, setProgress] = useState<{
		chatId: string;
		stage: SearchStage;
	} | null>(null);
	const [notice, setNotice] = useState("");
	const [draft, setDraft] = useState("");
	const [searchOn, setSearchOn] = useState(false);
	const [settings, setSettings] = useState<{ open: boolean; section: Section }>(
		{ open: false, section: "account" },
	);
	const [theme, setTheme] = useState<Theme>(readTheme);
	const [enterSends, setEnterSends] = useState(
		() => readPref(PREF.enterSends) !== "off",
	);
	const [instructions, setInstructions] = useState("");
	const [offer, setOffer] = useState(false);
	const [passkeyVersion, setPasskeyVersion] = useState(0);
	const [, setClock] = useState(0);

	useEffect(() => {
		accountRef.current = account;
	}, [account]);
	useEffect(() => {
		if (theme === "system") delete document.documentElement.dataset.theme;
		else document.documentElement.dataset.theme = theme;
		writePref(PREF.theme, theme === "system" ? null : theme);
	}, [theme]);
	useEffect(
		() => writePref(PREF.enterSends, enterSends ? null : "off"),
		[enterSends],
	);
	useEffect(() => {
		if (account) saveChats(account.key, chats);
	}, [account, chats]);

	const refreshAllowance = useCallback(async () => {
		const response = await api("/chat/v1/allowance");
		if (response.ok)
			setAllowance(
				((await response.json()) as { allowance: Allowance }).allowance,
			);
	}, []);

	// The "resets in" time moves on, and a passed reset reloads the allowance.
	useEffect(() => {
		const timer = window.setInterval(() => {
			setClock((n) => n + 1);
			setAllowance((current) => {
				if (current?.resetsAt && Date.parse(current.resetsAt) <= Date.now())
					void refreshAllowance();
				return current;
			});
		}, 30_000);
		return () => clearInterval(timer);
	}, [refreshAllowance]);

	const loadPlans = useCallback(async () => {
		const response = await api("/chat/billing/plans");
		if (response.ok) setPlans((await response.json()) as PlanList);
	}, []);

	const connect = useCallback(async () => {
		secure.current = null;
		setPrivacy({ state: "checking", detail: "Checking the hardware…" });
		const state = await connectSecure();
		secure.current = state.state === "verified" ? state.connection : null;
		setPrivacy(state);
		return secure.current;
	}, []);

	/** After sign-in, offer a passkey to an account that has none; "Not now" is remembered. */
	const offerPasskey = useCallback(
		async (key: string) => {
			setOffer(false);
			if (
				!passkeysWork(config.passkeyHost) ||
				readPref(`${PREF.passkeyOffer}:${key}`) === "declined"
			)
				return;
			const response = await api("/chat/passkeys");
			if (!response.ok) return;
			const { passkeys } = (await response.json()) as { passkeys: unknown[] };
			setOffer(passkeys.length === 0);
		},
		[config.passkeyHost],
	);

	const enter = useCallback(async () => {
		const response = await api("/chat/session");
		const session = response.ok
			? ((await response.json()) as { signedIn: boolean; email?: string })
			: { signedIn: false };
		if (!session.signedIn) {
			setView("auth");
			return;
		}
		const email = session.email ?? null;
		const key = (email ?? "account").toLowerCase();
		setAccount({ email, key });
		setChats(loadChats(key));
		setActiveId(null);
		setInstructions(readPref(`${PREF.instructions}:${key}`) ?? "");
		await Promise.all([refreshAllowance(), loadPlans()]);
		setView("chat");
		if (config.encrypted) void connect();
		void offerPasskey(key);
	}, [config.encrypted, connect, loadPlans, offerPasskey, refreshAllowance]);

	/** A sign-in link puts its token after "#", which never reaches a server. */
	const redeemLink = useCallback(async () => {
		const token = new URLSearchParams(location.hash.slice(1)).get("login");
		if (!token) return;
		history.replaceState(null, "", location.pathname + location.search);
		const response = await api("/chat/login/verify", { token });
		if (!response.ok)
			setAuthError(
				await errorText(response, "This sign-in link did not work."),
			);
	}, []);

	useEffect(() => {
		// Back from Stripe's payment page.
		const billing = new URLSearchParams(location.search).get("billing");
		if (billing) {
			setNotice(
				billing === "success"
					? "Payment received. Your plan updates within a minute."
					: "Payment cancelled. Nothing was charged.",
			);
			history.replaceState(null, "", location.pathname);
		}
		void redeemLink().then(enter);
		// A link opened while this page is already showing changes only the "#".
		const onHash = () => {
			if (location.hash.startsWith("#login=")) void redeemLink().then(enter);
		};
		window.addEventListener("hashchange", onHash);
		return () => window.removeEventListener("hashchange", onHash);
	}, [enter, redeemLink]);

	function noteAllowance(response: Response) {
		if (!response.headers.has("X-Free-Prompts-Remaining")) return;
		const limit = Number(response.headers.get("X-Free-Prompts-Limit"));
		const remaining = Number(response.headers.get("X-Free-Prompts-Remaining"));
		setAllowance({
			limit,
			remaining,
			used: limit - remaining,
			resetsAt: response.headers.get("X-Free-Prompts-Reset"),
		});
	}

	/** Changes the last message of one chat, the reply being written. */
	function patchReply(chatId: string, change: (message: Message) => Message) {
		setChats((all) =>
			all.map((chat) =>
				chat.id === chatId
					? {
							...chat,
							messages: chat.messages.map((message, index) =>
								index === chat.messages.length - 1 ? change(message) : message,
							),
						}
					: chat,
			),
		);
	}

	/**
	 * Sends a prompt. `redo` resends from inside the chat instead of after it:
	 * the messages from `keep` on are replaced (an edited question, or the
	 * question again for a new answer). If no answer comes back, the chat
	 * returns to how it was.
	 */
	async function send(text: string, redo?: { keep: number; search: boolean }) {
		setNotice("");
		const existing = chats.find((chat) => chat.id === activeId) ?? null;
		const chatId = existing?.id ?? crypto.randomUUID();
		const searching = (redo ? redo.search : searchOn) && config.search;
		const before = existing?.messages ?? [];
		const history: Message[] = [
			...(redo ? before.slice(0, redo.keep) : before),
			{ id: crypto.randomUUID(), role: "user", content: text },
		];
		const reply: Message = searching
			? {
					id: crypto.randomUUID(),
					role: "assistant",
					content: "",
					search: { query: text, results: [] },
				}
			: { id: crypto.randomUUID(), role: "assistant", content: "" };
		setChats((all) =>
			existing
				? all.map((chat) =>
						chat.id === chatId
							? { ...chat, messages: [...history, reply] }
							: chat,
					)
				: [
						{
							id: chatId,
							title: text.length > 48 ? `${text.slice(0, 48)}…` : text,
							updatedAt: Date.now(),
							messages: [...history, reply],
						},
						...all,
					],
		);
		setActiveId(chatId);
		const abort = new AbortController();
		controller.current = abort;
		setStreaming(true);
		setProgress(searching ? { chatId, stage: "searching" } : null);
		let failure = "";
		let answer = "";
		try {
			let searchNote: string | null = null;
			if (searching) {
				const found = await api("/chat/search", { query: text }, abort.signal);
				if (!found.ok)
					throw new Error(
						await errorText(found, "The web search did not work."),
					);
				const results = ((await found.json()) as { results: SearchResult[] })
					.results;
				patchReply(chatId, (message) => ({
					...message,
					search: { query: text, results },
				}));
				searchNote = searchPrompt(results);
				setProgress({ chatId, stage: "writing" });
			}
			// Custom instructions lead every request, then any search results, then the conversation as roles and text only.
			const messages = [
				...(instructions ? [{ role: "system", content: instructions }] : []),
				...(searchNote ? [{ role: "system", content: searchNote }] : []),
				...history.map(({ role, content }) => ({ role, content })),
			];
			let sender = secure.current;
			if (config.encrypted && !sender) sender = await connect();
			if (config.encrypted && !sender)
				throw new Error(
					"The hardware could not be verified. Nothing was sent.",
				);
			const response = sender
				? await sender.fetch("chat/completions", {
						method: "POST",
						headers: {
							"content-type": "application/json",
							accept: "text/event-stream",
						},
						body: JSON.stringify({
							model: config.model,
							messages,
							stream: true,
						}),
						signal: abort.signal,
					})
				: await api(
						"/chat/v1/chat/completions",
						{ messages, stream: true },
						abort.signal,
					);
			noteAllowance(response);
			if (response.ok)
				answer = await readReply(response, (soFar) =>
					patchReply(chatId, (message) => ({ ...message, content: soFar })),
				);
			else if (response.status === 401) setView("auth");
			else if (response.status === 429)
				failure = allowance?.resetsAt
					? `Today's prompts are used up. They reset in ${timeLeft(allowance.resetsAt)}, or see Plans for more.`
					: "Today's prompts are used up. See Plans for more.";
			else if (response.status === 413)
				failure = "This chat is too long to send. Start a new chat.";
			else failure = await errorText(response, "The model could not answer.");
		} catch (error) {
			if (config.encrypted && !abort.signal.aborted) secure.current = null;
			if (!abort.signal.aborted)
				failure =
					(config.encrypted || searching) && error instanceof Error
						? error.message
						: "The connection was lost. Try again.";
		}
		controller.current = null;
		setStreaming(false);
		setProgress(null);
		if (!answer) {
			// Nothing came back: put the chat back as it was and hand the text back.
			setChats((all) =>
				all
					.map((chat) =>
						chat.id === chatId ? { ...chat, messages: before } : chat,
					)
					.filter((chat) => chat.id !== chatId || chat.messages.length > 0),
			);
			if (!existing) setActiveId(null);
			if (failure) setDraft(text);
		} else {
			setChats((all) =>
				all.map((chat) =>
					chat.id === chatId ? { ...chat, updatedAt: Date.now() } : chat,
				),
			);
		}
		setNotice(failure);
		void refreshAllowance();
	}

	/** Deletes at once; the toast's Undo puts the chat back where it was. */
	function deleteChat(chatId: string) {
		const position = chats.findIndex((chat) => chat.id === chatId);
		const chat = chats[position];
		if (!chat) return;
		const owner = account?.key;
		setChats((all) => all.filter((other) => other.id !== chatId));
		if (activeId === chatId) setActiveId(null);
		toaster.show(async () => chat.title, {
			loading: "Deleting chat",
			success: (title) => ["Chat deleted", title],
			error: "The chat could not be deleted",
			undo: {
				run: async () => {
					if (accountRef.current?.key !== owner) throw new Error("Signed out");
					setChats((all) =>
						all.some((other) => other.id === chat.id)
							? all
							: [...all.slice(0, position), chat, ...all.slice(position)],
					);
				},
				loading: "Restoring",
				success: ["Chat restored", chat.title],
			},
		});
	}

	function deleteAll() {
		const removed = chats;
		const owner = account?.key;
		setChats([]);
		setActiveId(null);
		toaster.show(async () => removed.length, {
			loading: "Deleting chats",
			success: (count) => [
				`${count} ${count === 1 ? "chat" : "chats"} deleted`,
				"From this browser",
			],
			error: "The chats could not be deleted",
			undo: {
				run: async () => {
					if (accountRef.current?.key !== owner) throw new Error("Signed out");
					setChats((all) => [
						...removed,
						...all.filter((chat) => !removed.some((old) => old.id === chat.id)),
					]);
				},
				loading: "Restoring",
				success: ["Chats restored", "Back in this browser"],
			},
		});
	}

	function exportChats() {
		toaster.show(
			async () => {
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
				return link.download;
			},
			{
				loading: "Preparing your chats",
				success: (name) => ["Chats downloaded", name],
				error: "The download did not start",
			},
		);
	}

	function addPasskey() {
		toaster.show(
			() =>
				createPasskey().then(() => {
					setOffer(false);
					setPasskeyVersion((n) => n + 1);
				}),
			{
				loading: "Saving passkey",
				waiting: "Follow your password manager's prompt",
				success: ["Passkey saved", "Next time, choose Sign in with a passkey"],
				error: (error) => [
					"Passkey not saved",
					error instanceof Error ? error.message : "Try again",
				],
			},
		);
	}

	/** Drops the signed-in account from the page and shows the sign-in view. */
	function leave() {
		setSettings((current) => ({ ...current, open: false }));
		setOffer(false);
		setAccount(null);
		setChats([]);
		setActiveId(null);
		setAllowance(null);
		setInstructions("");
		setView("auth");
	}

	async function signOut() {
		controller.current?.abort();
		await api("/chat/session/logout", {});
		leave();
	}

	/** The server deleted the account, so its chats and choices leave this browser too. */
	function accountDeleted() {
		controller.current?.abort();
		const key = account?.key;
		leave();
		if (key)
			for (const pref of [
				chatsKey(key),
				`${PREF.instructions}:${key}`,
				`${PREF.passkeyOffer}:${key}`,
			])
				writePref(pref, null);
		toaster.show(async () => undefined, {
			loading: "Deleting account",
			success: ["Account deleted", "Its chats are gone from this browser too"],
			error: "The account was deleted, but this page did not update",
		});
	}

	const current = plans?.plans.find((plan) => plan.id === plans.current);
	const best = plans
		? [...plans.plans].sort((a, b) => b.promptsPerDay - a.promptsPerDay)[0]
		: undefined;
	const upsell =
		plans && plans.current === "free" && best && best.id !== "free"
			? `Get ${best.promptsPerDay} prompts a day with ${best.name}`
			: null;
	const planLabel = current ? `${current.name} plan` : "";
	const active = chats.find((chat) => chat.id === activeId) ?? null;
	const allowanceText = allowance
		? {
				text: `${allowance.remaining} of ${allowance.limit} prompts left today${allowance.resetsAt ? ` · resets in ${timeLeft(allowance.resetsAt)}` : ""}`,
				empty: allowance.remaining === 0,
			}
		: null;
	const openSettings = (section?: Section) =>
		setSettings((now) => ({ open: true, section: section ?? now.section }));

	return (
		<div className="flex h-full overflow-hidden">
			<Sidebar
				name={config.name}
				signedIn={view === "chat" || view === "plans"}
				chats={chats}
				activeId={activeId}
				streaming={streaming}
				allowance={allowanceText}
				planLabel={planLabel}
				privacy={config.encrypted ? privacy : null}
				email={account?.email ?? null}
				onSelect={setActiveId}
				onNew={() => {
					if (streaming) return;
					setActiveId(null);
					setNotice("");
				}}
				onRename={(id, title) =>
					setChats((all) =>
						all.map((chat) => (chat.id === id ? { ...chat, title } : chat)),
					)
				}
				onTogglePin={(id) =>
					setChats((all) =>
						all.map((chat) =>
							chat.id === id ? { ...chat, pinned: !chat.pinned } : chat,
						),
					)
				}
				onDelete={deleteChat}
				onPlans={() => {
					if (streaming) return;
					void loadPlans();
					setView("plans");
				}}
				onSettings={() => openSettings()}
			/>
			<main
				className={`relative flex min-h-0 min-w-0 flex-1 ${view === "loading" ? "invisible" : ""}`}
			>
				{view === "auth" ? (
					<AuthView
						config={config}
						error={authError}
						setError={setAuthError}
						onSignedIn={() => void enter()}
					/>
				) : null}
				{view === "chat" ? (
					<section className="flex min-w-0 flex-1 flex-col">
						{offer ? (
							<section
								className="mx-auto mt-4 flex w-[min(760px,calc(100%-48px))] shrink-0 flex-wrap items-center justify-between gap-3 rounded-lg border border-line-strong px-3.5 py-3 max-md:mt-12 max-md:w-[calc(100%-32px)]"
								aria-label="Passkey"
							>
								<div className="flex min-w-0 flex-[1_1_320px] flex-col gap-0.5 text-[13px]">
									<strong>Sign in faster next time</strong>
									<span className="text-muted-foreground">
										Save a passkey in your password manager (Google Password
										Manager, iCloud Keychain, 1Password…). It stays with you; we
										keep only its public key.
									</span>
								</div>
								<div className="flex gap-2">
									<button
										className="h-[34px] cursor-pointer whitespace-nowrap rounded-md border border-invert bg-invert px-3 font-medium text-on-invert hover:opacity-90"
										type="button"
										onClick={addPasskey}
									>
										Save a passkey
									</button>
									<button
										className="h-[34px] cursor-pointer whitespace-nowrap rounded-md border border-line-strong bg-field px-3 font-medium hover:border-fg"
										type="button"
										onClick={() => {
											if (account)
												writePref(
													`${PREF.passkeyOffer}:${account.key}`,
													"declined",
												);
											setOffer(false);
										}}
									>
										Not now
									</button>
								</div>
							</section>
						) : null}
						<Thread
							chat={active}
							progress={progress}
							busy={streaming}
							onEdit={(index, text) =>
								void send(text, { keep: index, search: searchOn })
							}
							onRegenerate={(index) => {
								const question = active?.messages[index - 1];
								if (question?.role !== "user") return;
								void send(question.content, {
									keep: index - 1,
									search: Boolean(active?.messages[index]?.search),
								});
							}}
						/>
						<Composer
							draft={draft}
							setDraft={setDraft}
							streaming={streaming}
							enterSends={enterSends}
							searchAvailable={config.search}
							searchOn={searchOn}
							setSearchOn={setSearchOn}
							upsell={upsell}
							planLabel={planLabel}
							encrypted={config.encrypted}
							privacy={privacy}
							showSuggestions={
								!streaming && (active?.messages.length ?? 0) === 0
							}
							notice={notice}
							onSend={(text) => void send(text)}
							onStop={() => controller.current?.abort()}
							onStatus={() => openSettings("safeguards")}
							onUpsell={() => {
								void loadPlans();
								setView("plans");
							}}
						/>
					</section>
				) : null}
				{view === "plans" ? (
					<PlansView
						plans={plans}
						allowance={allowance}
						search={config.search}
						encrypted={config.encrypted}
						onBack={() => setView("chat")}
						onApplied={() => {
							void Promise.all([loadPlans(), refreshAllowance()]);
							setView("chat");
						}}
					/>
				) : null}
			</main>
			<SettingsDialog
				open={settings.open}
				section={settings.section}
				setSection={(section) => setSettings({ open: true, section })}
				onClose={() => setSettings((now) => ({ ...now, open: false }))}
				config={config}
				email={account?.email ?? null}
				planText={
					current
						? `${current.name} plan · ${current.promptsPerDay} prompts a day`
						: ""
				}
				theme={theme}
				setTheme={setTheme}
				enterSends={enterSends}
				setEnterSends={setEnterSends}
				instructions={instructions}
				saveInstructions={(text) => {
					setInstructions(text);
					if (account)
						writePref(`${PREF.instructions}:${account.key}`, text || null);
				}}
				privacy={privacy}
				passkeyVersion={passkeyVersion}
				onPlans={() => {
					setSettings((now) => ({ ...now, open: false }));
					void loadPlans();
					setView("plans");
				}}
				onSignOut={() => void signOut()}
				onAddPasskey={addPasskey}
				onPasskeyRemoved={() =>
					toaster.show(async () => undefined, {
						loading: "Removing passkey",
						success: [
							"Passkey removed",
							"Delete it from your password manager too.",
						],
						error: "The passkey could not be removed",
					})
				}
				onExport={exportChats}
				onDeleteAll={deleteAll}
				onAccountDeleted={accountDeleted}
			/>
			{/* The toast area lets the pointer through to the chat; only a toast itself takes it. */}
			<div className="pointer-events-none fixed right-4 top-4 z-[60] w-[22rem] max-w-[calc(100vw-32px)]">
				<Toaster
					toaster={toaster}
					position="top"
					className="pointer-events-none"
				/>
			</div>
		</div>
	);
}
