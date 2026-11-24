import { ArrowUp, Globe, Square, X, Zap } from "lucide-react";
import { type KeyboardEvent, useLayoutEffect, useRef } from "react";
import type { PrivacyState } from "../lib/secure";

// Starter prompts under a new chat. Choosing one fills the box; nothing is
// sent, so no prompt is spent by accident.
const SUGGESTIONS = [
	{
		label: "Write a difficult email",
		text: "Help me write a difficult email. The situation: ",
	},
	{
		label: "Explain something simply",
		text: "Explain this to me like I am new to it: ",
	},
	{
		label: "Plan my week",
		text: "Help me plan my week. What I need to get done: ",
	},
	{ label: "Summarize a text", text: "Summarize this in a few points:\n\n" },
	{
		label: "Think through a decision",
		text: "Help me think through a decision. The options are: ",
	},
];

const STATUS_TEXT = {
	verified: "Encrypted",
	checking: "Checking hardware",
	failed: "Not verified",
} as const;

export function Composer({
	draft,
	setDraft,
	streaming,
	enterSends,
	searchAvailable,
	searchOn,
	setSearchOn,
	upsell,
	planLabel,
	encrypted,
	privacy,
	showSuggestions,
	notice,
	onSend,
	onStop,
	onStatus,
	onUpsell,
}: {
	draft: string;
	setDraft: (text: string) => void;
	streaming: boolean;
	enterSends: boolean;
	searchAvailable: boolean;
	searchOn: boolean;
	setSearchOn: (on: boolean) => void;
	upsell: string | null;
	planLabel: string;
	encrypted: boolean;
	privacy: PrivacyState;
	showSuggestions: boolean;
	notice: string;
	onSend: (text: string) => void;
	onStop: () => void;
	onStatus: () => void;
	onUpsell: () => void;
}) {
	const box = useRef<HTMLTextAreaElement>(null);

	// The message box grows with its text, up to its maximum height.
	// biome-ignore lint/correctness/useExhaustiveDependencies: re-measure whenever the text changes
	useLayoutEffect(() => {
		const textarea = box.current;
		if (!textarea) return;
		textarea.style.height = "auto";
		textarea.style.height = `${textarea.scrollHeight}px`;
	}, [draft]);

	function submit() {
		if (streaming) {
			onStop();
			return;
		}
		const text = draft.trim();
		if (!text) return;
		setDraft("");
		onSend(text);
	}

	function onKeyDown(event: KeyboardEvent<HTMLTextAreaElement>) {
		// "/" in an empty box turns search mode on or off.
		if (event.key === "/" && searchAvailable && draft === "") {
			event.preventDefault();
			setSearchOn(!searchOn);
			return;
		}
		if (event.key !== "Enter" || event.nativeEvent.isComposing) return;
		// Settings → General decides whether Enter alone sends.
		const sends = enterSends ? !event.shiftKey : event.metaKey || event.ctrlKey;
		if (!sends) return;
		event.preventDefault();
		submit();
	}

	return (
		<div className="px-6 pb-5 pt-3 max-md:px-4 max-md:pb-3.5">
			<div className="mx-auto w-full max-w-[760px] rounded-2xl border border-line bg-panel p-1">
				<div className="flex min-h-[30px] items-center gap-3 px-2.5 pb-1.5 pt-1 text-xs text-muted-foreground">
					{searchOn ? (
						<span className="inline-flex min-w-0 items-center gap-2">
							<Globe
								className="size-3.5 shrink-0 text-blue-500"
								strokeWidth={1.7}
								aria-hidden
							/>
							<span className="truncate">Answers with links you can check</span>
						</span>
					) : upsell ? (
						<button
							className="inline-flex min-w-0 cursor-pointer items-center gap-2 border-0 bg-transparent p-0 text-left text-xs text-inherit hover:text-fg"
							type="button"
							onClick={onUpsell}
						>
							<Zap
								className="size-3.5 shrink-0"
								strokeWidth={1.7}
								aria-hidden
							/>
							<span className="truncate">{upsell}</span>
						</button>
					) : (
						<span className="truncate">{planLabel}</span>
					)}
					{encrypted ? (
						<button
							className={`ml-auto inline-flex shrink-0 cursor-pointer items-center gap-2 border-0 bg-transparent p-0 text-xs hover:text-fg ${privacy.state === "failed" ? "text-warn" : "text-inherit"}`}
							type="button"
							title="What was checked"
							onClick={onStatus}
						>
							<span
								className={`size-[7px] rounded-full ${privacy.state === "verified" ? "bg-[#3fb950] shadow-[0_0_0_3px_rgba(63,185,80,0.16)]" : privacy.state === "failed" ? "bg-warn" : "bg-muted-foreground"}`}
								aria-hidden
							/>
							{STATUS_TEXT[privacy.state]}
						</button>
					) : null}
				</div>
				<form
					className="flex flex-col gap-1 rounded-xl border border-line-strong bg-field py-1.5 pl-3.5 pr-1.5 focus-within:border-muted-foreground"
					onSubmit={(event) => {
						event.preventDefault();
						submit();
					}}
				>
					<textarea
						ref={box}
						rows={1}
						className="max-h-[200px] min-h-8 resize-none border-0 bg-transparent py-1.5 leading-[1.45] outline-none"
						placeholder={
							searchOn ? "Look something up… (not encrypted)" : "Ask anything…"
						}
						aria-label="Message"
						value={draft}
						onChange={(event) => setDraft(event.target.value)}
						onKeyDown={onKeyDown}
					/>
					<div className="-ml-2 flex items-center gap-2">
						{searchAvailable ? (
							<button
								className={`inline-flex h-[30px] cursor-pointer items-center gap-1.5 rounded-full border px-2.5 text-xs ${searchOn ? "border-blue-500 bg-blue-500/10 text-fg [&>svg:first-child]:text-blue-500" : "border-line bg-transparent text-muted-foreground hover:border-line-strong hover:text-fg"}`}
								type="button"
								aria-pressed={searchOn}
								title="Search the web (/). Your message goes through our server to the search engine without encryption."
								onClick={() => {
									setSearchOn(!searchOn);
									box.current?.focus();
								}}
							>
								<Globe className="size-3.5" strokeWidth={1.7} aria-hidden />
								Search the web
								{searchOn ? (
									<X
										className="-mr-1 size-3.5 text-muted-foreground"
										aria-hidden
									/>
								) : null}
							</button>
						) : null}
						<button
							className="ml-auto grid size-8 shrink-0 cursor-pointer place-items-center rounded-lg border-0 bg-invert p-0 text-on-invert"
							type="submit"
							aria-label={streaming ? "Stop" : "Send"}
						>
							{streaming ? (
								<Square className="size-3.5 fill-current" aria-hidden />
							) : (
								<ArrowUp className="size-4" strokeWidth={2} aria-hidden />
							)}
						</button>
					</div>
				</form>
			</div>
			{showSuggestions ? (
				<fieldset
					className="m-0 mx-auto flex w-full min-w-0 max-w-[760px] flex-wrap justify-center gap-2 border-0 p-0 pt-4"
					aria-label="Suggested prompts"
				>
					{SUGGESTIONS.map(({ label, text }) => (
						<button
							key={label}
							className="h-8 cursor-pointer rounded-full border-0 bg-muted px-3.5 text-[13px] text-fg transition-colors hover:bg-accent"
							type="button"
							onClick={() => {
								setDraft(text);
								box.current?.focus();
							}}
						>
							{label}
						</button>
					))}
				</fieldset>
			) : null}
			<div
				className="mx-auto min-h-5 w-full max-w-[760px] pt-2 text-[13px] text-warn"
				role="status"
			>
				{notice}
			</div>
		</div>
	);
}
