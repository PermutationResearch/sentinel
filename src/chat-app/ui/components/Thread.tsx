import {
	Check,
	Copy,
	FileText,
	Pencil,
	PenLine,
	RefreshCw,
} from "lucide-react";
import {
	type ReactNode,
	useEffect,
	useLayoutEffect,
	useRef,
	useState,
} from "react";
import { webLink } from "../lib/search";
import type { Chat, Message, SearchResult } from "../lib/types";
import {
	Markdown,
	ThinkingState,
	type TraceNode,
} from "./ui/ai-thinking-and-tool-calls";

export type SearchStage = "searching" | "writing";

/** Text in which [1], [2]… become links to the numbered sources. */
function cited(text: string, sources: SearchResult[]): ReactNode[] {
	const out: ReactNode[] = [];
	// Keyed by where each piece starts in the text.
	let offset = 0;
	text.split(/\[(\d{1,2})\]/).forEach((part, index) => {
		const key = offset;
		offset += index % 2 === 0 ? part.length : part.length + 2;
		if (index % 2 === 0) {
			if (part) out.push(part);
			return;
		}
		const source = sources[Number(part) - 1];
		const href = source ? webLink(source.url) : null;
		if (!source || !href) {
			out.push(`[${part}]`);
			return;
		}
		out.push(
			<a
				key={key}
				className="mx-px inline-block rounded bg-line px-1 align-[2px] font-mono text-[10px] font-medium leading-relaxed text-fg no-underline hover:bg-line-strong"
				href={href}
				target="_blank"
				rel="noopener noreferrer"
				title={source.title}
			>
				{part}
			</a>,
		);
	});
	return out;
}

/** The reply as Markdown (bold, lists, headings, code), with citations linked.
 *  Nothing is read as HTML. */
function Answer({ text, sources }: { text: string; sources: SearchResult[] }) {
	return (
		<Markdown
			text={text}
			plain={sources.length > 0 ? (run) => cited(run, sources) : undefined}
			className="gap-2.5 text-[15px] leading-relaxed text-fg [overflow-wrap:anywhere]"
		/>
	);
}

function Sources({ results }: { results: SearchResult[] }) {
	return (
		<div className="mt-3 flex flex-wrap gap-1.5">
			{results.map((result, index) => {
				const href = webLink(result.url);
				if (!href) return null;
				return (
					<a
						key={href}
						className="inline-flex max-w-[260px] items-center gap-1.5 rounded-md border border-line px-2 py-1 text-xs text-fg no-underline hover:border-line-strong"
						href={href}
						target="_blank"
						rel="noopener noreferrer"
						title={result.title}
					>
						<span className="shrink-0 font-mono text-[11px] font-medium text-muted-foreground">
							{index + 1}
						</span>
						<span className="min-w-0 truncate">{result.title}</span>
						<span className="shrink-0 text-muted-foreground">
							{hostName(href)}
						</span>
					</a>
				);
			})}
		</div>
	);
}

function sourceCount(count: number): string {
	return `${count} ${count === 1 ? "source" : "sources"}`;
}

/** The trace of a search reply, from where it is now. */
function searchTrace(message: Message, stage: SearchStage | null): TraceNode[] {
	const search = message.search;
	if (!search) return [];
	const results = search.results;
	const nodes: TraceNode[] = [
		{
			id: "search",
			type: "search",
			toolName: "web",
			primary: stage === "searching" ? "Searching the web" : "Searched the web",
			args: { query: search.query },
			sources: results.map((result) => ({
				name: hostName(result.url) ?? result.title,
				url: result.url,
			})),
		},
	];
	if (stage === "searching") return nodes;
	nodes.push({
		id: "read",
		type: "step",
		primary: `Read ${sourceCount(results.length)}`,
		// The sites read; without a detail the row would repeat its label.
		secondary: [
			...new Set(results.map((result) => hostName(result.url) ?? result.title)),
		].join(", "),
		icon: FileText,
		details: results.map((result) => ({ text: result.title, tone: "muted" })),
	});
	if (stage === "writing")
		nodes.push({
			id: "write",
			type: "step",
			primary: "Writing the answer",
			icon: PenLine,
		});
	return nodes;
}

function hostName(raw: string): string | null {
	const href = webLink(raw);
	return href ? new URL(href).hostname.replace(/^www\./, "") : null;
}

function IconButton({
	label,
	disabled,
	onClick,
	children,
}: {
	label: string;
	disabled?: boolean;
	onClick: () => void;
	children: ReactNode;
}) {
	return (
		<button
			className="grid size-8 cursor-pointer place-items-center rounded-lg border-0 bg-transparent p-0 text-muted-foreground hover:bg-muted hover:text-fg disabled:cursor-default disabled:opacity-40 disabled:hover:bg-transparent [&_svg]:size-4"
			type="button"
			aria-label={label}
			title={label}
			disabled={disabled}
			onClick={onClick}
		>
			{children}
		</button>
	);
}

function CopyButton({ text }: { text: string }) {
	const [copied, setCopied] = useState(false);
	useEffect(() => {
		if (!copied) return;
		const timer = setTimeout(() => setCopied(false), 1500);
		return () => clearTimeout(timer);
	}, [copied]);
	return (
		<IconButton
			label={copied ? "Copied" : "Copy"}
			onClick={() => {
				void navigator.clipboard.writeText(text).then(() => setCopied(true));
			}}
		>
			{copied ? (
				<Check strokeWidth={1.8} aria-hidden />
			) : (
				<Copy strokeWidth={1.8} aria-hidden />
			)}
		</IconButton>
	);
}

function UserMessage({
	text,
	busy,
	onEdit,
}: {
	text: string;
	busy: boolean;
	onEdit: (text: string) => void;
}) {
	const [editing, setEditing] = useState(false);
	const [value, setValue] = useState(text);
	const box = useRef<HTMLTextAreaElement>(null);
	useEffect(() => {
		if (!editing) return;
		const textarea = box.current;
		textarea?.focus();
		textarea?.setSelectionRange(textarea.value.length, textarea.value.length);
	}, [editing]);
	// The edit box is as tall as its text (up to its maximum), like the message box.
	// biome-ignore lint/correctness/useExhaustiveDependencies: re-measure whenever the text changes or editing starts
	useLayoutEffect(() => {
		const textarea = box.current;
		if (!textarea) return;
		textarea.style.height = "auto";
		textarea.style.height = `${textarea.scrollHeight}px`;
	}, [value, editing]);

	if (editing)
		return (
			<form
				className="ml-auto flex w-full max-w-[85%] flex-col gap-2 rounded-[26px] bg-bubble p-3"
				onSubmit={(event) => {
					event.preventDefault();
					const edited = value.trim();
					if (!edited || busy) return;
					setEditing(false);
					onEdit(edited);
				}}
			>
				<textarea
					ref={box}
					className="max-h-[240px] resize-none border-0 bg-transparent px-2 py-1 text-[15px] leading-relaxed outline-none"
					aria-label="Edit message"
					rows={1}
					value={value}
					onChange={(event) => setValue(event.target.value)}
					onKeyDown={(event) => {
						if (event.key === "Escape") setEditing(false);
					}}
				/>
				<div className="flex justify-end gap-2">
					<button
						className="h-8 cursor-pointer rounded-full border border-line-strong bg-bg px-3.5 text-[13px] text-fg hover:bg-panel"
						type="button"
						onClick={() => setEditing(false)}
					>
						Cancel
					</button>
					<button
						className="h-8 cursor-pointer rounded-full border-0 bg-invert px-3.5 text-[13px] text-on-invert disabled:cursor-default disabled:opacity-50"
						type="submit"
						disabled={busy || !value.trim()}
					>
						Send
					</button>
				</div>
			</form>
		);

	return (
		<div className="group flex flex-col items-end gap-1">
			<div className="max-w-[85%] whitespace-pre-wrap rounded-[20px] bg-bubble px-4 py-2 text-[15px] leading-relaxed [overflow-wrap:anywhere]">
				{text}
			</div>
			{/* Shown on hover or focus; always on touch screens, which have no hover. */}
			<div className="flex opacity-0 transition-opacity group-focus-within:opacity-100 group-hover:opacity-100 [@media(hover:none)]:opacity-100">
				<CopyButton text={text} />
				<IconButton
					label="Edit"
					disabled={busy}
					onClick={() => {
						setValue(text);
						setEditing(true);
					}}
				>
					<Pencil strokeWidth={1.8} aria-hidden />
				</IconButton>
			</div>
		</div>
	);
}

function AssistantMessage({
	message,
	stage,
	onRegenerate,
}: {
	message: Message;
	stage: SearchStage | null;
	/** Set on the latest reply only, when nothing is being written. */
	onRegenerate?: () => void;
}) {
	const results = message.search?.results ?? [];
	const working = stage !== null;
	return (
		<div className="text-[15px] leading-relaxed">
			{message.search ? (
				<ThinkingState
					className="mb-3"
					nodes={searchTrace(message, stage)}
					working={working}
					workingLabel={
						stage === "searching"
							? "Searching the web"
							: stage === "writing"
								? "Writing the answer"
								: `Searched the web · ${sourceCount(results.length)}`
					}
				/>
			) : null}
			{message.content ? (
				<Answer text={message.content} sources={results} />
			) : working ? null : (
				<span className="font-mono text-xs leading-none text-muted-foreground">
					Thinking
				</span>
			)}
			{message.content && results.length > 0 && !working ? (
				<Sources results={results} />
			) : null}
			{message.content && !working ? (
				<div className="-ml-1.5 mt-2 flex">
					<CopyButton text={message.content} />
					{onRegenerate ? (
						<IconButton label="New answer" onClick={onRegenerate}>
							<RefreshCw strokeWidth={1.8} aria-hidden />
						</IconButton>
					) : null}
				</div>
			) : null}
		</div>
	);
}

export function Thread({
	chat,
	progress,
	busy,
	onEdit,
	onRegenerate,
	children,
}: {
	chat: Chat | null;
	/** Where the active search reply is; null when nothing is searching. */
	progress: { chatId: string; stage: SearchStage } | null;
	/** A reply is being written; editing and new answers wait for it. */
	busy: boolean;
	/** Resend from the question at `index`, with new text. */
	onEdit: (index: number, text: string) => void;
	/** Ask again for the reply at `index`. */
	onRegenerate: (index: number) => void;
	children?: ReactNode;
}) {
	const scroller = useRef<HTMLDivElement>(null);
	const messages = chat?.messages ?? [];
	const last = messages.at(-1);
	// Follows the conversation to its end whenever it grows or the reply moves on.
	// biome-ignore lint/correctness/useExhaustiveDependencies: these values are the triggers, not inputs
	useEffect(() => {
		const box = scroller.current;
		if (box) box.scrollTop = box.scrollHeight;
	}, [
		messages.length,
		last?.content,
		last?.search?.results.length,
		progress?.stage,
	]);
	return (
		<div
			ref={scroller}
			className="min-h-0 flex-1 overflow-y-auto px-6 pb-3 pt-7 max-md:px-4 max-md:pt-12"
		>
			{children}
			{messages.length === 0 ? (
				<div className="mx-auto flex h-full w-full max-w-[760px] flex-col justify-center gap-1.5">
					<div className="text-2xl font-semibold tracking-tight">
						Ask anything.
					</div>
					<div className="text-muted-foreground">
						This chat is saved in this browser only.
					</div>
				</div>
			) : (
				<div className="mx-auto flex w-full max-w-[760px] flex-col gap-6">
					{messages.map((message, index) =>
						message.role === "user" ? (
							<UserMessage
								key={message.id}
								text={message.content}
								busy={busy}
								onEdit={(text) => onEdit(index, text)}
							/>
						) : (
							<AssistantMessage
								key={message.id}
								message={message}
								stage={
									progress &&
									chat &&
									progress.chatId === chat.id &&
									index === messages.length - 1
										? progress.stage
										: null
								}
								onRegenerate={
									index === messages.length - 1 && !busy
										? () => onRegenerate(index)
										: undefined
								}
							/>
						),
					)}
				</div>
			)}
		</div>
	);
}
