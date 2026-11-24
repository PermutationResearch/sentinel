import {
	MessageCircle,
	MoreHorizontal,
	PanelLeftClose,
	PanelLeftOpen,
	PencilLine,
	Pin,
	Settings,
	Trash2,
} from "lucide-react";
import {
	type PointerEvent as ReactPointerEvent,
	useEffect,
	useRef,
	useState,
} from "react";
import { PREF, readPref, writePref } from "../lib/storage";
import type { Chat } from "../lib/types";

const SIDE_DEFAULT = 272;
const SIDE_MIN = 220;
const SIDE_MAX = 400;
// Dragging the edge past half the minimum hides the sidebar; coming back past a
// slightly larger width in the same drag shows it again, so a pointer resting
// near the line cannot make it flicker.
const COLLAPSE_BELOW = 110;
const REOPEN_ABOVE = 130;

function useNarrow(): boolean {
	const query = "(max-width: 720px)";
	const [narrow, setNarrow] = useState(() => window.matchMedia(query).matches);
	useEffect(() => {
		const list = window.matchMedia(query);
		const update = () => setNarrow(list.matches);
		list.addEventListener("change", update);
		return () => list.removeEventListener("change", update);
	}, []);
	return narrow;
}

function useViewportWidth(): number {
	const [width, setWidth] = useState(() => window.innerWidth);
	useEffect(() => {
		const update = () => setWidth(window.innerWidth);
		window.addEventListener("resize", update);
		return () => window.removeEventListener("resize", update);
	}, []);
	return width;
}

type Menu = { chatId: string; left: number; top: number };

export type SidebarProps = {
	name: string;
	signedIn: boolean;
	chats: Chat[];
	activeId: string | null;
	streaming: boolean;
	allowance: { text: string; empty: boolean } | null;
	planLabel: string;
	privacy: { state: string; detail: string } | null;
	email: string | null;
	onSelect: (id: string) => void;
	onNew: () => void;
	onRename: (id: string, title: string) => void;
	onTogglePin: (id: string) => void;
	onDelete: (id: string) => void;
	onPlans: () => void;
	onSettings: () => void;
};

export function Sidebar(props: SidebarProps) {
	const narrow = useNarrow();
	const viewport = useViewportWidth();
	const [hidden, setHidden] = useState(
		() => readPref(PREF.sideHidden) === "hidden",
	);
	const [width, setWidth] = useState(() => {
		const saved = Number(readPref(PREF.sideWidth));
		return saved >= SIDE_MIN && saved <= SIDE_MAX ? saved : SIDE_DEFAULT;
	});
	const [drawer, setDrawer] = useState(false);
	const [drag, setDrag] = useState<{
		start: number;
		from: number;
		live: number;
		hidden: boolean;
		moved: boolean;
	} | null>(null);
	const [animating, setAnimating] = useState(false);
	const [ready, setReady] = useState(false);
	const [menu, setMenu] = useState<Menu | null>(null);
	const [renaming, setRenaming] = useState<{
		id: string;
		draft: string;
	} | null>(null);
	const drawerShift = useRef(0);
	const side = useRef<HTMLElement>(null);

	const maxWidth = Math.max(SIDE_MIN, Math.min(SIDE_MAX, viewport - 320));
	const shownWidth = narrow
		? width
		: drag && !drag.hidden
			? drag.live
			: Math.min(width, maxWidth);
	const collapsed = !narrow && (drag ? drag.hidden : hidden);

	// Animate only changes made after the page has drawn.
	useEffect(() => {
		const frame = requestAnimationFrame(() => setReady(true));
		return () => cancelAnimationFrame(frame);
	}, []);
	useEffect(
		() => writePref(PREF.sideHidden, hidden ? "hidden" : "shown"),
		[hidden],
	);
	useEffect(() => writePref(PREF.sideWidth, String(width)), [width]);
	useEffect(() => {
		if (!narrow) setDrawer(false);
	}, [narrow]);

	function setOpen(open: boolean) {
		setMenu(null);
		if (narrow) setDrawer(open);
		else setHidden(!open);
	}

	useEffect(() => {
		const onKey = (event: KeyboardEvent) => {
			if (event.key === "Escape" && drawer && !menu) setDrawer(false);
			// Cmd/Ctrl+B hides or shows the sidebar, as in Research Chat.
			if (
				(event.metaKey || event.ctrlKey) &&
				!event.altKey &&
				event.key.toLowerCase() === "b"
			) {
				event.preventDefault();
				if (narrow) setDrawer((open) => !open);
				else setHidden((value) => !value);
			}
		};
		document.addEventListener("keydown", onKey);
		return () => document.removeEventListener("keydown", onKey);
	}, [drawer, menu, narrow]);

	useEffect(() => {
		if (!menu) return;
		const close = () => setMenu(null);
		const onPointer = (event: PointerEvent) => {
			if (!(event.target as Element).closest?.("[data-chat-menu]")) close();
		};
		const onKey = (event: KeyboardEvent) => {
			if (event.key === "Escape") close();
		};
		document.addEventListener("pointerdown", onPointer);
		document.addEventListener("keydown", onKey);
		window.addEventListener("resize", close);
		return () => {
			document.removeEventListener("pointerdown", onPointer);
			document.removeEventListener("keydown", onKey);
			window.removeEventListener("resize", close);
		};
	}, [menu]);

	function pulse() {
		setAnimating(true);
		window.setTimeout(() => setAnimating(false), 240);
	}

	function edgeDown(event: ReactPointerEvent<HTMLDivElement>) {
		if (event.button !== 0) return;
		setMenu(null);
		const from = side.current?.getBoundingClientRect().width ?? width;
		event.currentTarget.setPointerCapture(event.pointerId);
		drawerShift.current = 0;
		setDrag({
			start: event.clientX,
			from,
			live: Math.max(SIDE_MIN, Math.min(width, from || width)),
			hidden,
			moved: false,
		});
		event.preventDefault();
	}

	function edgeMove(event: ReactPointerEvent<HTMLDivElement>) {
		if (!drag) return;
		const dx = event.clientX - drag.start;
		if (narrow) {
			// The drawer follows the finger to the left and shuts on release once it has gone far enough.
			drawerShift.current = Math.min(0, dx);
			if (side.current)
				side.current.style.transform = `translateX(${drawerShift.current}px)`;
			return;
		}
		const requested = drag.from + dx;
		const nextHidden = drag.hidden
			? requested <= REOPEN_ABOVE
			: requested < COLLAPSE_BELOW;
		if (nextHidden !== drag.hidden) pulse();
		setDrag({
			...drag,
			moved: drag.moved || Math.abs(dx) > 2,
			hidden: nextHidden,
			live: nextHidden
				? drag.live
				: Math.max(SIDE_MIN, Math.min(maxWidth, requested)),
		});
	}

	function edgeUp(cancelled = false) {
		if (!drag) return;
		const done = drag;
		setDrag(null);
		if (narrow) {
			if (side.current) side.current.style.transform = "";
			if (!cancelled && drawerShift.current < -Math.min(120, done.from * 0.3))
				setDrawer(false);
			return;
		}
		if (cancelled || !done.moved) return;
		setHidden(done.hidden);
		if (!done.hidden) setWidth(done.live);
	}

	const ordered = [
		...props.chats.filter((chat) => chat.pinned),
		...props.chats.filter((chat) => !chat.pinned),
	];
	const menuChat = menu
		? props.chats.find((chat) => chat.id === menu.chatId)
		: undefined;
	const itemClass =
		"flex h-7 w-full cursor-pointer items-center gap-2.5 rounded-[5px] border-0 bg-transparent px-2.5 text-left text-inherit hover:bg-menu-hover disabled:cursor-default disabled:opacity-45 [&_svg]:size-3.5 [&_svg]:text-side-icon";
	const transition =
		!ready || (drag && !animating)
			? ""
			: narrow
				? "transition-[transform,visibility] duration-200"
				: "transition-[margin-left] duration-200";

	return (
		<>
			<aside
				ref={side}
				aria-label="Chats"
				className={`z-[31] flex min-h-0 flex-col border-r border-side-line bg-side px-2 pb-2.5 pt-[17px] text-side-fg ease-[cubic-bezier(0.2,0.8,0.2,1)] ${transition} ${
					narrow
						? `fixed inset-y-0 left-0 w-[min(var(--w),85vw)] ${drawer ? "visible translate-x-0" : "invisible -translate-x-full"}`
						: `relative shrink-0 ${collapsed ? "invisible" : ""}`
				}`}
				style={
					narrow
						? ({ "--w": `${width}px` } as React.CSSProperties)
						: { width: shownWidth, marginLeft: collapsed ? -shownWidth : 0 }
				}
			>
				{(narrow ? drawer : !collapsed || drag) && props.signedIn ? (
					// A focusable window splitter: drag, double-click or arrow keys resize it.
					// biome-ignore lint/a11y/useSemanticElements: <hr> cannot take focus or pointer input
					<div
						role="separator"
						aria-orientation="vertical"
						aria-label="Resize sidebar"
						aria-valuemin={SIDE_MIN}
						aria-valuemax={SIDE_MAX}
						aria-valuenow={Math.min(width, maxWidth)}
						tabIndex={0}
						title="Drag to resize. Drag left to hide."
						className={`group absolute inset-y-0 z-[5] cursor-col-resize touch-none ${narrow ? "-right-6 w-6" : collapsed ? "-right-2.5 w-2.5" : "-right-[5px] w-2.5"}`}
						onPointerDown={edgeDown}
						onPointerMove={edgeMove}
						onPointerUp={() => edgeUp()}
						onPointerCancel={() => edgeUp(true)}
						onLostPointerCapture={() => edgeUp()}
						onDoubleClick={() => {
							setWidth(SIDE_DEFAULT);
							setHidden(false);
						}}
						onKeyDown={(event) => {
							if (
								narrow ||
								(event.key !== "ArrowLeft" && event.key !== "ArrowRight")
							)
								return;
							event.preventDefault();
							const left = event.key === "ArrowLeft";
							if (left && !hidden && width <= SIDE_MIN) setHidden(true);
							else if (!left && hidden) setHidden(false);
							else if (!hidden)
								setWidth(
									Math.max(
										SIDE_MIN,
										Math.min(maxWidth, width + (left ? -10 : 10)),
									),
								);
						}}
					>
						<span
							className={`absolute inset-y-0 w-px bg-transparent transition-colors group-hover:bg-side-muted group-focus-visible:bg-side-muted ${narrow ? "left-0" : "left-1"} ${drag ? "bg-side-muted" : ""}`}
						/>
					</div>
				) : null}
				<div className="flex items-center justify-between gap-2 pb-2">
					<div className="min-w-0 truncate px-1.5 text-sm font-semibold tracking-[-0.025em]">
						{props.name}
					</div>
					<button
						className="grid size-[26px] shrink-0 cursor-pointer place-items-center rounded-md border-0 bg-transparent p-[5px] text-side-muted hover:bg-side-hover hover:text-side-fg"
						type="button"
						aria-label="Hide sidebar"
						title="Hide sidebar"
						onClick={() => setOpen(false)}
					>
						<PanelLeftClose className="size-4" strokeWidth={1.6} aria-hidden />
					</button>
				</div>
				<div
					className={`flex min-h-0 flex-1 flex-col ${props.signedIn ? "" : "invisible"}`}
				>
					<button
						className="mb-3 mt-1 flex min-h-[38px] w-full cursor-pointer items-center gap-[9px] rounded-md border border-side-line bg-transparent px-3 py-[9px] text-left text-xs font-medium leading-tight text-side-fg hover:bg-side-hover"
						type="button"
						onClick={() => {
							props.onNew();
							if (narrow) setDrawer(false);
						}}
					>
						<PencilLine
							className="size-4 text-side-icon"
							strokeWidth={1.6}
							aria-hidden
						/>
						New chat
					</button>
					<div className="px-2 pb-1 pt-1.5 text-[11px] font-medium tracking-[0.03em] text-side-muted">
						Recent
					</div>
					<nav
						aria-label="Recent chats"
						className="flex min-h-0 flex-1 flex-col overflow-y-auto"
						onScroll={() => setMenu(null)}
					>
						{ordered.map((chat) => {
							const active = chat.id === props.activeId;
							if (renaming?.id === chat.id) {
								const finish = (save: boolean) => {
									const title = renaming.draft.trim();
									if (save && title && title !== chat.title)
										props.onRename(chat.id, title);
									setRenaming(null);
								};
								return (
									<input
										key={chat.id}
										// biome-ignore lint/a11y/noAutofocus: the rename field opens because the person asked to rename
										autoFocus
										aria-label="Chat name"
										maxLength={120}
										className="h-7 w-full rounded-[5px] border-0 bg-side-active px-3 text-xs text-side-fg outline outline-1 outline-side-line"
										value={renaming.draft}
										onFocus={(event) => event.currentTarget.select()}
										onChange={(event) =>
											setRenaming({ id: chat.id, draft: event.target.value })
										}
										onKeyDown={(event) => {
											if (event.key === "Enter") finish(true);
											else if (event.key === "Escape") {
												event.stopPropagation();
												finish(false);
											}
										}}
										onBlur={() => finish(true)}
									/>
								);
							}
							return (
								<div key={chat.id} className="group relative">
									<button
										type="button"
										title={chat.title}
										aria-current={active ? "true" : undefined}
										className={`flex h-7 w-full cursor-pointer items-center gap-2 rounded-[5px] border-0 pl-3 pr-[30px] text-left text-xs ${active ? "bg-side-active text-side-fg" : "bg-transparent text-side-item hover:bg-side-hover hover:text-side-fg"}`}
										onClick={() => {
											if (props.streaming) return;
											props.onSelect(chat.id);
											if (narrow) setDrawer(false);
										}}
									>
										{chat.pinned ? (
											<Pin
												className="size-3.5 shrink-0 text-side-muted"
												strokeWidth={1.6}
												aria-hidden
											/>
										) : (
											<MessageCircle
												className="size-3.5 shrink-0 text-side-icon"
												strokeWidth={1.6}
												aria-hidden
											/>
										)}
										<span className="min-w-0 truncate">{chat.title}</span>
									</button>
									<button
										type="button"
										data-chat-menu
										aria-label={`More actions for ${chat.title}`}
										aria-haspopup="menu"
										aria-expanded={menu?.chatId === chat.id}
										className={`absolute right-1 top-1/2 grid size-[22px] -translate-y-1/2 cursor-pointer place-items-center rounded-[5px] border-0 bg-transparent p-0 text-side-icon transition-opacity hover:bg-side-hover hover:text-side-fg group-hover:opacity-100 group-focus-within:opacity-100 ${menu?.chatId === chat.id ? "opacity-100" : "opacity-0"}`}
										onClick={(event) => {
											if (menu?.chatId === chat.id) {
												setMenu(null);
												return;
											}
											const box = event.currentTarget.getBoundingClientRect();
											setMenu({
												chatId: chat.id,
												left: Math.max(
													8,
													Math.min(box.left, window.innerWidth - 200),
												),
												top: box.bottom + 4,
											});
										}}
									>
										<MoreHorizontal
											className="size-4"
											strokeWidth={2.4}
											aria-hidden
										/>
									</button>
								</div>
							);
						})}
					</nav>
					<div className="mt-2 flex flex-col gap-2 border-t border-side-line px-2 pb-0.5 pt-3">
						{props.allowance ? (
							<div
								className={`text-xs leading-snug ${props.allowance.empty ? "text-warn" : ""}`}
								aria-live="polite"
							>
								{props.allowance.text}
							</div>
						) : null}
						<div className="flex justify-between gap-2 text-xs">
							<span>{props.planLabel}</span>
							<button
								className="cursor-pointer border-0 bg-transparent p-0 text-xs text-side-muted underline underline-offset-2 hover:text-side-fg"
								type="button"
								onClick={props.onPlans}
							>
								Plans
							</button>
						</div>
						{props.privacy ? (
							<div
								className={`text-xs leading-snug [overflow-wrap:anywhere] ${props.privacy.state === "failed" ? "text-warn" : props.privacy.state === "checking" ? "text-side-muted" : ""}`}
								aria-live="polite"
							>
								{props.privacy.state === "verified" ? "● " : ""}
								{props.privacy.detail}
							</div>
						) : null}
						<div className="-mx-1 mt-0.5 flex items-center gap-2">
							<span
								className="grid size-5 shrink-0 place-items-center rounded-full bg-invert text-[11px] font-semibold uppercase leading-none text-on-invert"
								aria-hidden
							>
								{(props.email ?? "?").charAt(0)}
							</span>
							<span className="min-w-0 flex-1 truncate text-xs text-side-muted">
								{props.email ?? "Signed in"}
							</span>
							<button
								className="grid size-[26px] shrink-0 cursor-pointer place-items-center rounded-md border-0 bg-transparent p-[5px] text-side-muted hover:bg-side-hover hover:text-side-fg"
								type="button"
								aria-label="Settings"
								title="Settings"
								onClick={() => {
									setMenu(null);
									if (narrow) setDrawer(false);
									props.onSettings();
								}}
							>
								<Settings className="size-4" strokeWidth={1.6} aria-hidden />
							</button>
						</div>
					</div>
				</div>
			</aside>
			{narrow && drawer ? (
				<div
					className="fixed inset-0 z-30 bg-black/40"
					onClick={() => setOpen(false)}
					aria-hidden
				/>
			) : null}
			{props.signedIn && (narrow || collapsed) ? (
				<button
					className="fixed left-3 top-2.5 z-[5] grid size-[26px] cursor-pointer place-items-center rounded-md border-0 bg-transparent p-[5px] text-muted-foreground hover:bg-line hover:text-fg"
					type="button"
					aria-label="Show sidebar"
					title="Show sidebar"
					onClick={() => setOpen(true)}
				>
					<PanelLeftOpen className="size-4" strokeWidth={1.6} aria-hidden />
				</button>
			) : null}
			{menu && menuChat ? (
				<div
					role="menu"
					data-chat-menu
					aria-label={`Actions for ${menuChat.title}`}
					className="fixed z-40 min-w-[184px] rounded-lg border border-menu-line bg-menu p-1 text-[13px] text-side-fg shadow-[0_10px_30px_rgba(0,0,0,0.3)]"
					style={{ left: menu.left, top: menu.top }}
				>
					<button
						role="menuitem"
						type="button"
						className={itemClass}
						onClick={() => {
							setMenu(null);
							setRenaming({ id: menuChat.id, draft: menuChat.title });
						}}
					>
						<PencilLine strokeWidth={1.7} aria-hidden />
						Rename
					</button>
					<button
						role="menuitem"
						type="button"
						className={itemClass}
						onClick={() => {
							setMenu(null);
							props.onTogglePin(menuChat.id);
						}}
					>
						<Pin strokeWidth={1.7} aria-hidden />
						{menuChat.pinned ? "Unpin" : "Pin"}
					</button>
					<div className="mx-1.5 my-1 h-px bg-menu-line" />
					<button
						role="menuitem"
						type="button"
						// A chat that is still answering cannot be deleted. Deleting is undone from its toast.
						disabled={props.streaming && menuChat.id === props.activeId}
						className={`${itemClass} text-danger hover:bg-danger-hover [&_svg]:text-current`}
						onClick={() => {
							setMenu(null);
							props.onDelete(menuChat.id);
						}}
					>
						<Trash2 strokeWidth={1.7} aria-hidden />
						Delete
					</button>
				</div>
			) : null}
		</>
	);
}
