import {
	Database,
	KeyRound,
	Shield,
	SlidersHorizontal,
	User,
	X,
} from "lucide-react";
import { type ReactNode, useEffect, useRef, useState } from "react";
import { api, errorText } from "../lib/api";
import type { ChatConfig } from "../lib/config";
import { forgetPasskey, passkeysWork } from "../lib/passkeys";
import type { PrivacyState } from "../lib/secure";
import type { PasskeyInfo } from "../lib/types";

export type Section =
	| "account"
	| "general"
	| "personalization"
	| "safeguards"
	| "data";
export type Theme = "system" | "light" | "dark";

const SECTIONS: { id: Section; label: string; Icon?: typeof User }[] = [
	{ id: "account", label: "Account" },
	{ id: "general", label: "General", Icon: SlidersHorizontal },
	{ id: "personalization", label: "Personalization", Icon: User },
	{ id: "safeguards", label: "Safeguards", Icon: Shield },
	{ id: "data", label: "Data", Icon: Database },
];

const shortDate = (ms: number) =>
	new Date(ms).toLocaleDateString(undefined, {
		year: "numeric",
		month: "short",
		day: "numeric",
	});

function Row({ children }: { children: ReactNode }) {
	return (
		<div className="flex items-center justify-between gap-4 border-b border-line py-3.5 max-md:flex-wrap">
			{children}
		</div>
	);
}
function Block({ children }: { children: ReactNode }) {
	return (
		<div className="flex flex-col gap-2 border-b border-line py-3.5">
			{children}
		</div>
	);
}
const fine = "m-0 text-xs leading-snug text-muted-foreground";
const button =
	"h-[34px] shrink-0 cursor-pointer whitespace-nowrap rounded-md border border-line-strong bg-field px-3 font-medium hover:border-fg disabled:cursor-default disabled:opacity-60";

export function SettingsDialog({
	open,
	section,
	setSection,
	onClose,
	config,
	email,
	planText,
	theme,
	setTheme,
	enterSends,
	setEnterSends,
	instructions,
	saveInstructions,
	privacy,
	passkeyVersion,
	onPlans,
	onSignOut,
	onAddPasskey,
	onPasskeyRemoved,
	onExport,
	onDeleteAll,
	onAccountDeleted,
}: {
	open: boolean;
	section: Section;
	setSection: (section: Section) => void;
	onClose: () => void;
	config: ChatConfig;
	email: string | null;
	planText: string;
	theme: Theme;
	setTheme: (theme: Theme) => void;
	enterSends: boolean;
	setEnterSends: (on: boolean) => void;
	instructions: string;
	saveInstructions: (text: string) => void;
	privacy: PrivacyState;
	/** Changes when a passkey was added elsewhere, so the list reloads. */
	passkeyVersion: number;
	onPlans: () => void;
	onSignOut: () => void;
	onAddPasskey: () => void;
	onPasskeyRemoved: () => void;
	onExport: () => void;
	onDeleteAll: () => void;
	/** The server deleted the account; the page clears this browser's copy. */
	onAccountDeleted: () => void;
}) {
	const dialog = useRef<HTMLDialogElement>(null);
	const [passkeys, setPasskeys] = useState<PasskeyInfo[] | null>(null);
	const [passkeyError, setPasskeyError] = useState("");
	const [confirmEmail, setConfirmEmail] = useState("");
	const [deleting, setDeleting] = useState(false);
	const [deleteError, setDeleteError] = useState("");
	const confirmed =
		Boolean(email) &&
		confirmEmail.trim().toLowerCase() === email?.toLowerCase();

	async function deleteAccount() {
		setDeleting(true);
		setDeleteError("");
		try {
			const response = await api("/chat/account/delete", {
				confirmEmail: confirmEmail.trim(),
			});
			if (!response.ok) {
				setDeleteError(
					await errorText(response, "The account could not be deleted"),
				);
				return;
			}
			setConfirmEmail("");
			onAccountDeleted();
		} catch {
			setDeleteError("The account could not be deleted; check your connection");
		} finally {
			setDeleting(false);
		}
	}
	const [armed, setArmed] = useState<string | null>(null);
	const [draft, setDraft] = useState(instructions);
	const [saved, setSaved] = useState("");
	const canPasskey = passkeysWork(config.passkeyHost);

	useEffect(() => {
		const box = dialog.current;
		if (!box) return;
		if (open && !box.open) box.showModal();
		if (!open && box.open) box.close();
	}, [open]);
	useEffect(() => setDraft(instructions), [instructions]);
	// Reloads when a passkey is added elsewhere (passkeyVersion changes).
	// biome-ignore lint/correctness/useExhaustiveDependencies: passkeyVersion is the reload trigger
	useEffect(() => {
		if (!open || section !== "account") return;
		void (async () => {
			const response = await api("/chat/passkeys");
			if (response.ok)
				setPasskeys(
					((await response.json()) as { passkeys: PasskeyInfo[] }).passkeys,
				);
		})();
	}, [open, section, passkeyVersion]);

	async function removePasskey(id: string) {
		if (armed !== id) {
			setArmed(id);
			return;
		}
		setArmed(null);
		const gone = await api(
			`/chat/passkeys/${encodeURIComponent(id)}`,
			undefined,
			undefined,
			"DELETE",
		);
		if (!gone.ok) {
			setPasskeyError(
				await errorText(gone, "The passkey could not be removed."),
			);
			return;
		}
		forgetPasskey(config.passkeyHost, id);
		setPasskeys((list) => list?.filter((passkey) => passkey.id !== id) ?? null);
		onPasskeyRemoved();
	}

	const title = SECTIONS.find((item) => item.id === section)?.label ?? "";
	return (
		// Escape closes the dialog natively; the backdrop click is a pointer convenience on top.
		// biome-ignore lint/a11y/useKeyWithClickEvents: Escape already closes it from the keyboard
		<dialog
			ref={dialog}
			aria-labelledby="settings-title"
			className="m-auto h-[min(600px,calc(100dvh-32px))] w-[min(820px,calc(100vw-32px))] rounded-xl border border-line-strong bg-bg p-0 text-fg shadow-[0_10px_30px_rgba(0,0,0,0.3)] backdrop:bg-black/50 max-md:h-dvh max-md:max-h-dvh max-md:w-screen max-md:max-w-[100vw] max-md:rounded-none max-md:border-0"
			onClose={onClose}
			onClick={(event) => {
				// A click on the dimmed backdrop lands on the dialog itself.
				if (event.target === event.currentTarget) onClose();
			}}
		>
			<div className="flex h-full max-md:flex-col">
				<nav
					aria-label="Settings sections"
					className="flex w-56 shrink-0 flex-col gap-0.5 overflow-y-auto border-r border-side-line bg-side px-2 py-4 max-md:w-auto max-md:flex-row max-md:gap-1 max-md:overflow-x-auto max-md:border-b max-md:border-r-0 max-md:py-2.5"
				>
					<h2
						id="settings-title"
						className="m-0 mb-2.5 px-3 text-sm font-semibold tracking-[-0.01em] text-side-fg max-md:hidden"
					>
						Settings
					</h2>
					{SECTIONS.map(({ id, label, Icon }) => (
						<button
							key={id}
							type="button"
							aria-current={section === id ? "page" : undefined}
							className={`flex h-10 w-full cursor-pointer items-center gap-2.5 rounded-[10px] border-0 px-3 text-left text-sm max-md:h-9 max-md:w-auto max-md:shrink-0 ${section === id ? "bg-side-active font-medium text-side-fg" : "bg-transparent text-side-item hover:bg-side-hover hover:text-side-fg"}`}
							onClick={() => setSection(id)}
						>
							{Icon ? (
								<Icon
									className={`size-5 shrink-0 ${section === id ? "text-side-fg" : "text-side-icon"}`}
									strokeWidth={1.6}
									aria-hidden
								/>
							) : (
								<span
									className="grid size-5 shrink-0 place-items-center rounded-full bg-invert text-[11px] font-semibold uppercase leading-none text-on-invert"
									aria-hidden
								>
									{(email ?? "?").charAt(0)}
								</span>
							)}
							{label}
						</button>
					))}
				</nav>
				<div className="min-w-0 flex-1 overflow-y-auto px-7 pb-7 pt-[18px] max-md:px-4">
					<div className="flex items-center justify-between gap-3 pb-2">
						<h3 className="m-0 text-lg font-semibold tracking-[-0.015em]">
							{title}
						</h3>
						<button
							className="grid size-[26px] cursor-pointer place-items-center rounded-md border-0 bg-transparent p-[5px] text-muted-foreground hover:bg-line hover:text-fg"
							type="button"
							aria-label="Close settings"
							title="Close"
							onClick={onClose}
						>
							<X className="size-4" aria-hidden />
						</button>
					</div>
					{section === "account" ? (
						<div>
							<Row>
								<div>
									<div className="font-medium">Email</div>
									<div className="text-[13px] text-muted-foreground [overflow-wrap:anywhere]">
										{email ?? "No email on this account"}
									</div>
								</div>
							</Row>
							<Row>
								<div>
									<div className="font-medium">Plan</div>
									<div className="text-[13px] text-muted-foreground">
										{planText}
									</div>
								</div>
								<button className={button} type="button" onClick={onPlans}>
									See plans
								</button>
							</Row>
							<Block>
								<div className="font-medium">Passkeys</div>
								<p className={fine}>
									Sign in without an emailed link. Your password manager or
									device keeps the passkey: Google Password Manager, iCloud
									Keychain, 1Password or a security key. We keep only its public
									key, which cannot be used to sign in.
								</p>
								{passkeys && passkeys.length > 0 ? (
									<ul className="m-0 flex list-none flex-col gap-1.5 p-0">
										{passkeys.map((passkey) => (
											<li
												key={passkey.id}
												className="flex items-center justify-between gap-3 rounded-lg border border-line px-3 py-2.5"
											>
												<div>
													<div>
														{passkey.synced
															? "Synced passkey"
															: "Passkey on one device"}
													</div>
													<div className={`${fine} mt-0.5`}>
														Added {shortDate(passkey.createdAt)} ·{" "}
														{passkey.lastUsedAt
															? `last used ${shortDate(passkey.lastUsedAt)}`
															: "not used yet"}
													</div>
												</div>
												<button
													className={`${button} text-danger hover:border-danger`}
													type="button"
													onClick={() => void removePasskey(passkey.id)}
												>
													{armed === passkey.id
														? "Click again to remove"
														: "Remove"}
												</button>
											</li>
										))}
									</ul>
								) : null}
								{canPasskey ? (
									<div>
										<button
											className={`${button} inline-flex items-center gap-2`}
											type="button"
											onClick={onAddPasskey}
										>
											<KeyRound
												className="size-4"
												strokeWidth={1.7}
												aria-hidden
											/>
											Add a passkey
										</button>
									</div>
								) : (
									<p className={fine}>
										This browser cannot use passkeys on this page.
									</p>
								)}
								<div className="min-h-5 text-[13px] text-warn" role="alert">
									{passkeyError}
								</div>
							</Block>
							<Row>
								<div className="font-medium">Sign out of this browser</div>
								<button className={button} type="button" onClick={onSignOut}>
									Sign out
								</button>
							</Row>
							<Block>
								<div className="font-medium">Delete account</div>
								<p className={fine}>
									Deletes your account for good: your email address, passkeys,
									sign-in sessions, two-factor codes, any saved card, and the
									chats saved in this browser. The account&apos;s activity
									record goes 30 days later. Security logs keep only a random
									account number, never your email, for up to two years, and
									Stripe keeps past invoices. Cancel a paid plan first.
								</p>
								{email ? (
									<div className="flex items-center gap-2 max-md:flex-wrap">
										<input
											className="h-[34px] min-w-0 flex-1 rounded-md border border-line-strong bg-field px-3 outline-none focus:border-fg"
											type="email"
											autoComplete="off"
											placeholder={email}
											aria-label="Type your email address to confirm"
											value={confirmEmail}
											onChange={(event) => setConfirmEmail(event.target.value)}
										/>
										<button
											className={`${button} text-danger hover:border-danger`}
											type="button"
											disabled={!confirmed || deleting}
											onClick={() => void deleteAccount()}
										>
											{deleting ? "Deleting…" : "Delete account"}
										</button>
									</div>
								) : (
									<p className={fine}>
										This account has no email address to confirm with; contact
										support to delete it.
									</p>
								)}
								<div className="min-h-5 text-[13px] text-warn" role="alert">
									{deleteError}
								</div>
							</Block>
						</div>
					) : null}
					{section === "general" ? (
						<div>
							<Row>
								<div className="font-medium" id="theme-label">
									Theme
								</div>
								<fieldset
									className="m-0 inline-flex rounded-lg border border-line-strong p-0.5"
									aria-labelledby="theme-label"
								>
									{(["system", "light", "dark"] as const).map((value) => (
										<label
											key={value}
											className={`relative cursor-pointer rounded-md px-3 py-[5px] text-[13px] capitalize has-[:focus-visible]:outline has-[:focus-visible]:outline-2 has-[:focus-visible]:outline-fg ${theme === value ? "bg-invert text-on-invert" : ""}`}
										>
											<input
												className="pointer-events-none absolute opacity-0"
												type="radio"
												name="theme"
												value={value}
												checked={theme === value}
												onChange={() => setTheme(value)}
											/>
											{value}
										</label>
									))}
								</fieldset>
							</Row>
							<Row>
								<div>
									<label className="font-medium" htmlFor="enter-sends">
										Send with Enter
									</label>
									<div className={fine}>
										When off, Enter starts a new line and Cmd or Ctrl+Enter
										sends.
									</div>
								</div>
								<input
									id="enter-sends"
									className="size-[18px] cursor-pointer accent-fg"
									type="checkbox"
									checked={enterSends}
									onChange={(event) => setEnterSends(event.target.checked)}
								/>
							</Row>
						</div>
					) : null}
					{section === "personalization" ? (
						<Block>
							<label className="font-medium" htmlFor="instructions">
								Custom instructions
							</label>
							<p className={fine}>
								{config.encrypted
									? "Sent at the start of every chat, so you do not have to repeat yourself. Saved in this browser only, and encrypted with your prompts."
									: "Sent at the start of every chat, so you do not have to repeat yourself. Saved in this browser only; our server passes it to the model and keeps none of it."}
							</p>
							<textarea
								id="instructions"
								rows={7}
								maxLength={1500}
								className="min-h-[140px] resize-y rounded-md border border-line-strong bg-field px-3 py-2.5 leading-normal outline-none focus:border-fg"
								placeholder="For example: I am a nurse in Montréal. Keep answers short and use metric units."
								value={draft}
								onChange={(event) => {
									setDraft(event.target.value);
									setSaved("");
								}}
							/>
							<div className="flex items-center justify-between gap-3">
								<span className={fine}>{draft.length} / 1500</span>
								<button
									className={`${button} border-invert bg-invert text-on-invert hover:border-invert hover:opacity-90`}
									type="button"
									onClick={() => {
										const text = draft.trim();
										saveInstructions(text);
										setDraft(text);
										setSaved(
											text
												? "Saved. Your next message includes them."
												: "Cleared.",
										);
									}}
								>
									Save
								</button>
							</div>
							<div className={fine} role="status">
								{saved}
							</div>
						</Block>
					) : null}
					{section === "safeguards" ? (
						<div>
							{config.encrypted ? (
								<Block>
									<div className="font-medium">Hardware check</div>
									<div
										className={`text-xs [overflow-wrap:anywhere] ${privacy.state === "failed" ? "text-warn" : privacy.state === "checking" ? "text-muted-foreground" : ""}`}
										aria-live="polite"
									>
										{privacy.state === "verified" ? "● " : ""}
										{privacy.detail}
									</div>
									{privacy.state === "verified" ? (
										<>
											<dl className="my-1 grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-1 text-xs">
												{privacy.connection.facts.map(([label, value]) => (
													<div key={label} className="contents">
														<dt className="text-muted-foreground">{label}</dt>
														<dd className="m-0 font-mono [overflow-wrap:anywhere]">
															{value}
														</dd>
													</div>
												))}
											</dl>
											<p className={fine}>{privacy.connection.checked}</p>
											<p className={fine}>{privacy.connection.notChecked}</p>
										</>
									) : null}
								</Block>
							) : null}
							<Block>
								<div className="font-medium">Where your chats are kept</div>
								<p className={fine}>
									{config.encrypted
										? "Chats are saved in this browser only, and are not encrypted on this device: anyone who can open this browser profile could read them. Prompts and replies are encrypted for the trip; our server relays them without a key to read them."
										: "Chats are saved in this browser only, and are not encrypted on this device: anyone who can open this browser profile could read them. Our server keeps no prompts or replies."}
								</p>
							</Block>
						</div>
					) : null}
					{section === "data" ? (
						<div>
							<Row>
								<div>
									<div className="font-medium">Download your chats</div>
									<div className={fine}>
										A JSON file of every chat saved in this browser.
									</div>
								</div>
								<button className={button} type="button" onClick={onExport}>
									Download
								</button>
							</Row>
							<Row>
								<div>
									<div className="font-medium">
										Delete chats from this browser
									</div>
									<div className={fine}>
										They are not kept anywhere else. You can undo right after.
									</div>
								</div>
								<button
									className={`${button} text-danger hover:border-danger`}
									type="button"
									onClick={() => {
										if (armed !== "all") {
											setArmed("all");
											return;
										}
										setArmed(null);
										onDeleteAll();
									}}
								>
									{armed === "all" ? "Click again to delete" : "Delete all"}
								</button>
							</Row>
						</div>
					) : null}
				</div>
			</div>
		</dialog>
	);
}
