import { KeyRound } from "lucide-react";
import { type FormEvent, useEffect, useRef, useState } from "react";
import { api, errorText } from "../lib/api";
import type { ChatConfig } from "../lib/config";
import { passkeysWork, signInWithPasskey } from "../lib/passkeys";

type Turnstile = {
	render(container: HTMLElement, options: Record<string, unknown>): string;
	reset(widgetId?: string): void;
};

/** Cloudflare Turnstile, drawn into the form once its script has loaded. */
function useTurnstile(siteKey: string) {
	const box = useRef<HTMLDivElement>(null);
	const widget = useRef<string | null>(null);
	const [token, setToken] = useState("");
	useEffect(() => {
		if (!siteKey) return;
		let timer = 0;
		const draw = () => {
			const turnstile = (window as unknown as { turnstile?: Turnstile })
				.turnstile;
			if (!turnstile || !box.current) {
				timer = window.setTimeout(draw, 200);
				return;
			}
			widget.current = turnstile.render(box.current, {
				sitekey: siteKey,
				theme: "auto",
				callback: (value: string) => setToken(value),
				"expired-callback": () => setToken(""),
			});
		};
		draw();
		return () => clearTimeout(timer);
	}, [siteKey]);
	const reset = () => {
		setToken("");
		const turnstile = (window as unknown as { turnstile?: Turnstile })
			.turnstile;
		if (widget.current) turnstile?.reset(widget.current);
	};
	return { box, token, reset };
}

export function AuthView({
	config,
	error,
	setError,
	onSignedIn,
}: {
	config: ChatConfig;
	error: string;
	setError: (message: string) => void;
	onSignedIn: () => void;
}) {
	const [email, setEmail] = useState("");
	const [key, setKey] = useState("");
	const [sent, setSent] = useState<{
		message: string;
		devLink?: string;
	} | null>(null);
	const [busy, setBusy] = useState(false);
	const turnstile = useTurnstile(config.turnstileSiteKey);
	const canPasskey = passkeysWork(config.passkeyHost);

	async function sendLink(event: FormEvent) {
		event.preventDefault();
		setError("");
		const response = await api("/chat/login", {
			email: email.trim(),
			captchaToken: turnstile.token || undefined,
		});
		// A check token works once.
		turnstile.reset();
		if (!response.ok) {
			setError(await errorText(response, "The link could not be sent."));
			return;
		}
		const body = (await response.json()) as {
			message?: string;
			devLink?: string;
		};
		setSent({
			message: body.message ?? "A sign-in link is on its way.",
			devLink: body.devLink,
		});
	}

	async function signInWithKey(event: FormEvent) {
		event.preventDefault();
		setError("");
		const response = await api("/chat/session", { apiKey: key.trim() });
		if (!response.ok) {
			setError(await errorText(response, "That key did not work."));
			return;
		}
		setKey("");
		onSignedIn();
	}

	async function passkey() {
		setError("");
		setBusy(true);
		try {
			await signInWithPasskey();
			onSignedIn();
		} catch (failure) {
			setError(
				failure instanceof Error
					? failure.message
					: "That passkey did not work.",
			);
		} finally {
			setBusy(false);
		}
	}

	const input =
		"h-[34px] w-full rounded-md border border-line-strong bg-field px-2.5 outline-none focus:border-fg";
	const button =
		"h-[34px] shrink-0 cursor-pointer whitespace-nowrap rounded-md border border-line-strong bg-field px-3 font-medium hover:border-fg disabled:cursor-default disabled:opacity-60";
	const primary =
		"border-invert bg-invert text-on-invert hover:border-invert hover:opacity-90";

	return (
		<section className="grid flex-1 place-items-center p-6">
			<div className="flex w-full max-w-[440px] flex-col gap-3.5">
				<div className="font-mono text-[11px] uppercase leading-none tracking-[0.06em] text-muted-foreground">
					Account
				</div>
				<h1 className="m-0 text-2xl font-semibold leading-tight tracking-tight">
					{config.encrypted
						? "Your browser checks the hardware before anything is sent"
						: "Sign in to chat"}
				</h1>
				{config.encrypted ? (
					<p className="m-0 text-muted-foreground">
						This page verifies the provider's hardware proof itself, then
						encrypts your prompts to it. Our server relays them without a key to
						read them.
						{config.search ? " Web lookups are not encrypted." : ""}
					</p>
				) : null}
				<p className="m-0 text-muted-foreground">{config.offer}</p>
				{sent ? (
					<div className="flex flex-col gap-2.5 rounded-md border border-line-strong p-3.5">
						<div className="font-mono text-[11px] uppercase leading-none tracking-[0.06em] text-muted-foreground">
							Check your email
						</div>
						<p className="m-0 text-muted-foreground">{sent.message}</p>
						{sent.devLink ? (
							<a
								className={`${button} ${primary} inline-flex items-center self-start no-underline`}
								href={sent.devLink}
							>
								Open the sign-in link (development mode)
							</a>
						) : null}
						<button
							className="cursor-pointer self-start border-0 bg-transparent p-0 text-xs text-muted-foreground underline underline-offset-2 hover:text-fg"
							type="button"
							onClick={() => setSent(null)}
						>
							Use another address
						</button>
					</div>
				) : (
					<div className="flex flex-col gap-3.5">
						{canPasskey ? (
							<div className="flex flex-col gap-3.5">
								<button
									className={`${button} inline-flex w-full items-center justify-center gap-2`}
									type="button"
									disabled={busy}
									onClick={passkey}
								>
									<KeyRound className="size-4" strokeWidth={1.7} aria-hidden />
									Sign in with a passkey
								</button>
								<div className="flex items-center gap-2.5 font-mono text-[11px] uppercase leading-none tracking-[0.06em] text-muted-foreground before:h-px before:flex-1 before:bg-line after:h-px after:flex-1 after:bg-line">
									or
								</div>
							</div>
						) : null}
						<form className="flex flex-col gap-1.5" onSubmit={sendLink}>
							<label className="text-xs text-muted-foreground" htmlFor="email">
								Email
							</label>
							<div className="flex gap-2 max-sm:flex-col">
								<input
									id="email"
									className={input}
									type="email"
									autoComplete="email"
									required
									placeholder="you@example.com"
									value={email}
									onChange={(event) => setEmail(event.target.value)}
								/>
								<button className={`${button} ${primary}`} type="submit">
									Email me a link
								</button>
							</div>
							{config.turnstileSiteKey ? (
								<div ref={turnstile.box} className="mt-1.5" />
							) : null}
							<p className="m-0 text-xs leading-snug text-muted-foreground">
								No password. New here? The link creates your account.
							</p>
						</form>
						<details>
							<summary className="cursor-pointer text-xs text-muted-foreground">
								Use an account key instead
							</summary>
							<form
								className="mt-2.5 flex flex-col gap-1.5"
								onSubmit={signInWithKey}
							>
								<label className="text-xs text-muted-foreground" htmlFor="key">
									Account key
								</label>
								<div className="flex gap-2 max-sm:flex-col">
									<input
										id="key"
										className={input}
										type="password"
										autoComplete="current-password"
										required
										placeholder="Paste your key"
										value={key}
										onChange={(event) => setKey(event.target.value)}
									/>
									<button className={button} type="submit">
										Sign in
									</button>
								</div>
							</form>
						</details>
					</div>
				)}
				<div className="min-h-5 text-[13px] text-warn" role="alert">
					{error}
				</div>
			</div>
		</section>
	);
}
