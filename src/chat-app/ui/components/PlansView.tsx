import { CircleCheck } from "lucide-react";
import { useState } from "react";
import { api } from "../lib/api";
import type { Allowance, Plan, PlanList } from "../lib/types";

/** Under a fifth of the day's prompts left counts as running low. */
const LOW_SHARE = 0.2;

/** One plain line per plan; the cards carry the facts. */
function blurb(plan: Plan): string {
	if (plan.monthlyPrice === 0) return "To try it out, with no card.";
	return plan.promptsPerDay >= 100
		? "For heavy daily use."
		: "For everyday use.";
}

export function PlansView({
	plans,
	allowance,
	search,
	encrypted,
	onBack,
	onApplied,
}: {
	plans: PlanList | null;
	allowance: Allowance | null;
	/** This server can search the web; searches follow the plan's daily size. */
	search: boolean;
	/** Chats are encrypted in the browser for verified hardware. */
	encrypted: boolean;
	onBack: () => void;
	onApplied: () => void;
}) {
	const [error, setError] = useState("");
	const [busy, setBusy] = useState<string | null>(null);

	async function goTo(path: string, body: unknown, key: string) {
		setError("");
		setBusy(key);
		const response = await api(path, body);
		const result = (await response.json().catch(() => ({}))) as {
			url?: string;
			applied?: boolean;
			error?: unknown;
		};
		setBusy(null);
		if (!response.ok) {
			setError(
				typeof result.error === "string" ? result.error : "That did not work.",
			);
			return;
		}
		// Stripe's own page; it sends the browser back here afterwards.
		if (result.url) location.assign(result.url);
		else if (result.applied) onApplied();
	}

	const list = plans?.plans ?? [];
	const current = list.find((plan) => plan.id === plans?.current) ?? null;
	const subscribed = current ? current.monthlyPrice > 0 : false;
	// The card one step above the current plan stands out, as the next step up.
	const next =
		list
			.filter((plan) => plan.monthlyPrice > (current?.monthlyPrice ?? -1))
			.sort((a, b) => a.monthlyPrice - b.monthlyPrice)[0] ?? null;

	const share =
		allowance && allowance.limit > 0
			? Math.max(0, Math.min(1, allowance.remaining / allowance.limit))
			: null;
	const low = share !== null && share <= LOW_SHARE;

	const features = (plan: Plan): string[] => [
		`${plan.promptsPerDay} prompts a day`,
		...(search ? [`${plan.promptsPerDay} web searches a day`] : []),
		...(encrypted ? ["Encrypted for hardware your browser checks"] : []),
		"Saved in this browser only",
	];

	function choice(plan: Plan): { label: string; disabled: boolean } {
		if (!plans) return { label: "", disabled: true };
		if (plan.id === plans.current)
			return { label: "Your plan", disabled: true };
		// Changing or cancelling a subscription happens on Stripe's page.
		if (subscribed && !plans.devMode)
			return { label: "Change in Manage subscription", disabled: true };
		if (plan.monthlyPrice === 0 && !plans.devMode)
			return { label: "Included", disabled: true };
		return { label: `Choose ${plan.name}`, disabled: false };
	}

	return (
		<section className="flex-1 overflow-y-auto px-6 pb-10 pt-10 max-md:px-4 max-md:pt-14">
			<div className="mx-auto flex w-full max-w-[1000px] flex-col items-center">
				<div className="text-sm font-medium">Plans</div>
				<h1 className="m-0 mt-3 text-center text-2xl font-normal tracking-tight text-muted-foreground max-md:text-xl">
					Pick the plan that fits how much you chat.
				</h1>
				{allowance && share !== null ? (
					<p className="m-0 mt-3 text-[13px] text-muted-foreground">
						Today{" "}
						<strong className="font-semibold text-fg">
							{allowance.remaining}
						</strong>{" "}
						of {allowance.limit} prompts left
						{low ? (
							<span className="text-danger">
								{" "}
								· {allowance.remaining === 0 ? "used up" : "running low"}
							</span>
						) : null}
					</p>
				) : null}

				<div className="mt-9 grid w-full grid-cols-1 gap-4 md:grid-cols-3">
					{list.map((plan) => {
						const lead = plan.id === next?.id;
						const mine = plan.id === plans?.current;
						const { label, disabled } = choice(plan);
						return (
							<div
								key={plan.id}
								className={`flex flex-col items-center rounded-xl border bg-panel px-5 pb-5 pt-6 text-center ${lead ? "border-fg/80" : "border-line"}`}
							>
								<div className="flex items-center gap-1.5">
									<span
										className={`rounded-full px-2.5 py-0.5 text-xs font-medium ${lead ? "bg-fg text-bg" : "bg-muted text-fg"}`}
									>
										{plan.name}
									</span>
									{mine ? (
										<span className="rounded-full bg-muted px-2.5 py-0.5 text-xs font-medium text-fg">
											Your plan
										</span>
									) : null}
								</div>
								<div className="mt-4 text-2xl font-medium tracking-tight">
									${plan.monthlyPrice}
									<span className="text-2xl">/month</span>
								</div>
								<p className="m-0 mt-2 text-sm text-muted-foreground">
									{blurb(plan)}
								</p>
								<div className="my-5 h-px w-full bg-line" />
								<ul className="m-0 flex w-full flex-1 list-none flex-col gap-3 p-0 text-left text-sm">
									{features(plan).map((line) => (
										<li key={line} className="flex items-center gap-2.5">
											<CircleCheck
												className="size-4 shrink-0 text-muted-foreground"
												strokeWidth={1.6}
												aria-hidden
											/>
											{line}
										</li>
									))}
								</ul>
								<button
									className={`mt-6 h-10 w-full cursor-pointer rounded-lg border-0 text-sm font-medium disabled:cursor-default ${lead && !disabled ? "bg-fg text-bg hover:opacity-90" : "bg-muted text-fg hover:bg-accent disabled:opacity-60 disabled:hover:bg-muted"}`}
									type="button"
									disabled={disabled || busy !== null}
									onClick={() =>
										void goTo(
											"/chat/billing/checkout",
											{ plan: plan.id },
											plan.id,
										)
									}
								>
									{label}
								</button>
							</div>
						);
					})}
				</div>

				<div className="mt-6 flex flex-wrap items-center justify-center gap-2">
					{plans?.canManage ? (
						<button
							className="h-9 cursor-pointer rounded-full border border-line-strong bg-transparent px-4 text-[13px] text-fg hover:bg-muted disabled:cursor-default disabled:opacity-50"
							type="button"
							disabled={busy !== null}
							onClick={() => void goTo("/chat/billing/portal", {}, "portal")}
						>
							Manage subscription
						</button>
					) : null}
					<button
						className="h-9 cursor-pointer rounded-full border border-line-strong bg-transparent px-4 text-[13px] text-fg hover:bg-muted"
						type="button"
						onClick={onBack}
					>
						Back to chat
					</button>
				</div>
				<p className="m-0 mt-4 text-center text-xs leading-snug text-muted-foreground">
					{plans?.devMode
						? "Development mode: choosing a plan switches it at once, with no payment."
						: encrypted
							? "Payment is handled by Stripe. Your chats are not linked to your payment and stay encrypted."
							: "Payment is handled by Stripe. Your chats are not linked to your payment."}
				</p>
				<div className="min-h-5 pt-1 text-[13px] text-warn" role="alert">
					{error}
				</div>
			</div>
		</section>
	);
}
