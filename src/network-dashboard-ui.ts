import type { NetworkOverview, ThreatFeedEntry } from "./network-dashboard.js";
import type { ObsEvent } from "./observability.js";

export type ReputationNetworkView = "traffic" | "network" | "threats";

function esc(value: unknown): string {
	return String(value ?? "").replace(
		/[&<>"']/g,
		(character) =>
			({
				"&": "&amp;",
				"<": "&lt;",
				">": "&gt;",
				'"': "&quot;",
				"'": "&#39;",
			})[character] as string,
	);
}

function fmtNum(value: number): string {
	return value.toLocaleString("en-US");
}

function fmtUsd(value: number): string {
	return value >= 1 ? `$${value.toFixed(2)}` : `$${value.toFixed(4)}`;
}

function timeAgo(value: string | number): string {
	const timestamp =
		typeof value === "number" ? value : new Date(value).getTime();
	const minutes = Math.floor((Date.now() - timestamp) / 60_000);
	if (minutes < 1) return "just now";
	if (minutes < 60) return `${minutes}m ago`;
	const hours = Math.floor(minutes / 60);
	if (hours < 24) return `${hours}h ago`;
	return `${Math.floor(hours / 24)}d ago`;
}

function signalTypeLabel(type: string): string {
	const labels: Record<string, string> = {
		"block-injection": "Prompt injection",
		"block-reputation": "Reputation threshold",
		"block-output-scan": "Output exfiltration",
		"block-threat-intel": "Threat intelligence",
		"block-rate-limit": "Abusive velocity",
		"flag-behavioral": "Behavioral anomaly",
		"flag-entity": "Entity risk",
		"trap-confirmed": "Trap confirmed",
	};
	return labels[type] ?? type.replaceAll("-", " ");
}

function decisionLabel(decision: string): string {
	return decision.replaceAll("-", " ");
}

function decisionTone(decision: string): string {
	if (decision === "allowed") return "is-trusted";
	if (decision.startsWith("blocked") || decision === "quota-exhausted")
		return "is-blocked";
	return "is-review";
}

function severityTone(severity: string): string {
	if (severity === "critical" || severity === "high") return "is-blocked";
	if (severity === "medium") return "is-review";
	return "is-muted";
}

function viewHref(clientId: string, view: ReputationNetworkView): string {
	return `/network/overview?clientId=${encodeURIComponent(clientId)}&view=${view}`;
}

function eventActor(event: ObsEvent): string {
	return event.agentId === undefined
		? "Unbound request"
		: `Agent ${event.agentId}`;
}

export function renderNetworkDashboardHtml(
	data: NetworkOverview,
	threats: ThreatFeedEntry[],
	companyName: string,
	input: {
		clientId: string;
		view?: string;
		liveEvents: ObsEvent[];
	},
): string {
	const allowedViews: ReputationNetworkView[] = [
		"traffic",
		"network",
		"threats",
	];
	const view = allowedViews.includes(input.view as ReputationNetworkView)
		? (input.view as ReputationNetworkView)
		: "traffic";
	const { federation, tenantValue, economics } = data;
	const liveEvents = input.liveEvents.slice(0, 40);
	const blockedEvents = liveEvents.filter((event) =>
		event.decision.startsWith("blocked"),
	);
	const allowedEvents = liveEvents.filter(
		(event) => event.decision === "allowed",
	);
	const challengedEvents = liveEvents.filter((event) =>
		["challenge", "observe-injection", "observe-reputation"].includes(
			event.decision,
		),
	);
	const latencyValues = liveEvents
		.map((event) => event.trustDecisionLatencyMs ?? event.latencyMs)
		.sort((left, right) => left - right);
	const p95Latency = latencyValues.length
		? latencyValues[Math.max(0, Math.ceil(latencyValues.length * 0.95) - 1)]
		: null;

	const liveRows = liveEvents.length
		? liveEvents
				.map((event) => {
					const reasons = event.reasonCodes?.length
						? event.reasonCodes
								.slice(0, 3)
								.map((reason) => `<span class="rn-code">${esc(reason)}</span>`)
								.join("")
						: `<span class="rn-code rn-code--muted">policy clear</span>`;
					const receiptId = event.receipt?.payload.receipt_id;
					return `<li class="rn-event">
						<div class="rn-actor-mark ${decisionTone(event.decision)}">${event.agentId ?? "—"}</div>
						<div class="rn-event-main"><div><strong>${esc(eventActor(event))}</strong><span class="rn-pill ${decisionTone(event.decision)}">${esc(decisionLabel(event.decision))}</span></div><p>${reasons}</p></div>
						<div class="rn-score"><span>Reputation</span><strong>${event.repScore ?? "—"}</strong><small>${esc(event.repTier ?? "unscored")}</small></div>
						<div class="rn-proof"><span>${receiptId ? `receipt ${esc(receiptId.slice(0, 12))}…` : "receipt unavailable"}</span><small>${event.trustDecisionLatencyMs ?? event.latencyMs}ms · ${timeAgo(event.at)}</small></div>
					</li>`;
				})
				.join("")
		: `<li class="rn-empty"><strong>No reputation decisions yet</strong><span>Route traffic through a protected endpoint to populate actor decisions, evidence, and receipts.</span></li>`;

	const signalBreakdown = federation.topSignalTypes.length
		? federation.topSignalTypes
				.slice(0, 6)
				.map((signal) => {
					const share = federation.signalsLast7d
						? Math.round((signal.count / federation.signalsLast7d) * 100)
						: 0;
					return `<div class="rn-breakdown"><div><strong>${esc(signalTypeLabel(signal.type))}</strong><span>${fmtNum(signal.count)} verified network signals</span></div><div class="rn-breakdown-bar"><i style="width:${Math.min(100, share)}%"></i></div><b>${share}%</b></div>`;
				})
				.join("")
		: `<div class="rn-empty"><strong>No shared evidence yet</strong><span>Signal composition appears after federation members contribute verified decisions.</span></div>`;

	const threatRows = threats.length
		? threats
				.slice(0, 20)
				.map(
					(threat) => `<li class="rn-threat">
						<div class="rn-actor-mark ${severityTone(threat.signal.severity)}">${esc(threat.signal.actorRef.slice(0, 2).toUpperCase())}</div>
						<div class="rn-threat-main"><div><strong>${esc(threat.signal.actorRef.slice(0, 18))}…</strong><span class="rn-pill ${severityTone(threat.signal.severity)}">${esc(threat.signal.severity)}</span>${threat.seenLocally ? `<span class="rn-pill is-local">seen locally</span>` : ""}</div><p>${esc(threat.description)}</p><small>${esc(signalTypeLabel(threat.signal.signalType))}${threat.signal.threatTag ? ` · ${esc(threat.signal.threatTag)}` : ""}</small></div>
						<div class="rn-score"><span>Network score</span><strong>${threat.actorNetworkScore.toFixed(1)}</strong><small>${threat.actorNetworkScore === 0 ? "identity not locally mapped" : "cross-tenant evidence"}</small></div>
						<time>${timeAgo(threat.signal.observedAt)}</time>
					</li>`,
				)
				.join("")
		: `<li class="rn-empty"><strong>No deteriorating actors detected</strong><span>Cross-tenant reputation evidence will appear here without exposing raw tenant or actor identity.</span></li>`;

	const distinctThreatActors = new Set(
		threats.map((threat) => threat.signal.actorRef),
	).size;
	const severeThreats = threats.filter((threat) =>
		["critical", "high"].includes(threat.signal.severity),
	).length;
	const locallySeenThreats = threats.filter(
		(threat) => threat.seenLocally,
	).length;
	const generatedAt = new Date(data.generatedAt).toLocaleString("en-US", {
		month: "short",
		day: "numeric",
		hour: "2-digit",
		minute: "2-digit",
	});

	const navigation = `<nav class="rn-tabs" aria-label="Reputation intelligence windows">
		<a href="${viewHref(input.clientId, "traffic")}"${view === "traffic" ? ' aria-current="page"' : ""}>Live traffic</a>
		<a href="${viewHref(input.clientId, "network")}"${view === "network" ? ' aria-current="page"' : ""}>Network signal</a>
		<a href="${viewHref(input.clientId, "threats")}"${view === "threats" ? ' aria-current="page"' : ""}>Threat feed</a>
	</nav>`;

	const trafficWindow = `<section class="rn-window">
		<div class="rn-hero"><div><span class="rn-kicker">Live reputation decisions</span><h2>What did we decide—and why?</h2><p>Every request is interpreted as actor behavior: identity, reputation posture, evidence, policy outcome, receipt, and trust-decision latency.</p></div><aside><span>Decision stream</span><strong>${liveEvents.length ? "Active" : "Waiting"}</strong><small>${esc(companyName)} · refreshed ${esc(generatedAt)}</small></aside></div>
		<div class="rn-metrics"><div class="rn-metric rn-metric--primary"><span>Observed decisions</span><strong>${fmtNum(liveEvents.length)}</strong><small>latest protected requests</small></div><div class="rn-metric"><span>Allowed</span><strong class="is-trusted">${fmtNum(allowedEvents.length)}</strong><small>policy and reputation clear</small></div><div class="rn-metric"><span>Blocked</span><strong class="is-blocked">${fmtNum(blockedEvents.length)}</strong><small>enforcement decisions</small></div><div class="rn-metric"><span>Review signals</span><strong class="is-review">${fmtNum(challengedEvents.length)}</strong><small>observe or challenge</small></div><div class="rn-metric"><span>Trust p95</span><strong>${p95Latency === null ? "—" : `${p95Latency}ms`}</strong><small>decision latency</small></div></div>
		<section class="rn-card"><header><div><h3>Actor decision stream</h3><p>Newest reputation decisions first. Raw payload content is intentionally excluded.</p></div><span class="rn-status"><i></i>${liveEvents.length} decisions</span></header><ul class="rn-list">${liveRows}</ul></section>
	</section>`;

	const networkWindow = `<section class="rn-window">
		<div class="rn-hero"><div><span class="rn-kicker">Cross-tenant reputation</span><h2>What did the network add?</h2><p>Local behavior remains distinct from network evidence. Reputation improves only when independent, privacy-preserving contributors corroborate a pattern.</p></div><aside><span>Membership</span><strong>${esc(data.membershipStatus)}</strong><small>${federation.activeContributors} active contributors</small></aside></div>
		<div class="rn-metrics"><div class="rn-metric rn-metric--primary"><span>Network-assisted blocks</span><strong>${fmtNum(tenantValue.networkAssistedBlocks30d)}</strong><small>your protected requests · 30d</small></div><div class="rn-metric"><span>Pre-emptive actors</span><strong>${fmtNum(tenantValue.preemptiveBlocks30d)}</strong><small>flagged before local contact</small></div><div class="rn-metric"><span>Signals contributed</span><strong>${fmtNum(tenantValue.signalsContributed30d)}</strong><small>your verified evidence · 30d</small></div><div class="rn-metric"><span>Network health</span><strong>${federation.networkHealthScore}</strong><small>0–100 evidence activity</small></div><div class="rn-metric"><span>Spend protected</span><strong>${fmtUsd(economics.wastedSpendPreventedUsd)}</strong><small>estimated avoided spend</small></div></div>
		<div class="rn-grid"><section class="rn-card"><header><div><h3>Reputation evidence flow</h3><p>How shared evidence becomes bounded decision support.</p></div></header><div class="rn-flow"><div><span>01</span><strong>Local behavior</strong><small>Signed decisions and reason codes</small></div><b>→</b><div><span>02</span><strong>Contributor diversity</strong><small>${federation.activeContributors} independent sources</small></div><b>→</b><div><span>03</span><strong>Network posture</strong><small>${federation.uniqueActorsFlagged7d} actors · 7d</small></div><b>→</b><div><span>04</span><strong>Policy impact</strong><small>${economics.networkAssistedPercent}% network-assisted</small></div></div></section><section class="rn-card"><header><div><h3>Signal composition</h3><p>${fmtNum(federation.signalsLast7d)} verified signals in seven days.</p></div></header><div class="rn-breakdowns">${signalBreakdown}</div></section></div>
		<div class="rn-narrative"><strong>Network interpretation</strong><p>${esc(economics.headline)}</p><span>Network evidence can adjust reputation context. It cannot independently authorize a financial or irreversible action.</span></div>
	</section>`;

	const threatsWindow = `<section class="rn-window">
		<div class="rn-hero"><div><span class="rn-kicker">Actor deterioration</span><h2>Which actors are losing trust?</h2><p>This feed prioritizes the actor and the corroborating evidence—not anonymous alarm volume. Rotating references protect participant privacy.</p></div><aside><span>Feed posture</span><strong>${severeThreats ? "Action required" : "Monitoring"}</strong><small>${threats.length} recent reputation signals</small></aside></div>
		<div class="rn-metrics rn-metrics--threats"><div class="rn-metric rn-metric--primary"><span>Flagged actors</span><strong>${fmtNum(distinctThreatActors)}</strong><small>rotating pseudonymous references</small></div><div class="rn-metric"><span>High confidence risk</span><strong class="${severeThreats ? "is-blocked" : "is-trusted"}">${fmtNum(severeThreats)}</strong><small>critical or high severity</small></div><div class="rn-metric"><span>Seen locally</span><strong>${fmtNum(locallySeenThreats)}</strong><small>network-to-local overlap</small></div><div class="rn-metric"><span>Network actors · 7d</span><strong>${fmtNum(federation.uniqueActorsFlagged7d)}</strong><small>federation-wide coverage</small></div></div>
		<section class="rn-card"><header><div><h3>Reputation evidence feed</h3><p>Newest cross-tenant actor signals first.</p></div><span class="rn-privacy">rotating references · tenant-redacted</span></header><ul class="rn-list">${threatRows}</ul></section>
	</section>`;

	return `<style>
.rn{--rn-ink:#172033;--rn-secondary:#536071;--rn-tertiary:#74808e;--rn-muted:#98a1ac;--rn-surface:#fff;--rn-soft:#f3f6f8;--rn-control:#eef1f4;--rn-line:rgba(23,32,51,.10);--rn-line-soft:rgba(23,32,51,.06);--rn-blue:#315f86;--rn-blue-soft:#e7eef4;--rn-green:#357154;--rn-green-soft:#e6f0e9;--rn-amber:#8b651f;--rn-amber-soft:#f4ecd9;--rn-red:#a44945;--rn-red-soft:#f5e8e6;color:var(--rn-ink);font-size:13px;-webkit-font-smoothing:antialiased}.rn *{box-sizing:border-box}.rn a{color:inherit}.rn-tabs{position:sticky;top:74px;z-index:5;display:flex;gap:3px;overflow-x:auto;margin-bottom:16px;padding:5px;border-radius:13px;background:rgba(250,251,249,.84);box-shadow:0 0 0 1px var(--rn-line),0 8px 28px rgba(35,52,72,.055);backdrop-filter:blur(20px) saturate(160%)}.rn-tabs a{display:inline-flex;align-items:center;min-height:38px;padding:0 14px;border-radius:9px;color:var(--rn-tertiary);font-size:11px;font-weight:580;text-decoration:none;white-space:nowrap;transition:background-color 140ms ease,color 140ms ease,box-shadow 140ms ease,transform 100ms ease}.rn-tabs a:hover{background:#fff;color:var(--rn-ink)}.rn-tabs a[aria-current="page"]{background:var(--rn-ink);color:#fff;box-shadow:0 5px 14px rgba(23,32,51,.14)}.rn-tabs a:active,.rn-hero a:active{transform:scale(.96)}.rn-window{display:grid;gap:16px}.rn-hero{display:grid;grid-template-columns:minmax(0,1.6fr) minmax(230px,.7fr);gap:10px}.rn-hero>div,.rn-hero>aside{padding:22px;border-radius:15px;background:var(--rn-surface);box-shadow:0 0 0 1px var(--rn-line),0 8px 28px rgba(35,52,72,.035)}.rn-kicker{display:block;margin-bottom:8px;color:var(--rn-blue);font:700 9px var(--mono);letter-spacing:.12em;text-transform:uppercase}.rn-hero h2{max-width:680px;margin:0 0 8px;font-size:clamp(26px,3.2vw,38px);font-weight:650;letter-spacing:-.045em;line-height:1.05;text-wrap:balance}.rn-hero p{max-width:680px;color:var(--rn-tertiary);font-size:11px;line-height:1.55;text-wrap:pretty}.rn-hero aside{display:flex;flex-direction:column;justify-content:space-between;background:var(--rn-ink);color:#fff}.rn-hero aside>span{color:rgba(255,255,255,.6);font:650 9px var(--mono);letter-spacing:.09em;text-transform:uppercase}.rn-hero aside>strong{margin:14px 0;font-size:24px;letter-spacing:-.03em;text-transform:capitalize}.rn-hero aside>small{color:rgba(255,255,255,.6);font-size:9px}.rn-metrics{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:10px}.rn-metrics--threats{grid-template-columns:1.25fr repeat(3,1fr)}.rn-metric{min-height:104px;padding:15px;border-radius:14px;background:var(--rn-surface);box-shadow:0 0 0 1px var(--rn-line),0 7px 22px rgba(35,52,72,.03)}.rn-metric--primary{background:var(--rn-blue-soft)}.rn-metric>span,.rn-score>span{display:block;color:var(--rn-tertiary);font-size:8px;font-weight:680;letter-spacing:.09em;text-transform:uppercase}.rn-metric>strong{display:block;margin:12px 0 7px;font:620 24px var(--mono);letter-spacing:-.045em;font-variant-numeric:tabular-nums}.rn-metric>small{display:block;color:var(--rn-muted);font-size:9px;line-height:1.4}.rn-card{overflow:hidden;border-radius:15px;background:var(--rn-surface);box-shadow:0 0 0 1px var(--rn-line),0 8px 28px rgba(35,52,72,.035)}.rn-card>header{display:flex;align-items:flex-start;justify-content:space-between;gap:16px;padding:15px 17px;border-bottom:1px solid var(--rn-line-soft)}.rn-card h3{margin:0;font-size:13px;letter-spacing:-.01em}.rn-card header p{margin-top:4px;color:var(--rn-tertiary);font-size:9px}.rn-status,.rn-privacy{display:inline-flex;align-items:center;gap:7px;color:var(--rn-tertiary);font:600 8px var(--mono);letter-spacing:.05em;text-transform:uppercase}.rn-status i{width:7px;height:7px;border-radius:50%;background:var(--rn-green);box-shadow:0 0 0 4px rgba(53,113,84,.09)}.rn-list{margin:0;padding:0;list-style:none}.rn-event,.rn-threat{display:grid;grid-template-columns:36px minmax(0,1fr) 110px 150px;gap:12px;align-items:center;min-height:76px;padding:12px 16px;border-bottom:1px solid var(--rn-line-soft);transition:background-color 140ms ease}.rn-event:hover,.rn-threat:hover{background:var(--rn-soft)}.rn-event:last-child,.rn-threat:last-child{border-bottom:0}.rn-actor-mark{display:grid;place-items:center;width:36px;height:36px;border-radius:11px;background:var(--rn-soft);color:var(--rn-secondary);font:650 9px var(--mono);box-shadow:inset 0 0 0 1px var(--rn-line)}.rn-event-main>div,.rn-threat-main>div{display:flex;align-items:center;gap:7px;flex-wrap:wrap}.rn-event-main strong,.rn-threat-main strong{font-size:11px}.rn-event-main p{display:flex;gap:5px;flex-wrap:wrap;margin-top:6px}.rn-threat-main p{max-width:720px;margin-top:5px;color:var(--rn-secondary);font-size:9px;line-height:1.45}.rn-threat-main small{display:block;margin-top:5px;color:var(--rn-muted);font:500 8px var(--mono)}.rn-pill,.rn-code{display:inline-flex;width:max-content;padding:3px 6px;border-radius:999px;background:var(--rn-soft);color:var(--rn-tertiary);font:600 8px var(--mono);letter-spacing:.03em;text-transform:uppercase}.rn-code{border-radius:6px;text-transform:none}.rn-code--muted{color:var(--rn-muted)}.rn .is-trusted{color:var(--rn-green)}.rn-pill.is-trusted,.rn-actor-mark.is-trusted{background:var(--rn-green-soft);color:var(--rn-green)}.rn .is-review{color:var(--rn-amber)}.rn-pill.is-review,.rn-actor-mark.is-review{background:var(--rn-amber-soft);color:var(--rn-amber)}.rn .is-blocked{color:var(--rn-red)}.rn-pill.is-blocked,.rn-actor-mark.is-blocked{background:var(--rn-red-soft);color:var(--rn-red)}.rn-pill.is-local{background:var(--rn-blue-soft);color:var(--rn-blue)}.rn .is-muted{color:var(--rn-muted)}.rn-score{display:grid;gap:3px}.rn-score>strong{font:620 16px var(--mono);font-variant-numeric:tabular-nums}.rn-score>small,.rn-proof span,.rn-proof small,.rn-threat time{color:var(--rn-muted);font:500 8px var(--mono)}.rn-proof{display:grid;gap:5px;text-align:right}.rn-empty{display:grid;gap:5px;padding:34px;text-align:center}.rn-empty strong{font-size:12px}.rn-empty span{color:var(--rn-tertiary);font-size:10px}.rn-grid{display:grid;grid-template-columns:minmax(0,1.1fr) minmax(300px,.9fr);gap:12px}.rn-flow{display:grid;grid-template-columns:1fr auto 1fr auto 1fr auto 1fr;gap:9px;align-items:center;padding:16px}.rn-flow>div{min-height:112px;padding:13px;border-radius:11px;background:var(--rn-soft);box-shadow:inset 0 0 0 1px var(--rn-line-soft)}.rn-flow>div span{display:block;color:var(--rn-blue);font:650 8px var(--mono)}.rn-flow>div strong{display:block;margin:16px 0 7px;font-size:10px}.rn-flow>div small{display:block;color:var(--rn-tertiary);font-size:8px;line-height:1.4}.rn-flow>b{color:var(--rn-muted);font-weight:500}.rn-breakdowns{padding:8px 16px}.rn-breakdown{display:grid;grid-template-columns:minmax(130px,1fr) minmax(80px,.8fr) 34px;gap:12px;align-items:center;padding:10px 0;border-bottom:1px solid var(--rn-line-soft)}.rn-breakdown:last-child{border-bottom:0}.rn-breakdown strong,.rn-breakdown span{display:block}.rn-breakdown strong{font-size:9px}.rn-breakdown span{margin-top:3px;color:var(--rn-muted);font-size:8px}.rn-breakdown-bar{height:5px;overflow:hidden;border-radius:999px;background:var(--rn-control)}.rn-breakdown-bar i{display:block;height:100%;border-radius:inherit;background:var(--rn-blue)}.rn-breakdown>b{font:600 9px var(--mono);text-align:right}.rn-narrative{display:grid;grid-template-columns:160px 1fr;gap:8px 18px;padding:17px;border-radius:14px;background:var(--rn-blue-soft);box-shadow:inset 0 0 0 1px rgba(49,95,134,.12)}.rn-narrative strong{color:var(--rn-blue);font-size:10px}.rn-narrative p{color:var(--rn-secondary);font-size:10px;line-height:1.5}.rn-narrative span{grid-column:2;color:var(--rn-tertiary);font-size:9px}
@media(max-width:1100px){.rn-hero,.rn-grid{grid-template-columns:1fr}.rn-metrics{grid-template-columns:repeat(2,minmax(0,1fr))}.rn-metric--primary{grid-column:1/-1}.rn-flow{grid-template-columns:1fr 1fr}.rn-flow>b{display:none}}
@media(max-width:760px){.rn-tabs{top:65px}.rn-metrics,.rn-metrics--threats{grid-template-columns:1fr}.rn-metric--primary{grid-column:auto}.rn-event,.rn-threat{grid-template-columns:36px 1fr}.rn-score,.rn-proof,.rn-threat time{grid-column:2;text-align:left}.rn-flow{grid-template-columns:1fr}.rn-narrative{grid-template-columns:1fr}.rn-narrative span{grid-column:1}.rn-card>header{flex-direction:column}.rn-privacy{white-space:normal}}
@media(prefers-reduced-motion:reduce){.rn *{transition-duration:0ms!important}}
@media(prefers-reduced-transparency:reduce){.rn-tabs{background:var(--rn-surface);backdrop-filter:none}}
</style><section class="rn">${navigation}${view === "traffic" ? trafficWindow : view === "network" ? networkWindow : threatsWindow}</section>`;
}
