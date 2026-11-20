import {
	evaluateIndependentPrivatePaymentAudits,
	type IndependentAuditEvidence,
} from "../private-payment-audits.js";
import { privatePaymentDomainHash } from "../private-payment-crypto.js";

function esc(value: string): string {
	return value.replace(/[&<>"']/g, (character) => {
		const entities: Record<string, string> = {
			"&": "&amp;",
			"<": "&lt;",
			">": "&gt;",
			'"': "&quot;",
			"'": "&#39;",
		};
		return entities[character] ?? character;
	});
}

export type PrivatePaymentOperationsSnapshot = {
	organizationId: string;
	asOf: string;
	mode: "SIMULATION_ONLY";
	liveSettlementEnabled: false;
	settlements: Array<{
		instructionId: string;
		rail: string;
		amountLabel: string;
		isoStatus: "accepted" | "pending" | "rejected";
		proofStatus: "verified" | "proving" | "failed";
		finalityStatus: "finalized" | "included" | "reorged";
		reconciliationStatus: "matched" | "open" | "exception";
		proofSystem: string;
		confirmations: number;
		rootRef: string;
	}>;
	disclosures: Array<{
		requestId: string;
		scope: string;
		requestor: string;
		approvals: number;
		threshold: number;
		expiresAt: string;
		status: "awaiting_threshold" | "ready" | "expired";
	}>;
	exceptions: Array<{
		code: string;
		instructionId: string;
		description: string;
		owner: string;
		severity: "high" | "medium";
	}>;
	auditGates: ReturnType<
		typeof evaluateIndependentPrivatePaymentAudits
	>["gates"];
};

export function createPrivatePaymentOperationsSnapshot(
	organizationId: string,
	options?: {
		auditEvidence?: readonly IndependentAuditEvidence[];
		asOf?: string;
	},
): PrivatePaymentOperationsSnapshot {
	const asOf = options?.asOf ?? "2026-07-14T16:00:00.000Z";
	const audit = evaluateIndependentPrivatePaymentAudits({
		organizationId,
		evidence: options?.auditEvidence ?? [],
		now: asOf,
	});
	return {
		organizationId,
		asOf,
		mode: "SIMULATION_ONLY",
		liveSettlementEnabled: false,
		settlements: [
			{
				instructionId: "ppi_demo_2048",
				rail: "Aztec local",
				amountLabel: "USD 125,000.00",
				isoStatus: "accepted",
				proofStatus: "verified",
				finalityStatus: "finalized",
				reconciliationStatus: "matched",
				proofSystem: "TEE-attested ZK",
				confirmations: 12,
				rootRef: privatePaymentDomainHash(
					"ui-root",
					organizationId,
					"2048",
				).slice(0, 24),
			},
			{
				instructionId: "ppi_demo_2051",
				rail: "Shielded L1 local",
				amountLabel: "EUR 480,000.00",
				isoStatus: "accepted",
				proofStatus: "verified",
				finalityStatus: "included",
				reconciliationStatus: "open",
				proofSystem: "co-SNARK",
				confirmations: 4,
				rootRef: privatePaymentDomainHash(
					"ui-root",
					organizationId,
					"2051",
				).slice(0, 24),
			},
			{
				instructionId: "ppi_demo_2039",
				rail: "Aztec local",
				amountLabel: "GBP 72,500.00",
				isoStatus: "accepted",
				proofStatus: "verified",
				finalityStatus: "reorged",
				reconciliationStatus: "exception",
				proofSystem: "ZK-SNARK",
				confirmations: 0,
				rootRef: privatePaymentDomainHash(
					"ui-root",
					organizationId,
					"2039",
				).slice(0, 24),
			},
		],
		disclosures: [
			{
				requestId: "dreq_2026_0714_09",
				scope: "Amount + counterparty",
				requestor: "Supervisory authority",
				approvals: 1,
				threshold: 2,
				expiresAt: "2026-07-15T16:00:00.000Z",
				status: "awaiting_threshold",
			},
		],
		exceptions: [
			{
				code: "POST_FINALITY_REORG",
				instructionId: "ppi_demo_2039",
				description:
					"A finalized simulation receipt was removed. A segregated journal reversal is required.",
				owner: "Treasury reviewer",
				severity: "high",
			},
		],
		auditGates: audit.gates,
	};
}

function stateClass(value: string): string {
	if (["accepted", "verified", "finalized", "matched", "ready"].includes(value))
		return "is-good";
	if (["rejected", "failed", "reorged", "exception", "expired"].includes(value))
		return "is-bad";
	return "is-waiting";
}

function label(value: string): string {
	return value.replaceAll("_", " ");
}

export function renderPrivatePaymentWorkspace(
	snapshot: PrivatePaymentOperationsSnapshot,
): string {
	const settlementRows = snapshot.settlements
		.map(
			(settlement) => `<article class="po-transfer">
		<header><div><span class="po-rail">${esc(settlement.rail)}</span><h3>${esc(settlement.amountLabel)}</h3><code>${esc(settlement.instructionId)}</code></div><span class="po-state ${stateClass(settlement.reconciliationStatus)}">${esc(label(settlement.reconciliationStatus))}</span></header>
		<div class="po-spine" aria-label="Settlement evidence spine">
			<div class="${stateClass(settlement.isoStatus)}"><i></i><span>ISO 20022</span><b>${esc(label(settlement.isoStatus))}</b></div>
			<div class="${stateClass(settlement.proofStatus)}"><i></i><span>${esc(settlement.proofSystem)}</span><b>${esc(label(settlement.proofStatus))}</b></div>
			<div class="${stateClass(settlement.finalityStatus)}"><i></i><span>Chain finality</span><b>${esc(label(settlement.finalityStatus))} · ${settlement.confirmations} conf.</b></div>
			<div class="${stateClass(settlement.reconciliationStatus)}"><i></i><span>Double-entry journal</span><b>${esc(label(settlement.reconciliationStatus))}</b></div>
		</div>
		<footer><span>Commitment root</span><code>${esc(settlement.rootRef)}…</code><button type="button" data-inspect="${esc(settlement.instructionId)}">Inspect evidence</button></footer>
	</article>`,
		)
		.join("");
	const disclosureRows = snapshot.disclosures
		.map(
			(request) =>
				`<li><div><span class="po-state ${stateClass(request.status)}">${esc(label(request.status))}</span><b>${esc(request.scope)}</b><small>${esc(request.requestor)}</small></div><div class="po-threshold"><strong>${request.approvals}/${request.threshold}</strong><span>threshold approvals</span></div><time>${esc(new Date(request.expiresAt).toLocaleString("en", { dateStyle: "medium", timeStyle: "short" }))}</time><button type="button" disabled title="Disclosure approval requires an authenticated threshold key ceremony">Review</button></li>`,
		)
		.join("");
	const exceptionRows = snapshot.exceptions
		.map(
			(item) =>
				`<li><span class="po-severity is-${esc(item.severity)}">${esc(item.severity)}</span><div><b>${esc(label(item.code))}</b><p>${esc(item.description)}</p><code>${esc(item.instructionId)}</code></div><div><small>Owner</small><strong>${esc(item.owner)}</strong></div><button type="button" disabled>Open runbook</button></li>`,
		)
		.join("");
	const readyAudits = snapshot.auditGates.filter(
		(gate) => gate.status === "READY",
	).length;
	const auditRows = snapshot.auditGates
		.map(
			(gate) =>
				`<li><i class="${gate.status === "READY" ? "is-ready" : ""}"></i><span>${esc(label(gate.kind))}</span><b>${esc(label(gate.status))}</b></li>`,
		)
		.join("");

	return `<style>
.payment-ops{--vault-paper:#f3f2ed;--vault-sheet:#fbfaf7;--vault-inset:#ecebe5;--vault-ink:#20242a;--vault-secondary:#59616a;--vault-tertiary:#7a8188;--vault-rule:rgba(32,36,42,.1);--vault-rule-strong:rgba(32,36,42,.18);--vault-blue:#315f86;--vault-blue-soft:#e7eef4;--vault-green:#356d55;--vault-green-soft:#e5efe9;--vault-amber:#8b651f;--vault-amber-soft:#f3ecd9;--vault-red:#9a4744;--vault-red-soft:#f4e7e5;color:var(--vault-ink);font-family:-apple-system,BlinkMacSystemFont,"SF Pro Text","Segoe UI",sans-serif;font-optical-sizing:auto;max-width:1440px;margin:auto;padding:4px 0 64px}.po-hero{display:flex;justify-content:space-between;gap:32px;align-items:end;padding:20px 0 28px}.po-kicker{color:var(--vault-blue);font-size:10px;font-weight:700;letter-spacing:.1em;text-transform:uppercase;margin-bottom:10px}.po-hero h2{font-size:clamp(30px,4vw,48px);line-height:1.03;letter-spacing:-.035em;margin:0 0 10px;text-wrap:balance}.po-hero p{color:var(--vault-secondary);font-size:14px;line-height:1.55;max-width:720px;text-wrap:pretty}.po-mode{display:grid;gap:3px;min-width:210px;padding:14px 16px;border-radius:16px;background:var(--vault-amber-soft);box-shadow:0 0 0 1px rgba(139,101,31,.16)}.po-mode b{color:var(--vault-amber);font-size:12px}.po-mode span{font-size:10px;color:var(--vault-secondary)}.po-board{display:grid;grid-template-columns:minmax(0,1.5fr) minmax(330px,.7fr);gap:20px;align-items:start}.po-stack{display:grid;gap:20px}.po-sheet{background:var(--vault-sheet);border-radius:20px;padding:22px;box-shadow:0 0 0 1px var(--vault-rule),0 12px 32px rgba(32,36,42,.035)}.po-sheet-head{display:flex;justify-content:space-between;gap:20px;align-items:start;margin-bottom:18px}.po-sheet-head h3{font-size:16px;letter-spacing:-.015em;margin:0 0 4px}.po-sheet-head p{color:var(--vault-tertiary);font-size:11px;line-height:1.5}.po-sheet-head>span{font-size:10px;color:var(--vault-tertiary)}.po-transfers{display:grid;gap:10px}.po-transfer{background:var(--vault-paper);border-radius:16px;padding:16px;box-shadow:inset 0 0 0 1px var(--vault-rule)}.po-transfer header{display:flex;justify-content:space-between;gap:16px}.po-transfer h3{font-size:19px;letter-spacing:-.02em;margin:6px 0 3px;font-variant-numeric:tabular-nums}.po-transfer code,.po-transfer footer code,.po-exceptions code{font-family:"SFMono-Regular",Consolas,monospace;font-size:9px;color:var(--vault-tertiary)}.po-rail{font-size:9px;color:var(--vault-tertiary);text-transform:uppercase;letter-spacing:.07em}.po-state{display:inline-flex;align-items:center;width:max-content;min-height:22px;padding:0 8px;border-radius:999px;font-size:9px;font-weight:700;text-transform:uppercase;letter-spacing:.035em}.po-state.is-good{background:var(--vault-green-soft);color:var(--vault-green)}.po-state.is-waiting{background:var(--vault-amber-soft);color:var(--vault-amber)}.po-state.is-bad{background:var(--vault-red-soft);color:var(--vault-red)}.po-spine{display:grid;grid-template-columns:repeat(4,1fr);margin:20px 0 16px}.po-spine>div{position:relative;display:grid;gap:3px;padding-right:10px}.po-spine>div:not(:last-child):after{content:"";position:absolute;left:13px;right:-1px;top:5px;height:2px;background:var(--vault-rule-strong)}.po-spine i{position:relative;z-index:1;width:12px;height:12px;border-radius:50%;background:var(--vault-amber);box-shadow:0 0 0 4px var(--vault-amber-soft)}.po-spine .is-good i{background:var(--vault-green);box-shadow:0 0 0 4px var(--vault-green-soft)}.po-spine .is-bad i{background:var(--vault-red);box-shadow:0 0 0 4px var(--vault-red-soft)}.po-spine span{margin-top:8px;color:var(--vault-tertiary);font-size:9px}.po-spine b{font-size:10px;font-weight:650}.po-transfer footer{display:flex;align-items:center;gap:8px;padding-top:12px;box-shadow:inset 0 1px 0 var(--vault-rule)}.po-transfer footer>span{font-size:9px;color:var(--vault-tertiary)}.po-transfer footer button,.po-disclosures button,.po-exceptions button{margin-left:auto;min-height:40px;border:0;border-radius:10px;background:var(--vault-inset);color:var(--vault-secondary);font:600 10px inherit;padding:0 12px;cursor:pointer;transition-property:background-color,transform;transition-duration:140ms;transition-timing-function:cubic-bezier(.2,0,0,1)}.po-transfer footer button:hover{background:var(--vault-blue-soft);color:var(--vault-blue)}.po-transfer footer button:active{transform:scale(.96)}.po-disclosures,.po-exceptions,.po-audits{list-style:none;margin:0;padding:0;display:grid}.po-disclosures li{display:grid;grid-template-columns:minmax(0,1fr) auto auto auto;gap:14px;align-items:center;padding:13px 0;box-shadow:inset 0 -1px 0 var(--vault-rule)}.po-disclosures li:last-child{box-shadow:none}.po-disclosures li>div:first-child{display:grid;gap:4px}.po-disclosures b{font-size:11px}.po-disclosures small,.po-disclosures time,.po-threshold span{font-size:9px;color:var(--vault-tertiary)}.po-disclosures time{font-variant-numeric:tabular-nums}.po-threshold{display:grid;gap:2px;text-align:right}.po-threshold strong{font-size:14px;font-variant-numeric:tabular-nums}.po-disclosures button:disabled,.po-exceptions button:disabled{opacity:.52;cursor:not-allowed}.po-exceptions li{display:grid;grid-template-columns:auto minmax(0,1fr) auto auto;gap:14px;align-items:start;padding:14px 0;box-shadow:inset 0 -1px 0 var(--vault-rule)}.po-exceptions li:last-child{box-shadow:none}.po-severity{font-size:8px;font-weight:750;letter-spacing:.06em;text-transform:uppercase;border-radius:7px;padding:4px 6px}.po-severity.is-high{background:var(--vault-red-soft);color:var(--vault-red)}.po-severity.is-medium{background:var(--vault-amber-soft);color:var(--vault-amber)}.po-exceptions b{font-size:11px}.po-exceptions p{font-size:10px;line-height:1.5;color:var(--vault-secondary);margin:4px 0}.po-exceptions li>div:nth-child(3){display:grid;gap:4px}.po-exceptions small{font-size:8px;color:var(--vault-tertiary)}.po-exceptions strong{font-size:10px}.po-audit-progress{display:flex;align-items:baseline;gap:6px;margin-bottom:15px}.po-audit-progress strong{font-size:28px;letter-spacing:-.03em;font-variant-numeric:tabular-nums}.po-audit-progress span{font-size:10px;color:var(--vault-tertiary)}.po-audits li{display:grid;grid-template-columns:10px minmax(0,1fr) auto;gap:8px;align-items:center;padding:8px 0;box-shadow:inset 0 -1px 0 var(--vault-rule)}.po-audits i{width:7px;height:7px;border-radius:50%;background:var(--vault-rule-strong)}.po-audits i.is-ready{background:var(--vault-green)}.po-audits span{font-size:9px;color:var(--vault-secondary)}.po-audits b{font-size:8px;color:var(--vault-tertiary)}.po-hard-gate{margin-top:16px;padding:12px;border-radius:12px;background:var(--vault-red-soft);color:var(--vault-red);font-size:10px;line-height:1.5}.po-evidence-drawer{position:fixed;z-index:50;inset:0 0 0 auto;width:min(460px,100vw);padding:22px;background:rgba(251,250,247,.94);backdrop-filter:blur(24px) saturate(140%);box-shadow:-20px 0 60px rgba(32,36,42,.16);transform:translateX(105%);transition-property:transform;transition-duration:300ms;transition-timing-function:cubic-bezier(.2,0,0,1)}.po-evidence-drawer.is-open{transform:translateX(0)}.po-drawer-close{min-width:40px;min-height:40px;border:0;border-radius:10px;background:var(--vault-inset);cursor:pointer}.po-evidence-drawer h3{font-size:22px;letter-spacing:-.025em;margin:24px 0 8px}.po-evidence-drawer p{font-size:12px;line-height:1.55;color:var(--vault-secondary)}.po-evidence-drawer dl{display:grid;gap:12px;margin-top:22px}.po-evidence-drawer dl div{display:grid;gap:4px;padding-bottom:12px;box-shadow:inset 0 -1px 0 var(--vault-rule)}.po-evidence-drawer dt{font-size:9px;color:var(--vault-tertiary)}.po-evidence-drawer dd{font-family:"SFMono-Regular",Consolas,monospace;font-size:10px;overflow-wrap:anywhere}.po-scrim{position:fixed;z-index:49;inset:0;background:rgba(32,36,42,.22);opacity:0;pointer-events:none;transition-property:opacity;transition-duration:220ms}.po-scrim.is-open{opacity:1;pointer-events:auto}@media(max-width:1050px){.po-board{grid-template-columns:1fr}.po-audit-sheet{order:-1}}@media(max-width:720px){.po-hero{display:grid}.po-mode{min-width:0}.po-spine{grid-template-columns:1fr;gap:14px}.po-spine>div:not(:last-child):after{width:2px;height:calc(100% + 10px);left:5px;right:auto}.po-spine>div{grid-template-columns:18px 1fr;align-items:center}.po-spine i{grid-row:1/3}.po-spine span{margin:0}.po-disclosures li,.po-exceptions li{grid-template-columns:1fr}.po-disclosures button,.po-exceptions button{margin-left:0;width:100%}}@media(prefers-reduced-motion:reduce){.po-evidence-drawer,.po-scrim,.po-transfer footer button{transition-duration:100ms}.po-evidence-drawer{transform:none;display:none}.po-evidence-drawer.is-open{display:block}}@media(prefers-reduced-transparency:reduce){.po-evidence-drawer{background:#fbfaf7;backdrop-filter:none}}@media(prefers-contrast:more){.po-sheet,.po-transfer{box-shadow:inset 0 0 0 1px var(--vault-ink)}}
.po-mode a{display:inline-flex;align-items:center;min-height:40px;margin:7px -6px -6px;padding:0 8px;border-radius:10px;color:var(--vault-amber);font-size:10px;font-weight:700;text-decoration:none;transition-property:background-color,transform;transition-duration:140ms}.po-mode a:hover{background:rgba(139,101,31,.09)}.po-mode a:active{transform:scale(.96)}
</style><section class="payment-ops">
	<header class="po-hero"><div><div class="po-kicker">Confidential treasury</div><h2>Payment evidence, from instruction to journal.</h2><p>Operate ISO 20022 instructions, private proofs, threshold disclosures, finality, and reconciliation from one controlled record.</p></div><div class="po-mode"><b>Simulation only</b><span>Live settlement and capital movement are disabled in code.</span><a href="/console/private-payments/audit-pack.json?organizationId=${encodeURIComponent(snapshot.organizationId)}">Download auditor pack</a></div></header>
	<div class="po-board"><main class="po-stack"><section class="po-sheet"><header class="po-sheet-head"><div><h3>Settlement evidence</h3><p>Every transfer must complete the entire evidence spine before reconciliation.</p></div><span>${snapshot.settlements.length} instructions</span></header><div class="po-transfers">${settlementRows}</div></section><section class="po-sheet"><header class="po-sheet-head"><div><h3>Disclosure requests</h3><p>Scoped viewing access expires and requires threshold approval.</p></div><span>${snapshot.disclosures.length} pending</span></header><ul class="po-disclosures">${disclosureRows}</ul></section><section class="po-sheet"><header class="po-sheet-head"><div><h3>Exceptions</h3><p>Nothing fails silently; reorgs and mismatches remain owned until resolved.</p></div><span>${snapshot.exceptions.length} open</span></header><ul class="po-exceptions">${exceptionRows}</ul></section></main><aside class="po-sheet po-audit-sheet"><header class="po-sheet-head"><div><h3>Launch evidence</h3><p>Independent assurance—not self-attestation.</p></div></header><div class="po-audit-progress"><strong>${readyAudits}/${snapshot.auditGates.length}</strong><span>gates ready</span></div><ul class="po-audits">${auditRows}</ul><div class="po-hard-gate"><b>Hard launch gate</b><br>Even complete evidence cannot enable live settlement in this build. A separate production release and authority review are required.</div></aside></div>
	<div class="po-scrim" data-drawer-close></div><aside class="po-evidence-drawer" aria-hidden="true" aria-label="Settlement evidence details"><button class="po-drawer-close" type="button" data-drawer-close aria-label="Close evidence details">×</button><h3>Evidence details</h3><p>Public references only. Exact amounts, identities, locations, and viewing-key material remain outside this surface.</p><dl><div><dt>Instruction</dt><dd data-detail-instruction>—</dd></div><div><dt>Authority</dt><dd>none · simulation-only</dd></div><div><dt>Settlement permission</dt><dd>liveSettlementEnabled: false</dd></div><div><dt>Proof implementation</dt><dd>local deterministic model · not production ZK</dd></div></dl></aside>
</section><script>(()=>{const drawer=document.querySelector('.po-evidence-drawer');const scrim=document.querySelector('.po-scrim');const detail=document.querySelector('[data-detail-instruction]');const setOpen=(open,id)=>{if(!drawer||!scrim)return;drawer.classList.toggle('is-open',open);scrim.classList.toggle('is-open',open);drawer.setAttribute('aria-hidden',String(!open));if(detail&&id)detail.textContent=id};document.querySelectorAll('[data-inspect]').forEach(button=>button.addEventListener('click',()=>setOpen(true,button.getAttribute('data-inspect'))));document.querySelectorAll('[data-drawer-close]').forEach(button=>button.addEventListener('click',()=>setOpen(false)));document.addEventListener('keydown',event=>{if(event.key==='Escape')setOpen(false)})})();</script>`;
}
