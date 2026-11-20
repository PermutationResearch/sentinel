import type { CreditProfile } from "../credit-engine.js";
import type { RepTier } from "../plans.js";
import type {
	ReputationEvidenceStatus,
	SecurityReputationAssessment,
} from "../reputation-assessment.js";
import type { PortableIdentityBindingWithProvider } from "../reputation-authority.js";

type ReputationScore = SecurityReputationAssessment & {
	dimensions: Record<string, number>;
};

const evidenceStatusLabels: Record<ReputationEvidenceStatus, string> = {
	cold_start: "Cold start",
	thin_file: "Thin file",
	developing: "Developing",
	established: "Established",
};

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

function scorePosition(score: number): number {
	return Math.max(0, Math.min(100, (score + 100) / 2));
}

export function renderReputationWorkspace(input: {
	agentId: number;
	score: ReputationScore;
	tier: RepTier;
	credit: CreditProfile;
	velocity: {
		blocksLast7d: number;
		distinctTenants24h: number;
	};
	organizationId?: string;
	identityBindings?: PortableIdentityBindingWithProvider[];
}): string {
	const {
		agentId,
		score,
		tier,
		credit,
		velocity,
		organizationId,
		identityBindings = [],
	} = input;
	const dimensions = Object.entries(score.dimensions)
		.map(([name, value]) => {
			const normalized = Math.round(((value + 1) / 2) * 100);
			return `<div class="rep-dimension"><div><span>${esc(name.replaceAll("_", " "))}</span><strong>${value.toFixed(2)}</strong></div><div class="rep-dimension__track"><i style="width:${normalized}%"></i></div></div>`;
		})
		.join("");
	const reasons = credit.reasonCodes.length
		? credit.reasonCodes
				.map((reason) => `<span class="rep-reason">${esc(reason)}</span>`)
				.join("")
		: `<span class="rep-reason rep-reason--clear">No impairment reason codes</span>`;
	const contextLink = organizationId
		? `<a href="/console/credit?organizationId=${encodeURIComponent(organizationId)}">Return to credit control room →</a>`
		: "";
	const scoreReasons = score.reasonCodes
		.map((reason) => `<span class="rep-reason">${esc(reason)}</span>`)
		.join("");
	const verifiedBindings = identityBindings.filter(
		(binding) =>
			binding.status === "verified" &&
			binding.providerStatus === "active" &&
			(!binding.expiresAt || Date.parse(binding.expiresAt) > Date.now()),
	);
	const bindingRows = verifiedBindings.length
		? verifiedBindings
				.map(
					(binding) =>
						`<div class="rep-binding"><span><strong>${esc(binding.namespace)}</strong><small>${esc(binding.displayRef)}</small></span><span><b>${esc(binding.providerTrustTier)}</b><small>provider · ${esc(binding.providerId.slice(0, 18))}…</small></span></div>`,
				)
				.join("")
		: `<div class="rep-empty-binding"><strong>No verified portable identity</strong><span>Reputation remains bound to the local API identity until an approved provider mapping is active.</span></div>`;

	return `<style>
.reputation-workspace{--rep-ink:#eceae4;--rep-secondary:#aaa79f;--rep-tertiary:#77746d;--rep-muted:#55534d;--rep-surface:#101214;--rep-raised:#15181a;--rep-line:rgba(236,234,228,.09);--rep-green:#70b889;--rep-red:#d46b65;--rep-amber:#d6a65d;color:var(--rep-ink)}.rep-head{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:24px;align-items:end;margin-bottom:16px}.rep-kicker{color:#c9a86a;font:600 10px 'JetBrains Mono',monospace;letter-spacing:.12em;text-transform:uppercase}.rep-head h2{margin:6px 0 5px;font-size:25px;letter-spacing:-.035em}.rep-head p{max-width:700px;color:var(--rep-tertiary);font-size:12px;line-height:1.6}.rep-head a{display:inline-flex;align-items:center;min-height:40px;color:#c9a86a;font-size:11px;text-decoration:none}.rep-score-card{display:grid;grid-template-columns:minmax(260px,.8fr) minmax(0,1.2fr);margin-bottom:16px;border-radius:12px;background:var(--rep-surface);box-shadow:0 0 0 1px var(--rep-line);overflow:hidden}.rep-score-primary{padding:22px;border-right:1px solid var(--rep-line)}.rep-score-primary>span{color:var(--rep-muted);font-size:9px;text-transform:uppercase;letter-spacing:.09em}.rep-score-value{display:flex;align-items:baseline;gap:10px;margin:10px 0}.rep-score-value strong{font:600 52px 'JetBrains Mono',monospace;letter-spacing:-.07em;font-variant-numeric:tabular-nums}.rep-score-value small{color:var(--rep-tertiary);font:10px 'JetBrains Mono',monospace}.rep-tier{display:inline-flex;border-radius:999px;padding:5px 8px;background:rgba(201,168,106,.09);color:#c9a86a;font:600 9px 'JetBrains Mono',monospace;text-transform:uppercase}.rep-scale{position:relative;height:7px;margin-top:24px;border-radius:999px;background:linear-gradient(90deg,rgba(212,107,101,.7),rgba(214,166,93,.55),rgba(112,184,137,.7))}.rep-scale i{position:absolute;top:50%;width:12px;height:12px;border:2px solid #0e1011;border-radius:50%;background:var(--rep-ink);transform:translate(-50%,-50%);box-shadow:0 0 0 1px rgba(255,255,255,.22)}.rep-scale-labels{display:flex;justify-content:space-between;margin-top:7px;color:var(--rep-muted);font:8px 'JetBrains Mono',monospace}.rep-score-components{display:grid;grid-template-columns:repeat(2,1fr);gap:1px;background:var(--rep-line)}.rep-score-components>div{padding:17px 18px;background:var(--rep-surface)}.rep-score-components span,.rep-score-components small{display:block}.rep-score-components span{color:var(--rep-muted);font-size:9px;text-transform:uppercase;letter-spacing:.07em}.rep-score-components strong{display:block;margin:9px 0 5px;font:600 22px 'JetBrains Mono',monospace;font-variant-numeric:tabular-nums}.rep-score-components small{color:var(--rep-tertiary);font-size:9px;line-height:1.45}
.rep-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px}.rep-panel{border-radius:10px;background:var(--rep-surface);box-shadow:0 0 0 1px var(--rep-line);overflow:hidden}.rep-panel header{padding:14px 16px;border-bottom:1px solid var(--rep-line)}.rep-panel h3{font-size:12px;text-transform:uppercase;letter-spacing:.07em;text-wrap:balance}.rep-panel header p{margin-top:4px;color:var(--rep-tertiary);font-size:10px;line-height:1.45;text-wrap:pretty}.rep-dimensions{padding:13px 16px}.rep-dimension{padding:9px 0}.rep-dimension>div:first-child{display:flex;justify-content:space-between;gap:12px;margin-bottom:7px}.rep-dimension span{color:var(--rep-secondary);font-size:10px;text-transform:capitalize}.rep-dimension strong{font:500 9px 'JetBrains Mono',monospace}.rep-dimension__track{height:5px;border-radius:999px;background:#090a0b;overflow:hidden}.rep-dimension__track i{display:block;height:100%;border-radius:inherit;background:#c9a86a}.rep-credit-summary{display:grid;grid-template-columns:repeat(2,1fr);gap:1px;background:var(--rep-line)}.rep-credit-summary>div{padding:14px;background:var(--rep-surface)}.rep-credit-summary span,.rep-credit-summary small{display:block}.rep-credit-summary span{color:var(--rep-muted);font-size:8px;text-transform:uppercase;letter-spacing:.07em}.rep-credit-summary strong{display:block;margin:7px 0 4px;font:600 17px 'JetBrains Mono',monospace;font-variant-numeric:tabular-nums}.rep-credit-summary small{color:var(--rep-tertiary);font-size:9px}.rep-reasons{display:flex;gap:6px;flex-wrap:wrap;padding:14px 16px}.rep-reason{display:inline-flex;border-radius:999px;padding:4px 7px;background:rgba(214,166,93,.09);color:var(--rep-amber);font:500 8px 'JetBrains Mono',monospace}.rep-reason--clear{background:rgba(112,184,137,.09);color:var(--rep-green)}.rep-governance{display:grid;grid-template-columns:repeat(3,1fr);gap:1px;background:var(--rep-line)}.rep-governance>div{padding:14px;background:var(--rep-surface)}.rep-governance span,.rep-governance small{display:block}.rep-governance span{color:var(--rep-muted);font-size:8px;text-transform:uppercase;letter-spacing:.07em}.rep-governance strong{display:block;margin:7px 0 4px;font:600 14px 'JetBrains Mono',monospace;font-variant-numeric:tabular-nums}.rep-governance small{color:var(--rep-tertiary);font-size:9px;line-height:1.4;text-wrap:pretty}.rep-bindings{padding:7px 16px 13px}.rep-binding{display:flex;justify-content:space-between;gap:16px;padding:11px 0;border-bottom:1px solid var(--rep-line)}.rep-binding:last-child{border-bottom:0}.rep-binding>span:last-child{text-align:right}.rep-binding strong,.rep-binding b,.rep-binding small{display:block}.rep-binding strong{font-size:10px;text-transform:uppercase}.rep-binding b{color:var(--rep-green);font:600 9px 'JetBrains Mono',monospace;text-transform:uppercase}.rep-binding small{margin-top:3px;color:var(--rep-tertiary);font-size:8px}.rep-empty-binding{display:grid;gap:5px;padding:12px 0}.rep-empty-binding strong{font-size:10px}.rep-empty-binding span{color:var(--rep-tertiary);font-size:9px;line-height:1.5;text-wrap:pretty}.rep-disclaimer{grid-column:1/3;padding:14px 16px;border-radius:10px;background:rgba(201,168,106,.055);box-shadow:inset 0 0 0 1px rgba(201,168,106,.13);color:var(--rep-tertiary);font-size:10px;line-height:1.6;text-wrap:pretty}.rep-disclaimer strong{color:#c9a86a}
.reputation-workspace{--rep-ink:#172033;--rep-secondary:#536071;--rep-tertiary:#74808e;--rep-muted:#98a1ac;--rep-surface:#fff;--rep-raised:#f3f6f8;--rep-line:rgba(23,32,51,.10);--rep-green:#357154;--rep-red:#a44945;--rep-amber:#8b651f;font-family:var(--font)}.rep-kicker,.rep-head a,.rep-disclaimer strong{color:var(--accent)}.rep-score-card,.rep-panel{border-radius:14px;box-shadow:0 0 0 1px var(--rep-line),0 9px 26px rgba(35,52,72,.035)}.rep-tier{background:#e7eef4;color:var(--accent)}.rep-scale i{border-color:#fff;background:var(--rep-ink);box-shadow:0 0 0 1px rgba(23,32,51,.20)}.rep-dimension__track{background:#e5e9ed}.rep-dimension__track i{background:var(--accent)}.rep-disclaimer{background:#e7eef4;box-shadow:inset 0 0 0 1px rgba(49,95,134,.13)}
@media(max-width:900px){.rep-head,.rep-score-card{grid-template-columns:1fr}.rep-score-primary{border-right:0;border-bottom:1px solid var(--rep-line)}}@media(max-width:700px){.rep-grid{grid-template-columns:1fr}.rep-disclaimer{grid-column:1}.rep-score-components,.rep-credit-summary,.rep-governance{grid-template-columns:1fr}}
</style><section class="reputation-workspace"><header class="rep-head"><div><div class="rep-kicker">Verifiable behavior identity</div><h2>Reputation</h2><p>Security reputation and verified financial outcomes remain separate signals. Credit can use security posture as an independent gate, but it cannot turn unverified behavioral claims into financial history.</p></div>${contextLink}</header><section class="rep-score-card"><div class="rep-score-primary"><span>Combined security reputation</span><div class="rep-score-value"><strong>${score.combinedScore.toFixed(1)}</strong><small>−100 to +100</small></div><div class="rep-tier">${esc(tier.tier)}</div><div class="rep-scale"><i style="left:${scorePosition(score.combinedScore)}%"></i></div><div class="rep-scale-labels"><span>blocked</span><span>review</span><span>trusted</span></div></div><div class="rep-score-components"><div><span>Evidence confidence</span><strong>${Math.round(score.confidence * 100)}%</strong><small>Separate from the score itself</small></div><div><span>Evidence maturity</span><strong>${esc(evidenceStatusLabels[score.evidenceStatus])}</strong><small>${score.feedbackCount} attributable event${score.feedbackCount === 1 ? "" : "s"}</small></div><div><span>Direct behavior</span><strong>${score.directScore.toFixed(1)}</strong><small>70% governed contribution</small></div><div><span>Network signal</span><strong>${score.networkScore.toFixed(1)}</strong><small>30% cross-tenant contribution</small></div><div><span>Recent blocks</span><strong>${velocity.blocksLast7d}</strong><small>Security blocks in seven days</small></div><div><span>Network reach</span><strong>${velocity.distinctTenants24h}</strong><small>Distinct tenants in 24 hours</small></div></div></section><div class="rep-grid"><section class="rep-panel"><header><h3>Security dimensions</h3><p>Normalized evidence used by enforcement and agent-security review.</p></header><div class="rep-dimensions">${dimensions}</div></section><section class="rep-panel"><header><h3>Financial reputation</h3><p>Only administrator-verified lender, bank, servicer, x402, or on-chain events contribute.</p></header><div class="rep-credit-summary"><div><span>Status</span><strong>${esc(credit.status)}</strong><small>${esc(credit.riskTier)} risk</small></div><div><span>Financial score</span><strong>${credit.financialScore ?? "—"}</strong><small>${Math.round(credit.confidence * 100)}% confidence</small></div><div><span>Verified events</span><strong>${credit.metrics.verifiedEvents}</strong><small>${credit.metrics.pendingEvents} pending excluded</small></div><div><span>Repayment history</span><strong>${credit.metrics.repaymentsOnTime}/${credit.metrics.repaymentsLate}</strong><small>on-time / late</small></div></div><div class="rep-reasons">${reasons}</div></section><section class="rep-panel"><header><h3>Governed score policy</h3><p>A deterministic evidence formula—not an AI prediction, oracle, or permission to extend credit.</p></header><div class="rep-governance"><div><span>Model version</span><strong>${esc(score.modelVersion)}</strong><small>Immutable assessment identifier</small></div><div><span>Method</span><strong>Rules-based</strong><small>70% direct + 30% network</small></div><div><span>Range control</span><strong>−100…+100</strong><small>${score.range.clamped ? "Raw evidence accumulator was clamped" : "No range clamp required"}</small></div></div><div class="rep-reasons">${scoreReasons}</div></section><section class="rep-panel"><header><h3>Portable identity authority</h3><p>Only active, independently approved provider bindings can carry reputation across platforms.</p></header><div class="rep-bindings">${bindingRows}</div></section><div class="rep-disclaimer"><strong>Agent identity ${agentId}</strong> · Reputation is decision support, not permission to fund. Custody, title, compliance, policy, committee authority, and lender exposure limits remain independent hard gates.</div></div></section>`;
}
