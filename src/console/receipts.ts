import type { SignedReceipt } from "../trust-receipts.js";

type ReceiptRow = {
	receipt: SignedReceipt;
	verified: boolean;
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

function short(value: string | null, length = 16): string {
	if (!value) return "—";
	return value.length > length ? `${value.slice(0, length)}…` : value;
}

function decisionClass(decision: string): string {
	if (decision === "allow") return "is-allow";
	if (decision === "block") return "is-block";
	if (decision === "challenge") return "is-challenge";
	return "is-observe";
}

export function renderConsoleReceipts(input: {
	rows: ReceiptRow[];
	tenantCount: number;
	decision?: string;
	limit: number;
	organizationId?: string;
}): string {
	const { rows, tenantCount, decision, limit, organizationId } = input;
	const blocks = rows.filter(
		({ receipt }) => receipt.payload.decision === "block",
	).length;
	const verified = rows.filter((row) => row.verified).length;
	const averageLatency = rows.length
		? Math.round(
				rows.reduce(
					(sum, { receipt }) =>
						sum +
						(receipt.payload.trust_decision_latency_ms ??
							receipt.payload.latency_ms),
					0,
				) / rows.length,
			)
		: null;
	const orgField = organizationId
		? `<input type="hidden" name="organizationId" value="${esc(organizationId)}">`
		: "";
	const receiptRows = rows.length
		? rows
				.map(({ receipt, verified: isVerified }) => {
					const payload = receipt.payload;
					return `<details class="receipt-row">
						<summary>
							<span class="receipt-decision ${decisionClass(payload.decision)}">${esc(payload.decision)}</span>
							<div class="receipt-primary"><strong>${esc(short(payload.receipt_id, 28))}</strong><small>${esc(payload.tenant_id)} · ${esc(new Date(payload.issued_at).toLocaleString("en-US", { dateStyle: "medium", timeStyle: "short", timeZone: "UTC" }))} UTC</small></div>
							<span class="receipt-reasons">${esc(payload.reason_codes.slice(0, 2).join(" · ") || "NO_REASON_CODE")}</span>
							<span class="receipt-latency">${payload.trust_decision_latency_ms ?? payload.latency_ms} ms</span>
							<span class="receipt-proof ${isVerified ? "is-verified" : "is-invalid"}">${isVerified ? "verified" : "invalid"}</span>
						</summary>
						<div class="receipt-detail">
							<div><span>Decision ID</span><code>${esc(payload.decision_id)}</code></div>
							<div><span>Request / trace</span><code>${esc(payload.request_id)} · ${esc(payload.trace_id)}</code></div>
							<div><span>Agent reference</span><code>${esc(payload.agent_ref ?? "not supplied")}</code></div>
							<div><span>Policy</span><code>${esc(payload.policy_version)}</code></div>
							<div><span>Payload hash</span><code>${esc(receipt.envelope.payload_sha256)}</code></div>
							<div><span>Signer</span><code>${esc(receipt.envelope.alg)} · ${esc(receipt.envelope.kid)}</code></div>
						</div>
					</details>`;
				})
				.join("")
		: `<div class="receipt-empty"><div class="receipt-empty__mark">✓</div><h2>No trust receipts in this view</h2><p>Receipts appear after an owned proxy tenant evaluates traffic. Raw prompts and responses are never stored in this ledger.</p><a href="/console/onboarding">Connect a protected endpoint →</a></div>`;

	return `<style>
.receipts{--receipt-ink:#eceae4;--receipt-secondary:#aaa79f;--receipt-tertiary:#77746d;--receipt-muted:#55534d;--receipt-surface:#101214;--receipt-surface-raised:#15181a;--receipt-line:rgba(236,234,228,.09);--receipt-green:#70b889;--receipt-red:#d46b65;--receipt-amber:#d6a65d;--receipt-blue:#7a9cc6;color:var(--receipt-ink)}
.receipt-head{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:24px;align-items:end;margin-bottom:18px}.receipt-kicker{color:#c9a86a;font:600 10px 'JetBrains Mono',monospace;letter-spacing:.12em;text-transform:uppercase}.receipt-head h2{margin:6px 0 5px;font-size:25px;letter-spacing:-.035em}.receipt-head p{max-width:680px;color:var(--receipt-tertiary);font-size:12px;line-height:1.6}.receipt-filter{display:flex;align-items:end;gap:8px}.receipt-filter label{display:grid;gap:5px;color:var(--receipt-tertiary);font-size:9px;text-transform:uppercase;letter-spacing:.08em}.receipt-filter select{min-width:130px;min-height:40px;border:1px solid var(--receipt-line);border-radius:7px;background:#090a0b;color:var(--receipt-ink);padding:0 10px}.receipt-filter button{min-height:40px;border:0;border-radius:7px;background:#c9a86a;color:#17140e;padding:0 14px;font-weight:700;cursor:pointer;transition-property:background-color,box-shadow,scale;transition-duration:150ms;transition-timing-function:ease-out}.receipt-filter button:hover{background:#d8b878;box-shadow:0 6px 18px rgba(201,168,106,.12)}.receipt-filter button:active{scale:.96}
.receipt-metrics{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));margin-bottom:16px;border-radius:10px;background:var(--receipt-surface);box-shadow:0 0 0 1px var(--receipt-line);overflow:hidden}.receipt-metric{padding:15px 16px;border-right:1px solid var(--receipt-line)}.receipt-metric:last-child{border:0}.receipt-metric span,.receipt-metric small{display:block}.receipt-metric span{color:var(--receipt-muted);font-size:9px;text-transform:uppercase;letter-spacing:.08em}.receipt-metric strong{display:block;margin:8px 0 4px;font:600 21px 'JetBrains Mono',monospace;font-variant-numeric:tabular-nums}.receipt-metric small{color:var(--receipt-tertiary);font-size:10px}
.receipt-ledger{border-radius:10px;background:var(--receipt-surface);box-shadow:0 0 0 1px var(--receipt-line);overflow:hidden}.receipt-ledger__head{display:grid;grid-template-columns:84px minmax(210px,1.1fr) minmax(180px,1fr) 72px 70px;gap:12px;padding:10px 14px;border-bottom:1px solid var(--receipt-line);color:var(--receipt-muted);font-size:9px;text-transform:uppercase;letter-spacing:.08em}.receipt-row{border-bottom:1px solid rgba(236,234,228,.055)}.receipt-row:last-child{border:0}.receipt-row summary{display:grid;grid-template-columns:84px minmax(210px,1.1fr) minmax(180px,1fr) 72px 70px;gap:12px;align-items:center;min-height:62px;padding:10px 14px;list-style:none;cursor:pointer;transition-property:background-color;transition-duration:150ms;transition-timing-function:ease-out}.receipt-row summary::-webkit-details-marker{display:none}.receipt-row summary:hover,.receipt-row[open] summary{background:var(--receipt-surface-raised)}.receipt-decision,.receipt-proof{display:inline-flex;width:max-content;border-radius:999px;padding:4px 7px;font:600 9px 'JetBrains Mono',monospace;text-transform:uppercase}.receipt-decision.is-allow{color:var(--receipt-green);background:rgba(112,184,137,.09)}.receipt-decision.is-block{color:var(--receipt-red);background:rgba(212,107,101,.09)}.receipt-decision.is-challenge{color:var(--receipt-amber);background:rgba(214,166,93,.09)}.receipt-decision.is-observe{color:var(--receipt-blue);background:rgba(122,156,198,.09)}.receipt-primary strong,.receipt-primary small{display:block}.receipt-primary strong{font:500 10px 'JetBrains Mono',monospace}.receipt-primary small{margin-top:4px;color:var(--receipt-muted);font-size:9px}.receipt-reasons{overflow:hidden;color:var(--receipt-secondary);font:500 9px 'JetBrains Mono',monospace;text-overflow:ellipsis;white-space:nowrap}.receipt-latency{color:var(--receipt-secondary);font:500 10px 'JetBrains Mono',monospace;font-variant-numeric:tabular-nums}.receipt-proof.is-verified{color:var(--receipt-green);background:rgba(112,184,137,.09)}.receipt-proof.is-invalid{color:var(--receipt-red);background:rgba(212,107,101,.09)}.receipt-detail{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:1px;padding:1px;background:var(--receipt-line)}.receipt-detail>div{min-width:0;padding:12px 14px;background:#0d0f10}.receipt-detail span,.receipt-detail code{display:block}.receipt-detail span{margin-bottom:6px;color:var(--receipt-muted);font-size:9px;text-transform:uppercase;letter-spacing:.07em}.receipt-detail code{overflow-wrap:anywhere;color:var(--receipt-secondary);font:10px/1.5 'JetBrains Mono',monospace}
.receipt-empty{display:grid;place-items:center;min-height:330px;padding:40px;text-align:center}.receipt-empty__mark{display:grid;place-items:center;width:42px;height:42px;margin-bottom:14px;border-radius:12px;background:rgba(112,184,137,.09);color:var(--receipt-green);box-shadow:0 0 0 1px rgba(112,184,137,.18)}.receipt-empty h2{font-size:16px}.receipt-empty p{max-width:480px;margin-top:8px;color:var(--receipt-tertiary);font-size:12px;line-height:1.6}.receipt-empty a{display:inline-flex;align-items:center;min-height:40px;margin-top:16px;color:#c9a86a;font-size:11px;text-decoration:none}
.receipts{--receipt-ink:#172033;--receipt-secondary:#536071;--receipt-tertiary:#74808e;--receipt-muted:#98a1ac;--receipt-surface:#fff;--receipt-surface-raised:#f3f6f8;--receipt-line:rgba(23,32,51,.10);--receipt-green:#357154;--receipt-red:#a44945;--receipt-amber:#8b651f;--receipt-blue:#315f86;font-family:var(--font)}.receipt-kicker,.receipt-empty a{color:var(--accent)}.receipt-filter select{background:var(--bg-inset);border-color:rgba(23,32,51,.14)}.receipt-filter button{background:var(--accent);color:#fff}.receipt-filter button:hover{background:var(--accent-hover);box-shadow:0 6px 18px rgba(49,95,134,.14)}.receipt-metrics,.receipt-ledger{border-radius:14px;box-shadow:0 0 0 1px var(--receipt-line),0 9px 26px rgba(35,52,72,.035)}.receipt-row{border-bottom-color:rgba(23,32,51,.055)}.receipt-detail>div{background:#f7f9fb}
@media(max-width:900px){.receipt-head{grid-template-columns:1fr}.receipt-filter{justify-content:flex-start}.receipt-metrics{grid-template-columns:repeat(2,1fr)}.receipt-ledger__head{display:none}.receipt-row summary{grid-template-columns:82px 1fr 62px}.receipt-reasons{grid-column:2}.receipt-latency{grid-column:3;grid-row:1}.receipt-proof{grid-column:3;grid-row:2}.receipt-detail{grid-template-columns:1fr}}
@media(max-width:600px){.receipt-filter{display:grid;grid-template-columns:1fr 1fr}.receipt-filter button{grid-column:1/3}.receipt-metrics{grid-template-columns:1fr}.receipt-metric{border-right:0;border-bottom:1px solid var(--receipt-line)}.receipt-row summary{grid-template-columns:1fr auto}.receipt-decision{grid-column:1}.receipt-primary{grid-column:1/3}.receipt-reasons{grid-column:1/3}.receipt-latency{grid-column:1;grid-row:auto}.receipt-proof{grid-column:2;grid-row:auto}}
@media(prefers-reduced-motion:reduce){.receipts *{transition-duration:0ms!important}}
</style><section class="receipts"><header class="receipt-head"><div><div class="receipt-kicker">Signed decision evidence</div><h2>Trust receipt ledger</h2><p>Cryptographically signed policy decisions for the API tenants this account owns. Content is excluded; only decision provenance, policy, identity reference, and timing are retained.</p></div><form class="receipt-filter" method="get" action="/console/receipts">${orgField}<label>Decision<select name="decision"><option value="">All decisions</option><option value="allow"${decision === "allow" ? " selected" : ""}>Allow</option><option value="observe"${decision === "observe" ? " selected" : ""}>Observe</option><option value="challenge"${decision === "challenge" ? " selected" : ""}>Challenge</option><option value="block"${decision === "block" ? " selected" : ""}>Block</option></select></label><label>Rows<select name="limit"><option value="25"${limit === 25 ? " selected" : ""}>25</option><option value="50"${limit === 50 ? " selected" : ""}>50</option><option value="100"${limit === 100 ? " selected" : ""}>100</option></select></label><button type="submit">Apply</button></form></header><section class="receipt-metrics" aria-label="Receipt summary"><div class="receipt-metric"><span>Visible receipts</span><strong>${rows.length}</strong><small>Within this filtered view</small></div><div class="receipt-metric"><span>Blocked decisions</span><strong>${blocks}</strong><small>Stopped before upstream</small></div><div class="receipt-metric"><span>Signatures verified</span><strong>${verified}/${rows.length}</strong><small>Ed25519 envelope validation</small></div><div class="receipt-metric"><span>Average decision</span><strong>${averageLatency ?? "—"}${averageLatency === null ? "" : " ms"}</strong><small>${tenantCount} owned API tenant${tenantCount === 1 ? "" : "s"}</small></div></section><section class="receipt-ledger"><div class="receipt-ledger__head"><span>Decision</span><span>Receipt / tenant</span><span>Reason codes</span><span>Latency</span><span>Proof</span></div>${receiptRows}</section></section>`;
}
