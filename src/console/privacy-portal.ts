import type {
	PrivacyRequestEvent,
	PrivacyRequestStatus,
	PrivacyRequestType,
	SubjectPrivacySnapshot,
} from "../privacy/subject-rights.js";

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

const REQUEST_LABELS: Record<
	PrivacyRequestType,
	{ label: string; note: string }
> = {
	access_export: {
		label: "Receive my records",
		note: "Request a portable copy of the personal data linked to this identity.",
	},
	correction: {
		label: "Correct a record",
		note: "Identify information you believe is incomplete or inaccurate.",
	},
	processing_restriction: {
		label: "Restrict processing",
		note: "Ask that contested data be limited while it is reviewed.",
	},
	deletion: {
		label: "Request deletion",
		note: "Request deletion where legal retention and active contracts permit it.",
	},
	consent_withdrawal: {
		label: "Withdraw consent",
		note: "Stop optional processing that relies on your consent.",
	},
	automated_decision_explanation: {
		label: "Explain a decision",
		note: "Ask for the factors, evidence and human review path behind a decision.",
	},
	credit_decision_dispute: {
		label: "Dispute a credit decision",
		note: "Challenge a decision or the information used to reach it.",
	},
};

const STATUS_LABELS: Record<PrivacyRequestStatus, string> = {
	submitted: "Received",
	identity_verification: "Verifying identity",
	in_review: "In review",
	awaiting_subject: "Waiting for you",
	fulfilled: "Completed",
	partially_fulfilled: "Partially completed",
	denied: "Not fulfilled",
	withdrawn: "Withdrawn",
};

function date(value: string): string {
	const parsed = new Date(value);
	return Number.isFinite(parsed.getTime())
		? new Intl.DateTimeFormat("en", {
				dateStyle: "medium",
				timeStyle: "short",
			}).format(parsed)
		: "—";
}

function shortRef(value: string): string {
	return value.length > 22 ? `${value.slice(0, 12)}…${value.slice(-7)}` : value;
}

function eventForRequest(
	events: PrivacyRequestEvent[],
	requestId: string,
): PrivacyRequestEvent[] {
	return events.filter((event) => event.requestId === requestId);
}

export function renderSubjectPrivacyPortal(
	snapshot: SubjectPrivacySnapshot,
	feedback?: { tone: "notice" | "error"; message: string },
): string {
	const active = snapshot.requests.filter(
		(request) =>
			!["fulfilled", "partially_fulfilled", "denied", "withdrawn"].includes(
				request.status,
			),
	).length;
	const references = snapshot.bindings
		.map(
			(binding, index) => `<label class="pp-ref">
			<input type="radio" name="subjectRef" value="${esc(binding.subjectRef)}"${index === 0 ? " checked" : ""}>
			<span><b>Verified identity ${index + 1}</b><small>${esc(shortRef(binding.subjectRef))}</small></span>
		</label>`,
		)
		.join("");
	const requestChoices = Object.entries(REQUEST_LABELS)
		.map(
			([value, copy], index) => `<label class="pp-choice">
			<input type="radio" name="requestType" value="${esc(value)}"${index === 0 ? " checked" : ""}>
			<span><b>${esc(copy.label)}</b><small>${esc(copy.note)}</small></span>
		</label>`,
		)
		.join("");
	const requestRows = snapshot.requests.length
		? snapshot.requests
				.map((request) => {
					const events = eventForRequest(snapshot.events, request.requestId)
						.map(
							(event) =>
								`<li><i></i><div><b>${esc(STATUS_LABELS[event.toStatus])}</b><span>${esc(event.reasonCode.replaceAll("_", " ").toLowerCase())}</span><time>${esc(date(event.createdAt))}</time></div></li>`,
						)
						.join("");
					const withdrawable = [
						"submitted",
						"identity_verification",
						"in_review",
						"awaiting_subject",
					].includes(request.status);
					return `<article class="pp-request">
					<header><div><span class="pp-status is-${esc(request.status)}">${esc(STATUS_LABELS[request.status])}</span><h3>${esc(REQUEST_LABELS[request.requestType].label)}</h3></div><time>Due ${esc(date(request.dueAt))}</time></header>
					<div class="pp-request-meta"><span>Submitted ${esc(date(request.submittedAt))}</span><code>${esc(shortRef(request.requestId))}</code></div>
					<ol class="pp-timeline">${events}</ol>
					${request.resolutionCode ? `<p class="pp-resolution"><b>Resolution</b>${esc(request.resolutionCode.replaceAll("_", " ").toLowerCase())}</p>` : ""}
					${withdrawable ? `<form method="post" action="/console/privacy/requests/${encodeURIComponent(request.requestId)}/withdraw"><input type="hidden" name="organizationId" value="${esc(snapshot.organizationId)}"><button class="pp-text-button" type="submit">Withdraw request</button></form>` : ""}
				</article>`;
				})
				.join("")
		: `<div class="pp-empty"><span>0</span><div><b>No rights requests yet</b><p>When you submit one, every status change will appear here.</p></div></div>`;
	const disclosures = snapshot.disclosures.length
		? snapshot.disclosures
				.map(
					(disclosure) =>
						`<li><div class="pp-ledger-mark"></div><div><b>${esc(disclosure.operation === "disclose" ? "Disclosed" : "Accessed")}</b><span>${esc(disclosure.purpose.replaceAll("_", " "))}</span></div><div><span>${esc(disclosure.principalId)}</span><small>${esc(disclosure.legalBasis ?? "authorized grant")}</small></div><time>${esc(date(disclosure.decidedAt))}</time><code title="Signed receipt hash">${esc(shortRef(disclosure.receiptHash))}</code></li>`,
				)
				.join("")
		: `<li class="pp-ledger-empty"><b>No disclosures recorded</b><span>This verified identity has no allowed evidence-access receipts.</span></li>`;
	const claims = snapshot.claims.length
		? snapshot.claims
				.map(
					(claim) =>
						`<li><div><span class="pp-claim-state${claim.revoked ? " is-revoked" : ""}">${claim.revoked ? "Revoked" : "Current"}</span><b>${esc(claim.claimType.replaceAll(".", " "))}</b><small>${esc(claim.purpose.replaceAll("_", " "))}</small></div><div><span>Issued ${esc(date(claim.issuedAt))}</span><small>Expires ${esc(date(claim.expiresAt))}</small></div></li>`,
				)
				.join("")
		: `<li class="pp-ledger-empty"><b>No minimal claims linked</b><span>Raw verification documents are not shown here.</span></li>`;
	const feedbackHtml = feedback
		? `<div class="pp-feedback is-${esc(feedback.tone)}" role="status">${esc(feedback.message)}</div>`
		: "";

	return `<style>
.privacy-portal{--pp-paper:#f7f6f2;--pp-sheet:#fcfbf8;--pp-inset:#f0efe9;--pp-ink:#1e2329;--pp-secondary:#5e666f;--pp-tertiary:#7b8289;--pp-muted:#9ca1a6;--pp-rule:rgba(30,35,41,.1);--pp-rule-strong:rgba(30,35,41,.18);--pp-blue:#285b91;--pp-blue-soft:#e9f0f7;--pp-green:#2d6a4f;--pp-green-soft:#e8f2ec;--pp-amber:#8a6116;--pp-amber-soft:#f6efdc;--pp-red:#9a3e3e;--pp-red-soft:#f7eaea;color:var(--pp-ink);font-family:-apple-system,BlinkMacSystemFont,"SF Pro Text","Segoe UI",sans-serif;-webkit-font-smoothing:antialiased;font-optical-sizing:auto;max-width:1240px;margin:0 auto;padding:8px 0 72px}.pp-head{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:32px;align-items:end;padding:24px 0 30px}.pp-eyebrow{font-size:11px;font-weight:650;letter-spacing:.09em;text-transform:uppercase;color:var(--pp-blue);margin-bottom:10px}.pp-head h2{font-size:clamp(30px,4vw,48px);line-height:1.02;letter-spacing:-.035em;text-wrap:balance;margin:0 0 12px}.pp-head p{max-width:700px;margin:0;color:var(--pp-secondary);font-size:15px;line-height:1.6;text-wrap:pretty}.pp-summary{display:flex;align-items:center;gap:22px;background:var(--pp-sheet);box-shadow:0 0 0 1px var(--pp-rule),0 8px 24px rgba(30,35,41,.04);border-radius:18px;padding:16px 18px}.pp-summary div{display:grid;gap:3px}.pp-summary b{font-size:22px;line-height:1;font-variant-numeric:tabular-nums}.pp-summary span{font-size:11px;color:var(--pp-tertiary)}.pp-summary i{width:1px;height:28px;background:var(--pp-rule)}.pp-feedback{padding:12px 15px;border-radius:12px;margin-bottom:18px;font-size:13px;font-weight:560}.pp-feedback.is-notice{background:var(--pp-green-soft);color:var(--pp-green)}.pp-feedback.is-error{background:var(--pp-red-soft);color:var(--pp-red)}.pp-layout{display:grid;grid-template-columns:minmax(0,1.5fr) minmax(310px,.72fr);gap:22px;align-items:start}.pp-stack{display:grid;gap:22px}.pp-sheet{background:var(--pp-sheet);box-shadow:0 0 0 1px var(--pp-rule),0 12px 34px rgba(30,35,41,.035);border-radius:20px;padding:24px}.pp-sheet-head{display:flex;justify-content:space-between;gap:20px;align-items:start;margin-bottom:20px}.pp-sheet-head h3{margin:0 0 5px;font-size:17px;letter-spacing:-.015em}.pp-sheet-head p{margin:0;color:var(--pp-tertiary);font-size:12px;line-height:1.5}.pp-sheet-head span{font-size:11px;color:var(--pp-tertiary);white-space:nowrap}.pp-action{position:sticky;top:24px}.pp-action form{display:grid;gap:18px}.pp-fieldset{border:0;padding:0;margin:0;display:grid;gap:8px}.pp-fieldset legend{font-size:11px;font-weight:650;color:var(--pp-secondary);letter-spacing:.025em;margin-bottom:8px}.pp-choice,.pp-ref{display:block;position:relative}.pp-choice input,.pp-ref input{position:absolute;opacity:0;pointer-events:none}.pp-choice span,.pp-ref span{display:grid;gap:3px;background:var(--pp-inset);box-shadow:inset 0 0 0 1px transparent;border-radius:12px;padding:12px 13px;cursor:pointer;transition-property:background-color,box-shadow,transform;transition-duration:160ms;transition-timing-function:cubic-bezier(.2,0,0,1)}.pp-choice span b,.pp-ref span b{font-size:12px}.pp-choice span small,.pp-ref span small{font-size:11px;color:var(--pp-tertiary);line-height:1.4}.pp-choice input:checked+span,.pp-ref input:checked+span{background:var(--pp-blue-soft);box-shadow:inset 0 0 0 1px rgba(40,91,145,.28)}.pp-choice input:focus-visible+span,.pp-ref input:focus-visible+span{outline:3px solid rgba(40,91,145,.24);outline-offset:2px}.pp-choice:active span,.pp-ref:active span{transform:scale(.98)}.pp-target{display:grid;gap:6px}.pp-target label{font-size:11px;font-weight:650;color:var(--pp-secondary)}.pp-target input{width:100%;box-sizing:border-box;min-height:42px;border:0;border-radius:10px;background:var(--pp-inset);box-shadow:inset 0 0 0 1px var(--pp-rule);padding:10px 12px;color:var(--pp-ink);font:inherit;font-size:12px;transition-property:box-shadow,background-color;transition-duration:160ms}.pp-target input:focus{outline:0;background:var(--pp-sheet);box-shadow:inset 0 0 0 1px var(--pp-blue),0 0 0 3px rgba(40,91,145,.14)}.pp-target small{color:var(--pp-muted);font-size:10px;line-height:1.45}.pp-submit{min-height:44px;border:0;border-radius:11px;background:var(--pp-blue);color:white;font:inherit;font-size:12px;font-weight:650;padding:0 16px;cursor:pointer;transition-property:transform,background-color;transition-duration:130ms}.pp-submit:hover{background:#214d7b}.pp-submit:active{transform:scale(.96)}.pp-caution{background:var(--pp-amber-soft);border-radius:12px;padding:12px 13px;color:var(--pp-amber);font-size:11px;line-height:1.5}.pp-caution b{display:block;margin-bottom:3px}.pp-request-list{display:grid;gap:12px}.pp-request{background:var(--pp-paper);border-radius:15px;padding:16px;box-shadow:inset 0 0 0 1px var(--pp-rule)}.pp-request header{display:flex;justify-content:space-between;gap:18px;align-items:start}.pp-request h3{font-size:14px;margin:8px 0 0}.pp-request header>time{font-size:10px;color:var(--pp-tertiary);font-variant-numeric:tabular-nums}.pp-status,.pp-claim-state{display:inline-flex;align-items:center;min-height:20px;border-radius:999px;padding:0 8px;font-size:9px;font-weight:700;letter-spacing:.04em;text-transform:uppercase;background:var(--pp-blue-soft);color:var(--pp-blue)}.pp-status.is-fulfilled,.pp-status.is-partially_fulfilled,.pp-claim-state{background:var(--pp-green-soft);color:var(--pp-green)}.pp-status.is-denied,.pp-status.is-withdrawn,.pp-claim-state.is-revoked{background:var(--pp-red-soft);color:var(--pp-red)}.pp-status.is-awaiting_subject{background:var(--pp-amber-soft);color:var(--pp-amber)}.pp-request-meta{display:flex;justify-content:space-between;margin:11px 0 8px;font-size:10px;color:var(--pp-muted)}.pp-request-meta code,.pp-ledger code{font-family:"SFMono-Regular",Consolas,monospace;font-size:9px}.pp-timeline{list-style:none;padding:0;margin:12px 0;display:grid}.pp-timeline li{display:grid;grid-template-columns:12px 1fr;gap:8px;min-height:38px}.pp-timeline i{width:7px;height:7px;border-radius:50%;background:var(--pp-blue);margin-top:5px;box-shadow:0 0 0 4px var(--pp-blue-soft)}.pp-timeline li:not(:last-child) i:after{content:"";display:block;width:1px;height:28px;background:var(--pp-rule-strong);margin:7px 0 0 3px}.pp-timeline div{display:grid;grid-template-columns:auto 1fr auto;gap:8px;align-items:start}.pp-timeline b{font-size:10px}.pp-timeline span,.pp-timeline time{font-size:9px;color:var(--pp-muted)}.pp-timeline time{font-variant-numeric:tabular-nums}.pp-resolution{display:grid;gap:3px;background:var(--pp-sheet);border-radius:9px;padding:10px;font-size:10px;color:var(--pp-secondary)}.pp-text-button{min-height:40px;border:0;background:transparent;color:var(--pp-red);font:inherit;font-size:10px;font-weight:650;padding:0;cursor:pointer}.pp-text-button:hover{text-decoration:underline}.pp-empty{min-height:108px;display:flex;align-items:center;gap:18px;color:var(--pp-tertiary)}.pp-empty>span{font-size:42px;font-weight:650;color:var(--pp-rule-strong);font-variant-numeric:tabular-nums}.pp-empty b{display:block;color:var(--pp-secondary);font-size:12px}.pp-empty p{margin:4px 0 0;font-size:11px}.pp-ledger,.pp-claims{list-style:none;padding:0;margin:0;display:grid}.pp-ledger li{display:grid;grid-template-columns:8px 1.1fr 1fr auto auto;gap:12px;align-items:center;padding:12px 0;box-shadow:inset 0 -1px 0 var(--pp-rule)}.pp-ledger li:last-child{box-shadow:none}.pp-ledger-mark{width:7px;height:7px;border-radius:50%;background:var(--pp-green)}.pp-ledger b,.pp-claims b{font-size:11px}.pp-ledger span,.pp-ledger small,.pp-ledger time,.pp-claims span,.pp-claims small{display:block;font-size:9px;color:var(--pp-tertiary);line-height:1.45}.pp-ledger time{font-variant-numeric:tabular-nums;white-space:nowrap}.pp-ledger-empty{display:block!important;padding:18px 0!important}.pp-claims li{display:flex;justify-content:space-between;gap:18px;padding:13px 0;box-shadow:inset 0 -1px 0 var(--pp-rule)}.pp-claims li:last-child{box-shadow:none}.pp-claims li>div{display:grid;gap:4px}.pp-claims li>div:last-child{text-align:right}.pp-claim-state{width:max-content}.pp-no-binding{display:grid;gap:14px;padding:18px;background:var(--pp-amber-soft);border-radius:14px;color:var(--pp-amber)}.pp-no-binding h3{margin:0;font-size:15px}.pp-no-binding p{margin:0;font-size:11px;line-height:1.55}.pp-no-binding code{font-size:10px;overflow-wrap:anywhere}@media(max-width:900px){.pp-head{grid-template-columns:1fr}.pp-summary{width:max-content}.pp-layout{grid-template-columns:1fr}.pp-action{position:static}.pp-ledger li{grid-template-columns:8px 1fr auto}.pp-ledger li>div:nth-of-type(3),.pp-ledger code{display:none}}@media(max-width:560px){.privacy-portal{padding-top:0}.pp-head{padding-top:8px}.pp-sheet{padding:18px;border-radius:16px}.pp-summary{width:auto;justify-content:space-between}.pp-request header,.pp-sheet-head{display:grid}.pp-timeline div{grid-template-columns:1fr}.pp-ledger li{grid-template-columns:8px 1fr}.pp-ledger time{display:none}}@media(prefers-reduced-motion:reduce){.pp-choice span,.pp-ref span,.pp-submit{transition-property:opacity;transition-duration:100ms;transform:none!important}}@media(prefers-reduced-transparency:reduce){.pp-sheet,.pp-summary{background:#fff;backdrop-filter:none}}@media(prefers-contrast:more){.pp-sheet,.pp-summary,.pp-request{box-shadow:inset 0 0 0 1px #343a40}.pp-choice input:checked+span,.pp-ref input:checked+span{box-shadow:inset 0 0 0 2px var(--pp-blue)}}
</style><section class="privacy-portal">
	<header class="pp-head"><div><div class="pp-eyebrow">Privacy record</div><h2>Your data, with a visible chain of custody.</h2><p>See the claims and disclosures linked to your verified identity. Request access, correction, restriction, deletion, or human review without exposing your underlying documents.</p></div><div class="pp-summary" aria-label="Privacy summary"><div><b>${active}</b><span>Open requests</span></div><i></i><div><b>${snapshot.disclosures.length}</b><span>Recorded disclosures</span></div><i></i><div><b>${snapshot.claims.filter((claim) => !claim.revoked).length}</b><span>Current claims</span></div></div></header>
	${feedbackHtml}
	${snapshot.bindings.length === 0 ? `<div class="pp-no-binding"><h3>Your account is not yet linked to a verified subject identity.</h3><p>A compliance officer must bind this account to an audience-specific minimal claim with independent approval. Raw KYC documents cannot be used to self-link an account.</p><code>${esc(snapshot.principalId)}</code></div>` : `<div class="pp-layout"><div class="pp-stack"><section class="pp-sheet"><header class="pp-sheet-head"><div><h3>Rights request record</h3><p>Status changes are append-only and tied to a verified subject reference.</p></div><span>${snapshot.requests.length} total</span></header><div class="pp-request-list">${requestRows}</div></section><section class="pp-sheet"><header class="pp-sheet-head"><div><h3>Disclosure record</h3><p>Who accessed encrypted evidence, for what purpose, and under which legal basis.</p></div><span>Signed receipts</span></header><ul class="pp-ledger">${disclosures}</ul></section><section class="pp-sheet"><header class="pp-sheet-head"><div><h3>Minimal claims</h3><p>Verification outcomes are shared as narrow claims—not identity documents.</p></div><span>Revocation checked</span></header><ul class="pp-claims">${claims}</ul></section></div><aside class="pp-sheet pp-action"><header class="pp-sheet-head"><div><h3>Exercise a right</h3><p>Submitting starts a tracked request. It does not silently alter legal or lending records.</p></div></header><form method="post" action="/console/privacy/requests"><input type="hidden" name="organizationId" value="${esc(snapshot.organizationId)}"><fieldset class="pp-fieldset"><legend>Verified identity</legend>${references}</fieldset><fieldset class="pp-fieldset"><legend>What would you like to do?</legend>${requestChoices}</fieldset><div class="pp-target"><label for="privacy-target">Record or decision reference</label><input id="privacy-target" name="targetReference" placeholder="Optional receipt, claim, facility or evidence reference" autocomplete="off"><small>The reference is hashed before storage. Leave blank to apply the request to all linked records.</small></div><div class="pp-target"><label for="privacy-details">Encrypted supporting evidence ID</label><input id="privacy-details" name="detailsEvidenceId" placeholder="ev1_…" pattern="ev1_[0-9a-fA-F-]{36}" autocomplete="off"><small>Optional. Uploads must enter the encrypted evidence vault first.</small></div><div class="pp-caution"><b>Deletion is reviewed, not instant.</b>Legal retention, active contracts, fraud prevention, and audit duties may require some records to remain. Any limitation will be explained in the response.</div><button class="pp-submit" type="submit">Submit tracked request</button></form></aside></div>`}
</section>`;
}
