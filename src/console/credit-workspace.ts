import type { getCustodyWorkspaceSnapshot } from "../custody-workspace.js";

type Snapshot = Awaited<ReturnType<typeof getCustodyWorkspaceSnapshot>>;

type CreditWorkspaceOptions = {
	organizationId: string;
	roles: string[];
	view?: string;
	notice?: string;
	error?: string;
};

const CREDIT_WORKSPACE_VIEWS = [
	"overview",
	"workflow",
	"operations",
	"portfolio",
	"committee",
	"governance",
] as const;

type CreditWorkspaceView = (typeof CREDIT_WORKSPACE_VIEWS)[number];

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

function statusLabel(status: string): string {
	return status.replaceAll("_", " ").toLowerCase();
}

function statusClass(status: string): string {
	if (
		[
			"pass",
			"approved",
			"active",
			"cleared",
			"funded",
			"repaid",
			"recovered",
		].includes(status)
	)
		return "is-pass";
	if (
		[
			"block",
			"rejected",
			"revoked",
			"suspended",
			"defaulted",
			"critical",
		].includes(status)
	)
		return "is-block";
	if (["review", "pending", "routine"].includes(status)) return "is-review";
	return "is-muted";
}

export function renderCreditWorkspace(
	snapshot: Snapshot,
	selectedAssetId?: string,
	options: CreditWorkspaceOptions = {
		organizationId: "system",
		roles: [],
	},
): string {
	const organizationId = options.organizationId;
	const organizationQuery = `organizationId=${encodeURIComponent(organizationId)}`;
	const view = CREDIT_WORKSPACE_VIEWS.includes(
		options.view as CreditWorkspaceView,
	)
		? (options.view as CreditWorkspaceView)
		: "overview";
	const viewHref = (targetView: CreditWorkspaceView, extra = "") =>
		`/console/credit?${organizationQuery}&view=${targetView}${extra ? `&${extra}` : ""}`;
	const viewLink = (targetView: CreditWorkspaceView, label: string) =>
		`<a href="${viewHref(targetView)}"${view === targetView ? ' aria-current="page"' : ""}>${label}</a>`;
	const hasRole = (role: string) => options.roles.includes(role);
	const selected =
		snapshot.assets.find((item) => item.asset.assetId === selectedAssetId) ??
		snapshot.assets[0];
	const clearedGateCount =
		selected?.gates.filter((gate) => gate.status === "pass").length ?? 0;
	const gateCount = selected?.gates.length ?? 0;
	const gateProgress = gateCount
		? Math.round((clearedGateCount / gateCount) * 100)
		: 0;
	const p = snapshot.portfolio;
	const coverage =
		p.collateralCoverageBps === null
			? "—"
			: (p.collateralCoverageBps / 100).toFixed(0);
	const displayCurrency = p.currency === "MULTI" ? "USD" : p.currency;
	const outstandingDisplay =
		p.loanCount === 0 ? "No active exposure" : p.display.outstandingPrincipal;
	const collateralDisplay =
		p.assetCount === 0 ? "No controlled collateral" : p.display.collateralValue;
	const defaultedDisplay =
		p.loanCount === 0 ? "None" : p.display.defaultedPrincipal;
	const unresolvedSecurity = snapshot.agentSecurity.reduce(
		(sum, item) => sum + item.unresolvedSecurityBlocks,
		0,
	);
	const rail = selected
		? selected.gates
				.map(
					(gate, index) => `<div class="cw-gate ${statusClass(gate.status)}">
					<div class="cw-gate-index">0${index + 1}</div>
					<div class="cw-gate-state">${gate.status === "pass" ? "cleared" : gate.status === "not_applicable" ? "n/a" : gate.status}</div>
					<strong>${esc(gate.label)}</strong>
					<span>${esc(gate.detail)}</span>
				</div>`,
				)
				.join("")
		: [
				["Asset passport", "Register the asset and SPV evidence."],
				["Legal evidence", "Verify title, liens, and provenance."],
				["Custody control", "Confirm trustee and custodian authority."],
				["Value protection", "Bind appraisal and insurance."],
				["Compliance", "Clear parties, funds, and jurisdiction."],
				["Committee", "Approve one policy-safe offer."],
				["Servicing", "Reconcile repayment or controlled recovery."],
			]
				.map(
					(
						[label, detail],
						index,
					) => `<div class="cw-gate ${index === 0 ? "is-review" : "is-muted"}">
						<div class="cw-gate-index">0${index + 1}</div>
						<div class="cw-gate-state">${index === 0 ? "start here" : "locked"}</div>
						<strong>${label}</strong><span>${detail}</span>
					</div>`,
				)
				.join("");
	const nextGate = selected?.gates.find((gate) => gate.status !== "pass");
	const nextActionTitle = selected
		? (nextGate?.label ?? "Evidence gates cleared")
		: "Open an asset passport";
	const nextActionDetail = selected
		? (nextGate?.detail ??
			"The facility still requires authenticated committee authority before capital can move.")
		: "Create the asset identity and bind its SPV evidence before any verification work begins.";
	const actions = snapshot.actionQueue.length
		? snapshot.actionQueue
				.slice(0, 12)
				.map(
					(item) => `<li class="cw-action">
					<span class="cw-severity ${statusClass(item.severity)}">${esc(item.severity)}</span>
					<div><strong>${esc(item.title)}</strong><span>${esc(item.category)} · ${esc(item.detail)}</span></div>
					${item.assetId ? `<a href="${viewHref("workflow", `assetId=${encodeURIComponent(item.assetId)}`)}">inspect</a>` : ""}
				</li>`,
				)
				.join("")
		: `<li class="cw-empty">No unresolved operating exceptions.</li>`;
	const assets = snapshot.assets.length
		? snapshot.assets
				.map((item) => {
					const appraisal = item.attestations
						.filter(
							(attestation) =>
								attestation.schema === "asset.valuation.completed.v1",
						)
						.at(-1)?.claims.marketValueCents;
					const displayValue =
						typeof appraisal === "number"
							? new Intl.NumberFormat("en-US", {
									style: "currency",
									currency:
										snapshot.loans.find(
											({ loan }) => loan.assetId === item.asset.assetId,
										)?.loan.currency ?? displayCurrency,
									maximumFractionDigits: 0,
								}).format(appraisal / 100)
							: "—";
					return `<tr>
					<td><a class="cw-id" href="${viewHref("workflow", `assetId=${encodeURIComponent(item.asset.assetId)}`)}">${esc(item.asset.assetId.slice(0, 18))}</a><span>${esc(item.asset.description)}</span></td>
					<td>${esc(item.asset.assetClass.replaceAll("_", " "))}</td>
					<td>${esc(item.asset.jurisdiction)}</td>
					<td class="cw-money">${esc(displayValue)}</td>
					<td><span class="cw-status ${statusClass(item.state)}">${esc(statusLabel(item.state))}</span></td>
					<td><span class="cw-status ${item.fundingReady ? "is-pass" : "is-block"}">${item.fundingReady ? "ready" : "blocked"}</span></td>
				</tr>`;
				})
				.join("")
		: `<tr><td colspan="6" class="cw-empty">No asset passports have been opened.</td></tr>`;
	const loans = snapshot.loans.length
		? snapshot.loans
				.map(
					({ loan }) => `<tr>
					<td><span class="cw-id">${esc(loan.loanId.slice(0, 18))}</span><span>${esc(loan.borrowerRef)}</span></td>
					<td>${esc(loan.borrowerType ?? "business")}${loan.borrowerAgentId !== undefined ? ` · agent ${loan.borrowerAgentId}` : ""}</td>
					<td class="cw-money">${esc(new Intl.NumberFormat("en-US", { style: "currency", currency: loan.currency, maximumFractionDigits: 0 }).format(loan.principalCents / 100))}</td>
					<td class="cw-money">${esc(new Intl.NumberFormat("en-US", { style: "currency", currency: loan.currency, maximumFractionDigits: 0 }).format(loan.remainingPrincipalCents / 100))}</td>
					<td><span class="cw-status ${statusClass(loan.status)}">${esc(loan.status)}</span></td>
					<td class="cw-id">${esc(loan.committeeProposalId.slice(0, 18))}</td>
				</tr>`,
				)
				.join("")
		: `<tr><td colspan="6" class="cw-empty">No loans have been originated.</td></tr>`;
	const proposals = snapshot.proposals.length
		? snapshot.proposals
				.slice(0, 10)
				.map(
					(proposal) => `<tr>
					<td><span class="cw-id">${esc(proposal.proposalId.slice(0, 18))}</span><span>${esc(proposal.borrowerRef)}</span></td>
					<td>${esc(proposal.borrowerType)}</td>
					<td>${proposal.approvals.length}/5</td>
					<td>${proposal.securityAssessment ? `<span class="cw-status ${statusClass(proposal.securityAssessment.decision)}">${esc(proposal.securityAssessment.decision)}</span>` : "n/a"}</td>
					<td><span class="cw-status ${statusClass(proposal.status)}">${esc(proposal.status)}</span></td>
				</tr>`,
				)
				.join("")
		: `<tr><td colspan="5" class="cw-empty">No proposals are awaiting committee.</td></tr>`;
	const providers = snapshot.providers.length
		? snapshot.providers
				.map(
					(provider) => `<li class="cw-provider">
					<div><strong>${esc(provider.name)}</strong><span>${esc(provider.roles.join(" · "))}</span></div>
					<span class="cw-status ${statusClass(provider.status)}">${esc(provider.status)}</span>
				</li>`,
				)
				.join("")
		: `<li class="cw-empty">No verification providers registered.</li>`;
	const cases = snapshot.complianceCases.length
		? snapshot.complianceCases
				.slice(0, 10)
				.map(
					(item) => `<li class="cw-case">
					<div><strong>${esc(item.caseType.replaceAll("_", " "))}</strong><span>${esc(item.subjectType)} · ${esc(item.jurisdiction)}</span></div>
					<span class="cw-status ${statusClass(item.status)}">${esc(item.status)}</span>
				</li>`,
				)
				.join("")
		: `<li class="cw-empty">No compliance cases opened.</li>`;
	const audit = snapshot.auditTrail.length
		? snapshot.auditTrail
				.slice(0, 8)
				.map(
					(event) => `<li class="cw-audit-row">
					<time>${esc(event.createdAt.slice(0, 16).replace("T", " "))}</time>
					<div><strong>${esc(event.fromState ?? "origin")} → ${esc(event.toState)}</strong><span>${esc(event.actorRef)} · ${esc(event.eventHash.slice(0, 16))}…</span></div>
				</li>`,
				)
				.join("")
		: `<li class="cw-empty">The custody audit chain is empty.</li>`;
	const policies = snapshot.policies
		.filter((policy) => policy.status === "active")
		.map(
			(policy) => `<tr>
				<td><span class="cw-id">${esc(policy.version)}</span><span>${esc(policy.assetClass.replaceAll("_", " "))}</span></td>
				<td>${esc(policy.jurisdiction)}</td>
				<td class="cw-money">${(policy.advanceRateBps / 100).toFixed(0)}%</td>
				<td class="cw-money">${(policy.liquidityFactorBps / 100).toFixed(0)}%</td>
					<td class="cw-money">${esc(new Intl.NumberFormat("en-US", { style: "currency", currency: displayCurrency, maximumFractionDigits: 0 }).format(policy.maxPrincipalCents / 100))}</td>
				<td class="cw-money">${policy.maxDurationDays}d</td>
				<td><span class="cw-status is-pass">dual approved</span><span>${esc(policy.approvedBy)} · ${esc(policy.approvedBySecond)}</span></td>
			</tr>`,
		)
		.join("");
	const shadow = snapshot.shadowOptimization;
	const shadowRows = shadow.recentRecommendations.length
		? shadow.recentRecommendations
				.map((recommendation) => {
					const actual = shadow.recentActualDecisions.find(
						(decision) =>
							decision.recommendationId === recommendation.recommendationId,
					);
					const recommendedOffer = recommendation.candidates.find(
						(offer) => offer.offerId === recommendation.recommendedOfferId,
					);
					const actualOffer = recommendation.candidates.find(
						(offer) => offer.offerId === actual?.selectedOfferId,
					);
					const outcome = shadow.recentOutcomes.find(
						(item) => item.recommendationId === recommendation.recommendationId,
					);
					const terms = (offer: typeof recommendedOffer) =>
						offer
							? `${new Intl.NumberFormat("en-US", { style: "currency", currency: displayCurrency, maximumFractionDigits: 0 }).format(offer.principalCents / 100)} · ${offer.durationDays}d · ${(offer.aprBps / 100).toFixed(1)}%`
							: "—";
					return `<tr>
					<td><span class="cw-id">${esc(recommendation.recommendationId.slice(0, 18))}</span><span>${esc(recommendation.modelVersion)} · ${recommendation.candidates.length} safe offers</span></td>
					<td><span class="cw-money">${esc(terms(recommendedOffer))}</span><span>p=${(recommendation.recommendationProbability * 100).toFixed(1)}% · confidence ${(recommendation.confidence * 100).toFixed(0)}%</span></td>
					<td>${actual ? `<span class="cw-money">${esc(actual.decision === "approved" ? terms(actualOffer) : actual.decision)}</span><span>${esc(actual.source)} · ${actual.behaviorProbability === null ? "propensity unavailable (not OPE eligible)" : `propensity ${(actual.behaviorProbability * 100).toFixed(1)}%`}</span>` : `<span class="cw-status is-review">awaiting actual</span>`}</td>
						<td>${outcome ? `<span class="cw-status ${outcome.stage === "final" ? "is-pass" : "is-review"}">${esc(outcome.stage)}</span><span class="cw-money">reward ${outcome.reward.toFixed(3)} · net ${esc(new Intl.NumberFormat("en-US", { style: "currency", currency: displayCurrency, maximumFractionDigits: 0 }).format(outcome.netEconomicCents / 100))}</span>` : `<span class="cw-status is-muted">unobserved</span>`}</td>
				</tr>`;
				})
				.join("")
		: `<tr><td colspan="4" class="cw-empty">No shadow recommendations have been generated.</td></tr>`;
	const fairnessFlags = shadow.fairness.cohorts
		.filter((cohort) => cohort.flagged)
		.map(
			(cohort) =>
				`<span class="cw-status is-block">${esc(cohort.dimension)} · ${esc(cohort.cohortHash.slice(0, 8))}</span>`,
		)
		.join("");
	const roleLabels = options.roles.length
		? options.roles
				.map(
					(role) =>
						`<span class="cw-role">${esc(role.replaceAll("_", " "))}</span>`,
				)
				.join("")
		: `<span class="cw-role cw-role--muted">read only</span>`;
	const assetOptions = snapshot.assets
		.map(
			(item) =>
				`<option value="${esc(item.asset.assetId)}"${item.asset.assetId === selected?.asset.assetId ? " selected" : ""}>${esc(item.asset.description)} · ${esc(item.asset.jurisdiction)}</option>`,
		)
		.join("");
	const loanOptions = snapshot.loans
		.map(
			({ loan }) =>
				`<option value="${esc(loan.loanId)}">${esc(loan.borrowerRef)} · ${esc(loan.status)}</option>`,
		)
		.join("");
	const committeeRoles = [
		"credit_officer",
		"risk_officer",
		"compliance_officer",
		"security_officer",
		"operations_officer",
	].filter(hasRole);
	const proposalOptions = snapshot.proposals
		.filter((proposal) => proposal.status === "pending")
		.map(
			(proposal) =>
				`<option value="${esc(proposal.proposalId)}">${esc(proposal.borrowerRef)} · ${proposal.approvals.length}/5 approvals</option>`,
		)
		.join("");
	const workspaceAlert = options.error
		? `<div class="cw-alert cw-alert--error"><strong>Action not completed</strong><span>${esc(options.error)}</span></div>`
		: options.notice
			? `<div class="cw-alert cw-alert--notice"><strong>Operating record updated</strong><span>${esc(options.notice)}</span></div>`
			: "";
	const orgField = `<input type="hidden" name="organizationId" value="${esc(organizationId)}">`;
	const operationForms = `<section class="cw-section cw-operations" id="operations">
		<div class="cw-section-head"><div><h2>Operating desk</h2><p>Role-scoped commands. Every submission enters the immutable organization record.</p></div><span class="cw-status is-muted">real capital disabled</span></div>
		<div class="cw-command-label"><div><strong>Asset setup &amp; verification</strong><span>Prepare the legal and custody record before credit work begins.</span></div><span>4 commands</span></div>
		<div class="cw-operation-grid">
			<details class="cw-operation"${snapshot.assets.length === 0 ? " open" : ""}><summary><span>01</span><div><strong>Open asset passport</strong><small>Register collateral and its SPV evidence reference.</small></div></summary><form method="post" action="/console/credit/assets" class="cw-form">${orgField}<label><span>Description</span><input name="description" required placeholder="Untitled Basquiat, 1982"></label><div class="cw-form-row"><label><span>Asset class</span><select name="assetClass"><option value="high_value_art">High-value art</option><option value="vehicle">Vehicle</option><option value="business_inventory">Business inventory</option><option value="equipment">Equipment</option><option value="luxury_collectible">Luxury collectible</option></select></label><label><span>Jurisdiction</span><input name="jurisdiction" required placeholder="DE or US-FL"></label></div><label><span>SPV compliance evidence hash</span><input name="spvComplianceRefHash" required placeholder="sha256:..."></label><div class="cw-form-row"><label><span>Title / serial evidence hash</span><input name="serialOrTitleRefHash" placeholder="sha256:..."></label><label><span>Controlled location</span><input name="physicalLocationRef" placeholder="vault:frankfurt:bay-14"></label></div><button type="submit"${hasRole("asset_operator") ? "" : " disabled"}>${hasRole("asset_operator") ? "Create passport" : "Asset operator role required"}</button></form></details>
			<details class="cw-operation"><summary><span>02</span><div><strong>Register provider</strong><small>Trustee, custodian, appraiser, insurer, counsel, or auditor.</small></div></summary><form method="post" action="/console/credit/providers" class="cw-form">${orgField}<label><span>Legal name</span><input name="name" required placeholder="North Vault Trustee GmbH"></label><div class="cw-form-row"><label><span>Roles, comma separated</span><input name="roles" required placeholder="trustee,custodian"></label><label><span>Jurisdictions</span><input name="jurisdictions" required placeholder="DE,US-FL"></label></div><label><span>Legal entity evidence hash</span><input name="legalEntityRefHash" required placeholder="sha256:..."></label><label><span>Provider KYB evidence hash</span><input name="complianceSubjectRefHash" required placeholder="sha256:..."></label><label><span>Ed25519 public key</span><textarea name="publicKeyPem" required placeholder="-----BEGIN PUBLIC KEY-----"></textarea></label><button type="submit"${hasRole("provider_admin") ? "" : " disabled"}>${hasRole("provider_admin") ? "Register provider" : "Provider admin role required"}</button></form></details>
			<details class="cw-operation"><summary><span>03</span><div><strong>Open compliance case</strong><small>KYC/KYB, sanctions, PEP, source of funds, or source of asset.</small></div></summary><form method="post" action="/console/credit/compliance" class="cw-form">${orgField}<div class="cw-form-row"><label><span>Subject</span><select name="subjectType"><option value="borrower">Borrower</option><option value="beneficial_owner">Beneficial owner</option><option value="lender">Lender</option><option value="provider">Provider</option><option value="spv">SPV</option></select></label><label><span>Case type</span><select name="caseType"><option value="kyc_kyb">KYC / KYB</option><option value="sanctions">Sanctions</option><option value="pep">PEP</option><option value="source_of_funds">Source of funds</option><option value="source_of_asset">Source of asset</option><option value="stolen_property">Stolen property</option></select></label></div><label><span>Subject evidence hash</span><input name="subjectRefHash" required placeholder="sha256:..."></label><div class="cw-form-row"><label><span>Jurisdiction</span><input name="jurisdiction" required placeholder="DE"></label><label><span>Provider reference</span><input name="providerRef" placeholder="provider case reference"></label></div><button type="submit"${hasRole("compliance_officer") ? "" : " disabled"}>${hasRole("compliance_officer") ? "Open case" : "Compliance role required"}</button></form></details>
			<details class="cw-operation"><summary><span>04</span><div><strong>Advance custody state</strong><small>Move the selected passport only after evidence has been verified.</small></div></summary><form method="post" action="${selected ? `/console/credit/assets/${encodeURIComponent(selected.asset.assetId)}/transition` : "#"}" class="cw-form">${orgField}<label><span>Selected asset</span><input value="${selected ? esc(selected.asset.description) : "No asset selected"}" disabled></label><label><span>Next state</span><select name="toState"><option value="REGISTERED">Registered</option><option value="OWNERSHIP_VERIFIED">Ownership verified</option><option value="CUSTODY_VERIFIED">Custody verified</option><option value="VALUE_VERIFIED">Value verified</option><option value="COMPLIANCE_VERIFIED">Compliance verified</option><option value="TOKENIZED">Tokenized</option><option value="ELIGIBLE">Eligible</option><option value="PLEDGED">Pledged</option><option value="RIGHT_TRANSFERRED">Right transferred</option><option value="RECOVERED">Recovered</option><option value="CLOSED">Closed</option></select></label><label><span>Controlled reason</span><textarea name="reason" required placeholder="Evidence reviewed and reconciled to provider source."></textarea></label><button type="submit"${hasRole("asset_operator") && selected ? "" : " disabled"}>${selected ? (hasRole("asset_operator") ? "Record transition" : "Asset operator role required") : "Create an asset first"}</button></form></details>
		</div>
		<details class="cw-command-group">
			<summary><div><strong>Credit lifecycle &amp; administration</strong><span>Origination, committee, servicing, and organization access.</span></div><span>4 controlled commands</span></summary>
			<div class="cw-operation-grid">
			<details class="cw-operation"><summary><span>05</span><div><strong>Originate proposal</strong><small>Terms are checked against the active jurisdiction policy before committee.</small></div></summary><form method="post" action="/console/credit/proposals" class="cw-form">${orgField}<label><span>Collateral</span><select name="assetId" required>${assetOptions || `<option value="">No assets available</option>`}</select></label><div class="cw-form-row"><label><span>Borrower reference</span><input name="borrowerRef" required placeholder="borrower:acme-exports"></label><label><span>Borrower type</span><select name="borrowerType"><option value="business">Business</option><option value="individual">Individual</option><option value="agent">Autonomous agent</option></select></label></div><label><span>Borrower compliance hash</span><input name="borrowerComplianceRefHash" required placeholder="sha256:..."></label><label><span>Beneficial-owner hashes</span><input name="beneficialOwnerComplianceRefHashes" placeholder="sha256:..., sha256:..."></label><div class="cw-form-row cw-form-row--3"><label><span>Principal</span><input name="requestedPrincipal" type="number" min="1" step="0.01" required placeholder="50000"></label><label><span>APR %</span><input name="aprPercent" type="number" min="0" step="0.01" required placeholder="15.00"></label><label><span>Fee</span><input name="originationFee" type="number" min="0" step="0.01" value="0"></label></div><div class="cw-form-row cw-form-row--3"><label><span>Currency</span><input name="currency" value="USD" required></label><label><span>Duration days</span><input name="durationDays" type="number" min="1" max="365" value="30" required></label><label><span>Payments</span><input name="scheduledPaymentCount" type="number" min="1" max="365" value="1" required></label></div><div class="cw-form-row"><label><span>Agent ID, if applicable</span><input name="borrowerAgentId" type="number" min="0"></label><label><span>Security client ID</span><input name="securityClientId"></label></div><button type="submit"${hasRole("credit_originator") && snapshot.assets.length ? "" : " disabled"}>${snapshot.assets.length ? (hasRole("credit_originator") ? "Send to committee" : "Originator role required") : "Create an asset first"}</button></form></details>
			<details class="cw-operation"><summary><span>06</span><div><strong>Record committee decision</strong><small>Five independent roles must approve; originators cannot approve their own work.</small></div></summary><form method="post" action="${proposalOptions ? "/console/credit/proposals/__proposal__/decision" : "#"}" class="cw-form" data-proposal-form>${orgField}<label><span>Proposal</span><select name="proposalId" data-action-param required>${proposalOptions || `<option value="">No pending proposals</option>`}</select></label><div class="cw-form-row"><label><span>Your committee role</span><select name="role">${committeeRoles.map((role) => `<option value="${esc(role)}">${esc(role.replaceAll("_", " "))}</option>`).join("") || `<option value="">No committee role assigned</option>`}</select></label><label><span>Decision</span><select name="decision"><option value="approve">Approve</option><option value="reject">Reject</option></select></label></div><label><span>Decision notes</span><textarea name="notes" placeholder="Evidence reviewed, policy fit confirmed..."></textarea></label><button type="submit"${proposalOptions && committeeRoles.length ? "" : " disabled"}>${committeeRoles.length ? (proposalOptions ? "Commit signed decision" : "No pending proposals") : "Committee role required"}</button></form></details>
			<details class="cw-operation"><summary><span>07</span><div><strong>Post servicing event</strong><small>Accrual, repayment, default, expense, recovery, or write-off.</small></div></summary><form method="post" action="${loanOptions ? "/console/credit/loans/__loan__/service" : "#"}" class="cw-form" data-loan-form>${orgField}<label><span>Facility</span><select name="loanId" data-action-param required>${loanOptions || `<option value="">No simulated facilities</option>`}</select></label><div class="cw-form-row"><label><span>Command</span><select name="command"><option value="accrue_interest">Accrue interest</option><option value="assess_fee">Assess fee</option><option value="repay">Repayment</option><option value="default">Declare default</option><option value="recover">Post recovery</option><option value="expense">Post expense</option><option value="write_off">Write off</option></select></label><label><span>Amount</span><input name="amount" type="number" min="0" step="0.01" placeholder="1000.00"></label></div><label><span>Idempotency key</span><input name="idempotencyKey" required placeholder="bank-event-2026-000123"></label><label><span>Settlement reference</span><input name="externalSettlementRef" placeholder="simulation:wire-000123"></label><button type="submit"${hasRole("servicer") && snapshot.loans.length ? "" : " disabled"}>${snapshot.loans.length ? (hasRole("servicer") ? "Post servicing event" : "Servicer role required") : "No simulated facilities"}</button></form></details>
			<details class="cw-operation"><summary><span>08</span><div><strong>Add team member</strong><small>Assign independent operator and committee authority.</small></div></summary><form method="post" action="/console/credit/members" class="cw-form">${orgField}<label><span>Existing account email</span><input name="email" type="email" required placeholder="risk@lender.example"></label><label><span>Roles, comma separated</span><textarea name="roles" required placeholder="risk_officer,auditor"></textarea><small>Recommended: keep funding, origination, committee, compliance, and provider authority with different people.</small></label><button type="submit"${hasRole("organization_admin") ? "" : " disabled"}>${hasRole("organization_admin") ? "Add member" : "Organization admin role required"}</button></form></details>
			</div>
		</details>
	</section>`;

	return `<style>
	.cw{--cw-ink:#181b20;--cw-secondary:#4f5966;--cw-tertiary:#737d89;--cw-muted:#98a0aa;--cw-canvas:#f5f6f4;--cw-surface:#fff;--cw-surface-soft:#f7f8f6;--cw-control:#f0f2f1;--cw-line:rgba(24,27,32,.10);--cw-line-soft:rgba(24,27,32,.06);--cw-line-emphasis:rgba(48,91,130,.42);--cw-blue:#315f86;--cw-blue-soft:#e8eef4;--cw-green:#357154;--cw-green-bg:#e8f1eb;--cw-amber:#8b651f;--cw-amber-bg:#f6eedc;--cw-red:#a44945;--cw-red-bg:#f6eae8;color:var(--cw-ink);font-size:13px;-webkit-font-smoothing:antialiased}
	.cw *{box-sizing:border-box}.cw a{color:inherit}.cw button,.cw input,.cw select,.cw textarea{font:inherit}.cw button,.cw summary,.cw a{-webkit-tap-highlight-color:transparent}.cw-mast{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:24px;align-items:end;margin-bottom:16px;padding:6px 2px 10px}.cw-mast .eyebrow{color:var(--cw-blue);font:700 10px var(--mono);letter-spacing:.12em;text-transform:uppercase}.cw-mast h2{max-width:720px;margin:7px 0 6px;font-size:clamp(27px,3vw,40px);font-weight:650;line-height:1.05;letter-spacing:-.045em;text-wrap:balance}.cw-mast p{max-width:680px;color:var(--cw-tertiary);font-size:12px;line-height:1.55;text-wrap:pretty}.cw-role-menu{position:relative}.cw-role-menu>summary{display:flex;align-items:center;gap:9px;min-height:40px;padding:0 12px;border-radius:10px;background:var(--cw-surface);box-shadow:0 0 0 1px var(--cw-line),0 6px 20px rgba(28,38,48,.04);cursor:pointer;list-style:none;transition:background-color 150ms ease,transform 100ms ease}.cw-role-menu>summary::-webkit-details-marker{display:none}.cw-role-menu>summary:hover{background:var(--cw-surface-soft)}.cw-role-menu>summary:active{transform:scale(.96)}.cw-role-menu>summary span{color:var(--cw-tertiary);font-size:10px}.cw-role-menu>summary strong{font-size:11px}.cw-authority{display:flex;max-width:420px;justify-content:flex-end;gap:6px;flex-wrap:wrap}.cw-role-menu .cw-authority{position:absolute;z-index:8;top:48px;right:0;width:330px;padding:12px;border-radius:14px;background:rgba(255,255,255,.94);box-shadow:0 0 0 1px var(--cw-line),0 18px 50px rgba(28,38,48,.12);backdrop-filter:blur(22px) saturate(150%);transform-origin:top right}.cw-role{display:inline-flex;padding:5px 8px;border-radius:8px;background:var(--cw-blue-soft);color:var(--cw-blue);font:600 9px var(--mono);text-transform:uppercase}.cw-role--muted{background:transparent;color:var(--cw-muted);box-shadow:inset 0 0 0 1px var(--cw-line)}
	.cw-local-nav{position:sticky;top:74px;z-index:5;display:flex;gap:3px;overflow-x:auto;margin-bottom:16px;padding:5px;border-radius:13px;background:rgba(250,251,249,.82);box-shadow:0 0 0 1px var(--cw-line),0 8px 28px rgba(28,38,48,.055);backdrop-filter:blur(20px) saturate(160%)}.cw-local-nav a{display:inline-flex;align-items:center;min-height:36px;padding:0 12px;border-radius:9px;color:var(--cw-tertiary);font-size:11px;font-weight:560;text-decoration:none;white-space:nowrap;transition:background-color 140ms ease,color 140ms ease,transform 100ms ease,box-shadow 140ms ease}.cw-local-nav a:hover{background:rgba(255,255,255,.9);color:var(--cw-ink);box-shadow:0 1px 4px rgba(28,38,48,.05)}.cw-local-nav a[aria-current="page"]{background:var(--cw-ink);color:#fff;box-shadow:0 5px 14px rgba(24,27,32,.14)}.cw-local-nav a:active{transform:scale(.96)}
	.cw-alert{display:grid;grid-template-columns:auto 1fr;gap:12px;margin-bottom:14px;padding:12px 14px;border-radius:12px;font-size:11px}.cw-alert strong{font-size:11px}.cw-alert span{color:var(--cw-secondary)}.cw-alert--notice{background:var(--cw-green-bg);box-shadow:inset 0 0 0 1px rgba(53,113,84,.16);color:var(--cw-green)}.cw-alert--error{background:var(--cw-red-bg);box-shadow:inset 0 0 0 1px rgba(164,73,69,.16);color:var(--cw-red)}
	.cw-mode{display:flex;align-items:center;justify-content:space-between;gap:16px;margin-bottom:12px;padding:11px 14px;border-radius:12px;background:var(--cw-surface);box-shadow:0 0 0 1px var(--cw-line),0 5px 18px rgba(28,38,48,.03)}.cw-mode strong{font-size:11px;font-weight:680}.cw-mode span{color:var(--cw-secondary);font-size:11px}.cw-live{display:inline-flex;align-items:center;gap:8px;padding:5px 8px;border-radius:999px;background:var(--cw-amber-bg);color:var(--cw-amber)!important;font:600 9px var(--mono)!important;white-space:nowrap}.cw-live::before{content:'';width:7px;height:7px;border-radius:50%;background:currentColor;box-shadow:0 0 0 4px rgba(139,101,31,.10)}
	.cw-exposure{display:grid;grid-template-columns:repeat(12,minmax(0,1fr));gap:10px;margin-bottom:16px}.cw-exposure>div{grid-column:span 4;min-height:84px;padding:15px 16px;border-radius:14px;background:var(--cw-surface);box-shadow:0 0 0 1px var(--cw-line),0 8px 24px rgba(28,38,48,.035)}.cw-exposure .primary{grid-row:span 2;display:flex;flex-direction:column;justify-content:space-between;min-height:178px;background:var(--cw-ink);color:#fff;box-shadow:0 14px 38px rgba(24,27,32,.13)}.cw-exposure .primary .cw-k,.cw-exposure .primary .cw-note{color:rgba(255,255,255,.62)}.cw-exposure .primary .cw-v{font-size:30px;letter-spacing:-.05em}.cw-k{display:block;margin-bottom:9px;color:var(--cw-tertiary);font-size:9px;font-weight:680;letter-spacing:.1em;text-transform:uppercase}.cw-v{display:block;font:600 20px var(--mono);letter-spacing:-.035em;font-variant-numeric:tabular-nums}.cw-note{display:block;margin-top:7px;color:var(--cw-muted);font-size:10px;line-height:1.4;text-wrap:pretty}
	.cw-section{margin-bottom:16px;overflow:hidden;border-radius:15px;background:var(--cw-surface);box-shadow:0 0 0 1px var(--cw-line),0 8px 28px rgba(28,38,48,.035);scroll-margin-top:124px}.cw-section-head{display:flex;align-items:flex-start;justify-content:space-between;gap:16px;padding:16px 17px;border-bottom:1px solid var(--cw-line-soft)}.cw-section-head h2{margin:0;font-size:13px;font-weight:680;letter-spacing:-.01em}.cw-section-head p{margin:4px 0 0;color:var(--cw-tertiary);font-size:10px;line-height:1.45;text-wrap:pretty}.cw-section-head a{margin-left:12px;color:var(--cw-secondary);font:500 10px var(--mono);text-decoration:none}.cw-section-head a:hover{color:var(--cw-blue)}.cw-readiness{display:grid;grid-template-columns:auto 100px auto;gap:10px;align-items:center}.cw-readiness>div:first-child{display:grid;gap:2px}.cw-readiness>div:first-child span{color:var(--cw-tertiary);font-size:8px}.cw-readiness>div:first-child strong{font:600 10px var(--mono);font-variant-numeric:tabular-nums}.cw-readiness-track{width:100px;height:5px;overflow:hidden;border-radius:999px;background:var(--cw-control)}.cw-readiness-track i{display:block;height:100%;border-radius:inherit;background:var(--cw-blue)}
	.cw-layout{display:grid;grid-template-columns:minmax(0,1.8fr) minmax(280px,.8fr);gap:12px}.cw-workflow-hero{display:grid;grid-template-columns:minmax(0,1.6fr) minmax(230px,.7fr);gap:10px;margin-bottom:16px}.cw-workflow-hero>div,.cw-workflow-hero>aside{padding:22px;border-radius:15px;background:var(--cw-surface);box-shadow:0 0 0 1px var(--cw-line),0 8px 28px rgba(28,38,48,.035)}.cw-workflow-hero h3{max-width:620px;margin:4px 0 8px;font-size:clamp(24px,3vw,34px);letter-spacing:-.04em;line-height:1.05;text-wrap:balance}.cw-workflow-hero p{max-width:650px;color:var(--cw-tertiary);font-size:11px;line-height:1.55;text-wrap:pretty}.cw-workflow-hero a{display:inline-flex;align-items:center;gap:10px;min-height:40px;margin-top:18px;padding:0 13px;border-radius:9px;background:var(--cw-blue);color:#fff;font-size:10px;font-weight:700;text-decoration:none;box-shadow:0 7px 20px rgba(49,95,134,.15);transition:background-color 140ms ease,transform 100ms ease}.cw-workflow-hero a:hover{background:#254e72}.cw-workflow-hero a:active{transform:scale(.96)}.cw-workflow-hero aside{display:flex;flex-direction:column;justify-content:space-between;background:var(--cw-ink);color:#fff}.cw-workflow-hero aside>span{color:rgba(255,255,255,.62);font-size:9px;letter-spacing:.1em;text-transform:uppercase}.cw-workflow-hero aside>strong{margin:12px 0;font:600 26px var(--mono)}.cw-workflow-hero aside p{color:rgba(255,255,255,.62)}.cw-gates{display:grid;grid-template-columns:repeat(7,minmax(132px,1fr));gap:8px;overflow-x:auto;padding:12px}.cw-gate{position:relative;min-height:132px;padding:13px;border-radius:11px;background:var(--cw-surface-soft);box-shadow:inset 0 0 0 1px var(--cw-line-soft)}.cw-gate::before{content:'';position:absolute;top:13px;right:13px;width:8px;height:8px;border-radius:50%;background:var(--cw-red);box-shadow:0 0 0 4px rgba(164,73,69,.08)}.cw-gate.is-pass{background:var(--cw-green-bg)}.cw-gate.is-pass::before{background:var(--cw-green);box-shadow:0 0 0 4px rgba(53,113,84,.09)}.cw-gate.is-review{background:var(--cw-amber-bg)}.cw-gate.is-review::before{background:var(--cw-amber);box-shadow:0 0 0 4px rgba(139,101,31,.09)}.cw-gate.is-muted::before{background:var(--cw-muted);box-shadow:none}.cw-gate-index{color:var(--cw-muted);font:600 9px var(--mono)}.cw-gate-state{margin:17px 0 7px;color:var(--cw-red);font:650 8px var(--mono);letter-spacing:.08em;text-transform:uppercase}.cw-gate.is-pass .cw-gate-state{color:var(--cw-green)}.cw-gate.is-review .cw-gate-state{color:var(--cw-amber)}.cw-gate strong{display:block;margin-bottom:7px;font-size:11px}.cw-gate span{display:block;color:var(--cw-secondary);font-size:9px;line-height:1.45;text-wrap:pretty}.cw-interpretation{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:1px;background:var(--cw-line-soft)}.cw-interpretation>div{min-height:92px;padding:15px;background:var(--cw-surface)}.cw-interpretation span{display:block;margin-bottom:9px;color:var(--cw-blue);font:650 8px var(--mono);letter-spacing:.08em;text-transform:uppercase}.cw-interpretation strong{font-size:10px;line-height:1.45;text-wrap:pretty}
	.cw-actions,.cw-providers,.cw-cases,.cw-audit{list-style:none}.cw-action{display:grid;grid-template-columns:58px 1fr auto;gap:12px;align-items:center;padding:12px 15px;border-bottom:1px solid var(--cw-line-soft)}.cw-action:last-child{border:0}.cw-action strong,.cw-provider strong,.cw-case strong,.cw-audit-row strong{display:block;font-size:11px}.cw-action div span,.cw-provider div span,.cw-case div span,.cw-audit-row div span{display:block;margin-top:4px;color:var(--cw-tertiary);font-size:9px}.cw-action a{color:var(--cw-blue);font:500 9px var(--mono);text-decoration:none}.cw-severity,.cw-status{display:inline-flex;width:max-content;padding:4px 7px;border-radius:999px;background:var(--cw-surface-soft);box-shadow:inset 0 0 0 1px var(--cw-line);font:600 8px var(--mono);letter-spacing:.045em;text-transform:uppercase}.cw .is-pass{color:var(--cw-green)}.cw .is-review{color:var(--cw-amber)}.cw .is-block{color:var(--cw-red)}.cw .is-muted{color:var(--cw-tertiary)}
	.cw-table-wrap{overflow:auto}.cw-table{width:100%;border-collapse:collapse}.cw-table th{padding:10px 13px;border-bottom:1px solid var(--cw-line-soft);color:var(--cw-muted);font-size:8px;font-weight:700;letter-spacing:.1em;text-align:left;text-transform:uppercase;white-space:nowrap}.cw-table td{padding:13px;border-bottom:1px solid var(--cw-line-soft);color:var(--cw-secondary);font-size:10px;vertical-align:middle}.cw-table tbody tr{transition:background-color 140ms ease}.cw-table tbody tr:hover{background:var(--cw-surface-soft)}.cw-table tr:last-child td{border:0}.cw-table td>span{display:block}.cw-id{margin-bottom:4px;color:var(--cw-ink)!important;font:500 9px var(--mono);text-decoration:none}.cw-money{color:var(--cw-ink)!important;font-family:var(--mono);font-variant-numeric:tabular-nums}.cw-stack{display:grid;grid-template-columns:1fr 1fr}.cw-stack>div:first-child{border-right:1px solid var(--cw-line-soft)}
	.cw-provider,.cw-case{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:12px 15px;border-bottom:1px solid var(--cw-line-soft)}.cw-audit-row{display:grid;grid-template-columns:116px 1fr;gap:12px;padding:12px 15px;border-bottom:1px solid var(--cw-line-soft)}.cw-audit-row time{color:var(--cw-muted);font:500 9px var(--mono)}.cw-empty{padding:28px!important;color:var(--cw-tertiary)!important;text-align:center}.cw-security{padding:10px 15px 13px}.cw-security-line{display:grid;grid-template-columns:1fr auto;gap:12px;padding:9px 0;border-bottom:1px solid var(--cw-line-soft)}.cw-security-line:last-child{border:0}.cw-security-line span{color:var(--cw-secondary);font-size:10px}.cw-security-line strong{font:600 10px var(--mono);text-align:right}.cw-policy{padding:14px 16px;color:var(--cw-secondary);font-size:10px;line-height:1.65}.cw-policy code{color:var(--cw-ink)}
	.cw-shadow-lock{display:flex;align-items:center;gap:7px;color:var(--cw-red);font:600 9px var(--mono);letter-spacing:.05em;text-transform:uppercase}.cw-shadow-lock::before{content:'×';display:grid;place-items:center;width:18px;height:18px;border-radius:50%;background:var(--cw-red-bg)}.cw-shadow-strip{display:grid;grid-template-columns:repeat(5,1fr);gap:1px;background:var(--cw-line-soft);border-bottom:1px solid var(--cw-line-soft)}.cw-shadow-strip>div{padding:13px 14px;background:var(--cw-surface)}.cw-shadow-strip strong{display:block;font:600 14px var(--mono);font-variant-numeric:tabular-nums}.cw-shadow-strip span{display:block;margin-top:4px;color:var(--cw-tertiary);font-size:9px}.cw-fairness-flags{display:flex;align-items:center;gap:7px;flex-wrap:wrap;padding:11px 14px;border-top:1px solid var(--cw-line-soft);color:var(--cw-tertiary);font-size:9px}
	.cw-command-label,.cw-command-group>summary{display:flex;align-items:center;justify-content:space-between;gap:16px;padding:13px 16px;background:var(--cw-surface-soft);box-shadow:inset 0 -1px var(--cw-line-soft)}.cw-command-label div,.cw-command-group>summary div{display:grid;gap:3px}.cw-command-label strong,.cw-command-group>summary strong{font-size:11px}.cw-command-label div span,.cw-command-group>summary div span{color:var(--cw-tertiary);font-size:9px}.cw-command-label>span,.cw-command-group>summary>span{color:var(--cw-muted);font:600 9px var(--mono);white-space:nowrap}.cw-command-group{border-top:1px solid var(--cw-line-soft)}.cw-command-group>summary{min-height:58px;cursor:pointer;list-style:none;transition:background-color 140ms ease,transform 100ms ease}.cw-command-group>summary::-webkit-details-marker{display:none}.cw-command-group>summary:hover{background:#f0f2f0}.cw-command-group>summary:active{transform:scale(.99)}.cw-command-group>summary::after{content:'+';display:grid;place-items:center;width:26px;height:26px;margin-left:2px;border-radius:8px;background:var(--cw-surface);box-shadow:inset 0 0 0 1px var(--cw-line);color:var(--cw-secondary);font-size:16px;transition:transform 180ms cubic-bezier(.2,0,0,1)}.cw-command-group[open]>summary::after{transform:rotate(45deg)}
	.cw-operation-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px;padding:10px;background:var(--cw-canvas)}.cw-operation{overflow:hidden;border-radius:12px;background:var(--cw-surface);box-shadow:0 0 0 1px var(--cw-line),0 5px 18px rgba(28,38,48,.025)}.cw-operation[open]{grid-column:1/-1}.cw-operation summary{position:relative;display:grid;grid-template-columns:30px 1fr 22px;gap:10px;align-items:start;min-height:76px;padding:14px;list-style:none;cursor:pointer;transition:background-color 150ms ease,transform 100ms ease}.cw-operation summary::-webkit-details-marker{display:none}.cw-operation summary::after{content:'+';display:grid;place-items:center;width:22px;height:22px;border-radius:7px;color:var(--cw-tertiary);font-size:15px;transition:transform 180ms cubic-bezier(.2,0,0,1)}.cw-operation[open] summary::after{transform:rotate(45deg)}.cw-operation summary:hover{background:var(--cw-surface-soft)}.cw-operation summary:active{transform:scale(.99)}.cw-operation summary>span{display:grid;place-items:center;width:28px;height:28px;border-radius:8px;background:var(--cw-blue-soft);color:var(--cw-blue);font:650 9px var(--mono)}.cw-operation summary strong,.cw-operation summary small{display:block}.cw-operation summary strong{margin:2px 0 5px;font-size:11px}.cw-operation summary small{color:var(--cw-tertiary);font-size:9px;line-height:1.45;text-wrap:pretty}.cw-operation[open] summary{background:var(--cw-surface-soft);box-shadow:inset 0 -1px var(--cw-line-soft)}
	.cw-form{display:grid;gap:12px;padding:16px;background:var(--cw-surface)}.cw-form label{display:grid;gap:6px}.cw-form label>span{color:var(--cw-secondary);font-size:10px;font-weight:620}.cw-form label>small,.cw-form>small{color:var(--cw-muted);font-size:9px;line-height:1.45}.cw-form input,.cw-form select,.cw-form textarea{width:100%;min-height:42px;padding:9px 11px;border:0;border-radius:9px;outline:0;background:var(--cw-control);color:var(--cw-ink);box-shadow:inset 0 0 0 1px var(--cw-line);transition:background-color 150ms ease,box-shadow 150ms ease}.cw-form textarea{min-height:76px;resize:vertical}.cw-form input:focus,.cw-form select:focus,.cw-form textarea:focus{background:#fff;box-shadow:inset 0 0 0 1px var(--cw-line-emphasis),0 0 0 3px rgba(49,95,134,.10)}.cw-form input:disabled{color:var(--cw-muted)}.cw-form-row{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}.cw-form-row--3{grid-template-columns:repeat(3,minmax(0,1fr))}.cw-form button{min-height:42px;border:0;border-radius:9px;background:var(--cw-blue);color:#fff;font-weight:700;cursor:pointer;box-shadow:0 6px 18px rgba(49,95,134,.13);transition:background-color 150ms ease,box-shadow 150ms ease,transform 100ms ease}.cw-form button:hover:not(:disabled){background:#254e72;box-shadow:0 8px 22px rgba(49,95,134,.17)}.cw-form button:active:not(:disabled){transform:scale(.96)}.cw-form button:disabled{cursor:not-allowed;background:#e2e6e4;color:var(--cw-muted);box-shadow:none}
	@media(max-width:1100px){.cw-mast{grid-template-columns:1fr}.cw-role-menu{justify-self:start}.cw-role-menu .cw-authority{right:auto;left:0;transform-origin:top left}.cw-exposure>div{grid-column:span 6}.cw-exposure .primary{grid-column:span 6}.cw-layout,.cw-workflow-hero{grid-template-columns:1fr}.cw-stack{grid-template-columns:1fr}.cw-stack>div:first-child{border-right:0;border-bottom:1px solid var(--cw-line-soft)}.cw-operation-grid{grid-template-columns:1fr}.cw-operation[open]{grid-column:auto}.cw-shadow-strip{grid-template-columns:repeat(2,1fr)}}
	@media(max-width:720px){.cw-mast h2{font-size:29px}.cw-local-nav{top:65px}.cw-mode{align-items:flex-start;flex-direction:column}.cw-mode div:first-child span{display:block;margin-top:4px}.cw-exposure{grid-template-columns:1fr}.cw-exposure>div,.cw-exposure .primary{grid-column:auto;grid-row:auto}.cw-exposure .primary{min-height:142px}.cw-form-row,.cw-form-row--3{grid-template-columns:1fr}.cw-section-head{flex-direction:column}.cw-readiness{grid-template-columns:1fr auto}.cw-readiness-track{grid-column:1/-1;width:100%}.cw-gates{grid-template-columns:repeat(7,144px)}.cw-interpretation{grid-template-columns:1fr}.cw-command-label,.cw-command-group>summary{align-items:flex-start}.cw-command-label>span,.cw-command-group>summary>span{display:none}.cw-shadow-strip{grid-template-columns:1fr}.cw-role-menu .cw-authority{width:min(330px,calc(100vw - 48px))}}
	@media(prefers-reduced-motion:reduce){.cw *{scroll-behavior:auto!important;transition-duration:0ms!important}}
	@media(prefers-reduced-transparency:reduce){.cw-local-nav,.cw-role-menu .cw-authority{background:var(--cw-surface);backdrop-filter:none}}
	@media(prefers-contrast:more){.cw{--cw-line:rgba(24,27,32,.24);--cw-line-soft:rgba(24,27,32,.14)}}
	</style>
	<div class="cw">
			<div class="cw-mast"><div><div class="eyebrow">${esc(organizationId)} · controlled credit</div><h2>Capital authority control room</h2><p>Move a facility from asset intake to repayment or recovery without losing custody, legal, security, compliance, or accounting context.</p></div><details class="cw-role-menu"><summary><span>Authority</span><strong>${options.roles.length} assigned role${options.roles.length === 1 ? "" : "s"}</strong></summary><div class="cw-authority" aria-label="Your assigned roles">${roleLabels}</div></details></div>
		<nav class="cw-local-nav" aria-label="Credit workspace windows">${viewLink("overview", "Overview")}${viewLink("workflow", "Funding workflow")}${viewLink("operations", "Operations")}${viewLink("portfolio", "Portfolio")}${viewLink("committee", "Committee")}${viewLink("governance", "Governance")}</nav>
		${workspaceAlert}
		${
			view === "overview"
				? `
		<div class="cw-mode"><div><strong>Custody-first control plane</strong><span> · capital moves only after evidence, security, and committee gates agree</span></div><div class="cw-live">${snapshot.liveMode ? "live mode locked" : "pilot mode · live funding disabled"}</div></div>
		<section class="cw-exposure" aria-label="Portfolio exposure">
			<div class="primary"><span class="cw-k">Outstanding principal</span><span class="cw-v">${esc(outstandingDisplay)}</span><span class="cw-note">${p.loanCount} loan${p.loanCount === 1 ? "" : "s"} · ${p.assetCount} controlled assets</span></div>
			<div><span class="cw-k">Collateral value</span><span class="cw-v">${esc(collateralDisplay)}</span><span class="cw-note">Signed appraisal claims</span></div>
			<div><span class="cw-k">Coverage</span><span class="cw-v">${coverage === "—" ? coverage : `${coverage}%`}</span><span class="cw-note">Net liquidation value / gross exposure</span></div>
			<div><span class="cw-k">Defaulted principal</span><span class="cw-v">${esc(defaultedDisplay)}</span><span class="cw-note">Before recognized recoveries</span></div>
			<div><span class="cw-k">Funding exceptions</span><span class="cw-v">${snapshot.actionQueue.filter((item) => item.severity === "critical").length}</span><span class="cw-note">Hard blocks requiring action</span></div>
		</section>
		<div class="cw-layout">
			<section class="cw-section"><div class="cw-section-head"><div><h2>Operating queue</h2><p>Exceptions ordered by capital risk, not creation time.</p></div></div><ul class="cw-actions">${actions}</ul></section>
		<section class="cw-section"><div class="cw-section-head"><div><h2>Agent security perimeter</h2><p>Continuous security reputation inside credit control.</p></div></div><div class="cw-security">
			<div class="cw-security-line"><span>Agents under assessment</span><strong>${snapshot.agentSecurity.length}</strong></div>
			<div class="cw-security-line"><span>Unresolved security blocks</span><strong class="${unresolvedSecurity ? "is-block" : "is-pass"}">${unresolvedSecurity}</strong></div>
			<div class="cw-security-line"><span>Authentication failures</span><strong>${snapshot.securityOperations.authFailuresRecorded}</strong></div>
			<div class="cw-security-line"><span>Active lockout events</span><strong>${snapshot.securityOperations.authLockoutsCreated}</strong></div>
			<div class="cw-security-line"><span>Funding rule</span><strong>security sign-off required</strong></div>
			</div></section>
		</div>
		`
				: ""
		}
		${
			view === "workflow"
				? `
		<section class="cw-workflow-hero"><div><span class="cw-k">Current checkpoint</span><h3>${esc(nextActionTitle)}</h3><p>${esc(nextActionDetail)}</p><a href="${viewHref("operations")}">Open required command <span>→</span></a></div><aside><span>Capital authority</span><strong>Locked</strong><p>Evidence completion creates eligibility. It never triggers funding.</p></aside></section>
		<section class="cw-section" id="funding"><div class="cw-section-head"><div><h2>Custody-to-capital workflow${selected ? ` · ${esc(selected.asset.description)}` : ""}</h2><p>Read left to right. A blocked checkpoint stops every downstream action.</p></div>${selected ? `<div class="cw-readiness"><div><span>Capital readiness</span><strong>${clearedGateCount}/${gateCount} gates</strong></div><div class="cw-readiness-track"><i style="width:${gateProgress}%"></i></div><b class="cw-status ${selected.fundingReady ? "is-pass" : "is-block"}">${selected.fundingReady ? "ready" : "blocked"}</b></div>` : ""}</div><div class="cw-gates">${rail}</div></section>
		<section class="cw-section"><div class="cw-section-head"><div><h2>How to interpret this workflow</h2><p>Each checkpoint answers a different authority question.</p></div></div><div class="cw-interpretation"><div><span>Evidence</span><strong>Is the claim externally verified?</strong></div><div><span>Control</span><strong>Does the trustee or custodian have authority?</strong></div><div><span>Decision</span><strong>Did independent roles approve the exact facility?</strong></div><div><span>Settlement</span><strong>Do cash and entitlement records reconcile?</strong></div></div></section>
		`
				: ""
		}
		${view === "operations" ? operationForms : ""}
		${
			view === "portfolio"
				? `
		<section class="cw-section" id="assets"><div class="cw-section-head"><div><h2>Collateral register</h2><p>One passport across title, provenance, appraisal, insurance, custody, and entitlement.</p></div><div><a href="/console/credit/reports/assets?${organizationQuery}">download csv</a></div></div><div class="cw-table-wrap"><table class="cw-table"><thead><tr><th>Asset</th><th>Class</th><th>Lane</th><th>Value</th><th>State</th><th>Funding</th></tr></thead><tbody>${assets}</tbody></table></div></section>
		<section class="cw-section" id="loans"><div class="cw-section-head"><div><h2>Loan and settlement ledger</h2><p>Origination, principal, servicing state, and committee authority.</p></div><div><a href="/console/credit/reports/loans?${organizationQuery}">download csv</a></div></div><div class="cw-table-wrap"><table class="cw-table"><thead><tr><th>Loan / borrower</th><th>Borrower type</th><th>Original</th><th>Outstanding</th><th>Status</th><th>Committee</th></tr></thead><tbody>${loans}</tbody></table></div></section>
		`
				: ""
		}
		${
			view === "committee"
				? `
		<section class="cw-section" id="committee"><div class="cw-section-head"><div><h2>Credit committee</h2><p>Credit, risk, compliance, security, and operations must be different people.</p></div></div><div class="cw-table-wrap"><table class="cw-table"><thead><tr><th>Proposal / borrower</th><th>Type</th><th>Approvals</th><th>Agent security</th><th>Status</th></tr></thead><tbody>${proposals}</tbody></table></div></section>
	<section class="cw-section" id="shadow-learning"><div class="cw-section-head"><div><h2>Shadow learning ledger</h2><p>Policy-safe recommendation compared with the committee decision and delayed economic outcome.</p></div><div class="cw-shadow-lock">no funding authority</div></div>
		<div class="cw-shadow-strip">
			<div><span class="cw-k">Promoted model</span><strong>${esc(shadow.promotedModel?.version ?? "none")}</strong><span>${esc(shadow.promotedModel?.algorithm ?? "model unavailable")}</span></div>
			<div><span class="cw-k">Recommendations</span><strong>${shadow.recommendationCount}</strong><span>${shadow.actualDecisionCount} actual decisions logged</span></div>
			<div><span class="cw-k">Terminal outcomes</span><strong>${shadow.finalOutcomeCount}</strong><span>${shadow.linkedLoanCount} loans linked</span></div>
			<div><span class="cw-k">Shadow value</span><strong>${shadow.evaluation.shadowEstimatedReward?.toFixed(3) ?? "—"}</strong><span>ESS ${shadow.evaluation.effectiveSampleSize}</span></div>
			<div><span class="cw-k">Fairness review</span><strong class="${shadow.fairness.flaggedCohorts ? "is-block" : "is-pass"}">${shadow.fairness.flaggedCohorts}</strong><span>flagged cohorts · small groups suppressed</span></div>
		</div>
		<div class="cw-table-wrap"><table class="cw-table"><thead><tr><th>Shadow record</th><th>Recommended</th><th>Actual decision</th><th>Economic outcome</th></tr></thead><tbody>${shadowRows}</tbody></table></div>
			<div class="cw-fairness-flags"><strong>Evaluation:</strong><span>${shadow.evaluation.readyForControlledTrial ? "controlled-trial evidence threshold met; independent review still required" : "insufficient evidence for a controlled trial"}</span>${fairnessFlags || `<span class="cw-status is-pass">no reportable disparity flags</span>`}</div>
		</section>
		`
				: ""
		}
		${
			view === "governance"
				? `
		<section class="cw-section"><div class="cw-stack"><div><div class="cw-section-head"><div><h2>Provider authority</h2><p>Trustees, custodians, appraisers, insurers, counsel, and auditors.</p></div></div><ul class="cw-providers">${providers}</ul></div><div><div class="cw-section-head"><div><h2>Compliance cases</h2><p>KYC/KYB, sanctions, PEP, source of funds, and source of asset.</p></div></div><ul class="cw-cases">${cases}</ul></div></div></section>
	<section class="cw-section"><div class="cw-section-head"><div><h2>Default and delivery control</h2><p>Default authorization → entitlement transfer → custodian delivery or liquidation → recovery posting.</p></div></div><div class="cw-policy"><code>FUNDED</code> → signed servicer/trustee default authorization → <code>DEFAULTED</code> → signed right transfer → <code>RIGHT_TRANSFERRED</code> → delivery/liquidation evidence → recovery journal → <code>CLOSED</code>. No token event can skip the legal or custody steps.</div></section>
	<section class="cw-section"><div class="cw-section-head"><div><h2>Policy registry</h2><p>Dual-approved jurisdiction and asset-class limits applied before committee and funding.</p></div><span class="cw-status is-muted">${snapshot.policies.filter((policy) => policy.status === "retired").length} retired</span></div><div class="cw-table-wrap"><table class="cw-table"><thead><tr><th>Version / asset class</th><th>Lane</th><th>Advance</th><th>Liquidity</th><th>Max principal</th><th>Duration</th><th>Authority</th></tr></thead><tbody>${policies || `<tr><td colspan="7" class="cw-empty">No active underwriting policies.</td></tr>`}</tbody></table></div><div class="cw-policy">Valuation basis: <code>net liquidation value</code> · agent security: <code>agent-credit-security-v1</code> · live mode: fail closed. Policy limits cannot be expanded by committee approval.</div></section>
		<section class="cw-section" id="audit"><div class="cw-section-head"><div><h2>Immutable operating record</h2><p>Hash-linked custody events for lenders, counsel, auditors, and incident review.</p></div><div><a href="/console/credit/reports/lender?${organizationQuery}">lender report</a><a href="/console/credit/reports/counsel?${organizationQuery}">counsel report</a><a href="/console/credit/reports/auditor?${organizationQuery}">auditor report</a></div></div><ul class="cw-audit">${audit}</ul></section>
		`
				: ""
		}
	</div><script>(()=>{for(const form of document.querySelectorAll('[data-proposal-form],[data-loan-form]')){form.addEventListener('submit',()=>{const select=form.querySelector('[data-action-param]');if(!select||!select.value)return;form.action=form.action.replace(form.hasAttribute('data-proposal-form')?'__proposal__':'__loan__',encodeURIComponent(select.value));select.removeAttribute('name')})}})()</script>`;
}
