import { assessAgentCreditSecurity } from "./agent-credit-security.js";
import {
	ASSET_STATES,
	getEligibility,
	getPassportHistory,
	listAssetPassports,
	listLoans,
	listProviders,
} from "./asset-passport.js";
import { getCreditShadowDashboard } from "./credit-shadow.js";
import { listComplianceCases } from "./custody-compliance.js";
import { COMMITTEE_ROLES, listCreditProposals } from "./custody-governance.js";
import { listCustodyPolicies } from "./custody-policy.js";
import { securitySignalCounters } from "./observability.js";

export type WorkspaceGate = {
	key:
		| "legal"
		| "custody"
		| "valuation"
		| "compliance"
		| "entitlement"
		| "agent_security"
		| "committee";
	label: string;
	status: "pass" | "review" | "block" | "not_applicable";
	detail: string;
};

function reached(current: string, target: string): boolean {
	return (
		ASSET_STATES.indexOf(current as never) >=
		ASSET_STATES.indexOf(target as never)
	);
}

function money(cents: number, currency: string): string {
	return new Intl.NumberFormat("en-US", {
		style: "currency",
		currency,
		maximumFractionDigits: 0,
	}).format(cents / 100);
}

export async function getCustodyWorkspaceSnapshot(organizationId: string) {
	const assets = listAssetPassports(organizationId);
	const loans = listLoans(organizationId);
	const providers = listProviders(organizationId);
	const complianceCases = listComplianceCases(undefined, organizationId);
	const proposals = listCreditProposals(organizationId);
	const policies = listCustodyPolicies(organizationId);
	const shadowOptimization = getCreditShadowDashboard(organizationId);
	const agentIds = new Map<number, string | undefined>();
	for (const { loan } of loans) {
		if (loan.borrowerAgentId !== undefined)
			agentIds.set(loan.borrowerAgentId, loan.securityClientId);
	}
	for (const proposal of proposals) {
		if (proposal.borrowerAgentId !== undefined)
			agentIds.set(proposal.borrowerAgentId, proposal.securityClientId);
	}
	const agentSecurity = await Promise.all(
		[...agentIds.entries()].map(([agentId, clientId]) =>
			assessAgentCreditSecurity(agentId, clientId),
		),
	);
	const securityByAgent = new Map(
		agentSecurity.map((assessment) => [assessment.agentId, assessment]),
	);

	const assetRows = assets.map((passport) => {
		const eligibility = getEligibility(passport.asset.assetId);
		const missingSchemas = new Set(eligibility.missingSchemas);
		const proposal = proposals.find(
			(candidate) => candidate.assetId === passport.asset.assetId,
		);
		const securityAssessment = proposal?.borrowerAgentId
			? (securityByAgent.get(proposal.borrowerAgentId) ??
				proposal.securityAssessment)
			: undefined;
		const securityOfficerApproved = Boolean(
			proposal?.approvals.some(
				(approval) =>
					approval.role === "security_officer" &&
					approval.decision === "approve",
			),
		);
		const legalPass =
			reached(passport.state, "SPV_OWNED") &&
			[
				"asset.identity.authenticated.v1",
				"asset.title.cleared.v1",
				"asset.provenance.verified.v1",
				"asset.stolen-check.cleared.v1",
				"asset.ownership.transferred.v1",
			].every((schema) => !missingSchemas.has(schema as never));
		const custodyPass =
			reached(passport.state, "CUSTODY_ACCEPTED") &&
			[
				"asset.custody.accepted.v1",
				"asset.condition.recorded.v1",
				"asset.insurance.active.v1",
			].every((schema) => !missingSchemas.has(schema as never));
		const valuationPass =
			Boolean(eligibility.valuation) &&
			!missingSchemas.has("asset.valuation.completed.v1");
		const compliancePass = !missingSchemas.has("asset.compliance.cleared.v1");
		const entitlementPass = Boolean(
			!missingSchemas.has("asset.entitlement.bound.v1") &&
				passport.binding?.tokenId &&
				passport.binding.contractAddress &&
				["pledged", "right_transferred", "released"].includes(
					passport.binding.status,
				),
		);
		const committeePass = proposal?.status === "approved";
		const gates: WorkspaceGate[] = [
			{
				key: "legal",
				label: "Legal title",
				status: legalPass ? "pass" : "block",
				detail: legalPass
					? "Ownership/SPV evidence recorded"
					: "SPV ownership evidence incomplete",
			},
			{
				key: "custody",
				label: "Custody",
				status: custodyPass ? "pass" : "block",
				detail: custodyPass
					? "Vault intake and condition accepted"
					: "Custody acceptance incomplete",
			},
			{
				key: "valuation",
				label: "Valuation",
				status: valuationPass ? "pass" : "block",
				detail: valuationPass
					? "Signed appraisal available"
					: "Valid appraisal missing",
			},
			{
				key: "compliance",
				label: "Compliance",
				status: compliancePass ? "pass" : "block",
				detail: compliancePass
					? "Asset compliance cleared"
					: "KYC/AML or asset checks incomplete",
			},
			{
				key: "entitlement",
				label: "Entitlement",
				status: entitlementPass ? "pass" : "block",
				detail: entitlementPass
					? "Token mapped and held in escrow"
					: "Withdrawal right is not pledged",
			},
			proposal?.borrowerType === "agent"
				? {
						key: "agent_security",
						label: "Agent security",
						status:
							securityAssessment?.decision === "pass" ||
							(securityAssessment?.decision === "review" &&
								securityOfficerApproved)
								? "pass"
								: securityAssessment?.decision === "block"
									? "block"
									: "review",
						detail: securityAssessment
							? `Score ${securityAssessment.directSecurityScore}; ${securityAssessment.unresolvedSecurityBlocks} unresolved blocks${securityAssessment.decision === "review" && securityOfficerApproved ? "; security officer accepted" : ""}`
							: "Security assessment missing",
					}
				: {
						key: "agent_security",
						label: "Agent security",
						status: "not_applicable",
						detail: "Borrower is not an autonomous agent",
					},
			{
				key: "committee",
				label: "Committee",
				status: committeePass ? "pass" : proposal ? "review" : "block",
				detail: committeePass
					? "All five control roles approved"
					: proposal
						? `${proposal.approvals.length}/${COMMITTEE_ROLES.length} roles approved`
						: "Credit proposal not created",
			},
		];
		const fundingReady =
			eligibility.eligible &&
			gates.every(
				(gate) => gate.status === "pass" || gate.status === "not_applicable",
			);
		return {
			...passport,
			eligibility,
			proposal,
			securityAssessment,
			gates,
			fundingReady,
		};
	});

	const actionQueue: Array<{
		severity: "critical" | "review" | "routine";
		category: string;
		title: string;
		detail: string;
		assetId?: string;
	}> = [];
	for (const asset of assetRows) {
		for (const gate of asset.gates.filter(
			(candidate) =>
				candidate.status === "block" || candidate.status === "review",
		)) {
			actionQueue.push({
				severity: gate.status === "block" ? "critical" : "review",
				category: gate.label,
				title: `${asset.asset.description}: ${gate.label}`,
				detail: gate.detail,
				assetId: asset.asset.assetId,
			});
		}
	}
	for (const item of complianceCases.filter((item) =>
		["pending", "review"].includes(item.status),
	)) {
		actionQueue.push({
			severity: item.status === "review" ? "review" : "routine",
			category: "Compliance",
			title: `${item.caseType.replaceAll("_", " ")} case`,
			detail: `${item.subjectType} · ${item.status}`,
		});
	}
	for (const provider of providers.filter(
		(provider) => provider.status !== "active",
	)) {
		actionQueue.push({
			severity: "critical",
			category: "Provider risk",
			title: `${provider.name} is ${provider.status}`,
			detail: "New funding must remain frozen for dependent assets",
		});
	}

	const currencies = new Map<
		string,
		{
			currency: string;
			loanCount: number;
			totalPrincipalCents: number;
			performingPrincipalCents: number;
			defaultedReceivableCents: number;
			outstandingPrincipalCents: number;
			accruedInterestCents: number;
			accruedFeeCents: number;
			grossExposureCents: number;
			recoveredCents: number;
			writtenOffCents: number;
			realizedLossCents: number;
			netLiquidationValueCents: number;
			collateralCoverageBps: number | null;
		}
	>();
	const facilities: Array<{
		facilityId: string;
		assetId: string;
		currency: string;
		status: string;
		grossExposureCents: number;
		netLiquidationValueCents: number;
		collateralActive: boolean;
	}> = [];
	for (const { loan } of loans) {
		const row = currencies.get(loan.currency) ?? {
			currency: loan.currency,
			loanCount: 0,
			totalPrincipalCents: 0,
			performingPrincipalCents: 0,
			defaultedReceivableCents: 0,
			outstandingPrincipalCents: 0,
			accruedInterestCents: 0,
			accruedFeeCents: 0,
			grossExposureCents: 0,
			recoveredCents: 0,
			writtenOffCents: 0,
			realizedLossCents: 0,
			netLiquidationValueCents: 0,
			collateralCoverageBps: null,
		};
		row.loanCount += 1;
		row.totalPrincipalCents += loan.principalCents;
		row.performingPrincipalCents += loan.remainingPrincipalCents;
		row.defaultedReceivableCents += Math.max(
			0,
			loan.defaultedPrincipalCents - loan.recoveredCents - loan.writtenOffCents,
		);
		row.accruedInterestCents += loan.accruedInterestCents;
		row.accruedFeeCents += loan.accruedFeeCents;
		row.recoveredCents += loan.recoveredCents;
		row.writtenOffCents +=
			loan.writtenOffCents +
			loan.writtenOffInterestCents +
			loan.writtenOffFeeCents;
		row.realizedLossCents += loan.realizedLossCents;
		const defaultedReceivableCents = Math.max(
			0,
			loan.defaultedPrincipalCents - loan.recoveredCents - loan.writtenOffCents,
		);
		const facilityGrossExposureCents =
			loan.remainingPrincipalCents +
			defaultedReceivableCents +
			loan.accruedInterestCents +
			loan.accruedFeeCents;
		const asset = assetRows.find(
			(candidate) => candidate.asset.assetId === loan.assetId,
		);
		const collateralActive = Boolean(
			facilityGrossExposureCents > 0 &&
				asset?.binding &&
				["pledged", "right_transferred"].includes(asset.binding.status),
		);
		const facilityNlv = collateralActive
			? (asset?.eligibility.valuation?.netLiquidationValueCents ?? 0)
			: 0;
		row.netLiquidationValueCents += facilityNlv;
		facilities.push({
			facilityId: loan.loanId,
			assetId: loan.assetId,
			currency: loan.currency,
			status: loan.status,
			grossExposureCents: facilityGrossExposureCents,
			netLiquidationValueCents: facilityNlv,
			collateralActive,
		});
		currencies.set(loan.currency, row);
	}
	for (const row of currencies.values()) {
		row.outstandingPrincipalCents =
			row.performingPrincipalCents + row.defaultedReceivableCents;
		row.grossExposureCents =
			row.outstandingPrincipalCents +
			row.accruedInterestCents +
			row.accruedFeeCents;
		row.collateralCoverageBps =
			row.grossExposureCents > 0
				? Math.floor(
						(row.netLiquidationValueCents * 10_000) / row.grossExposureCents,
					)
				: null;
	}
	const byCurrency = [...currencies.values()].sort((a, b) =>
		a.currency.localeCompare(b.currency),
	);
	const singleCurrency = byCurrency.length <= 1 ? byCurrency[0] : undefined;
	const currency =
		singleCurrency?.currency ?? (byCurrency.length ? "MULTI" : "USD");
	const auditTrail = assetRows
		.flatMap((asset) => getPassportHistory(asset.asset.assetId))
		.sort((a, b) => b.createdAt.localeCompare(a.createdAt))
		.slice(0, 50);

	return {
		version: "custody-workspace-v1",
		generatedAt: new Date().toISOString(),
		liveMode: process.env.CUSTODY_LIVE_MODE === "true",
		portfolio: {
			currency,
			currencyCount: byCurrency.length,
			byCurrency,
			facilities,
			assetCount: assets.length,
			loanCount: loans.length,
			totalPrincipalCents: singleCurrency?.totalPrincipalCents ?? null,
			outstandingPrincipalCents:
				singleCurrency?.outstandingPrincipalCents ?? null,
			defaultedPrincipalCents: singleCurrency?.defaultedReceivableCents ?? null,
			recoveredCents: singleCurrency?.recoveredCents ?? null,
			collateralValueCents: singleCurrency?.netLiquidationValueCents ?? null,
			collateralCoverageBps: singleCurrency?.collateralCoverageBps ?? null,
			display: {
				totalPrincipal: singleCurrency
					? money(singleCurrency.totalPrincipalCents, currency)
					: "Multiple currencies",
				outstandingPrincipal: singleCurrency
					? money(singleCurrency.outstandingPrincipalCents, currency)
					: "See currency breakdown",
				collateralValue: singleCurrency
					? money(singleCurrency.netLiquidationValueCents, currency)
					: "See currency breakdown",
				defaultedPrincipal: singleCurrency
					? money(singleCurrency.defaultedReceivableCents, currency)
					: "See currency breakdown",
			},
		},
		assets: assetRows,
		loans,
		borrowers: proposals.map((proposal) => ({
			borrowerRef: proposal.borrowerRef,
			borrowerType: proposal.borrowerType,
			borrowerAgentId: proposal.borrowerAgentId,
			securityAssessment:
				proposal.borrowerAgentId !== undefined
					? securityByAgent.get(proposal.borrowerAgentId)
					: undefined,
		})),
		proposals,
		policies,
		shadowOptimization,
		providers,
		complianceCases,
		agentSecurity,
		securityOperations: securitySignalCounters(),
		actionQueue: actionQueue.sort((a, b) => {
			const rank = { critical: 0, review: 1, routine: 2 };
			return rank[a.severity] - rank[b.severity];
		}),
		auditTrail,
	};
}

function csvCell(value: unknown): string {
	const text = value == null ? "" : String(value);
	return `"${text.replaceAll('"', '""')}"`;
}

export async function renderCustodyWorkspaceReport(
	kind:
		| "portfolio"
		| "assets"
		| "loans"
		| "audit"
		| "lender"
		| "counsel"
		| "auditor",
	organizationId: string,
): Promise<string> {
	const snapshot = await getCustodyWorkspaceSnapshot(organizationId);
	if (kind === "lender") kind = "portfolio";
	if (kind === "counsel") kind = "assets";
	if (kind === "auditor") kind = "audit";
	if (kind === "portfolio") {
		return [
			[
				"currency",
				"loans",
				"total_principal_cents",
				"performing_principal_cents",
				"defaulted_receivable_cents",
				"gross_exposure_cents",
				"net_liquidation_value_cents",
				"coverage_bps",
				"written_off_cents",
				"realized_loss_cents",
			],
			...snapshot.portfolio.byCurrency.map((row) => [
				row.currency,
				row.loanCount,
				row.totalPrincipalCents,
				row.performingPrincipalCents,
				row.defaultedReceivableCents,
				row.grossExposureCents,
				row.netLiquidationValueCents,
				row.collateralCoverageBps,
				row.writtenOffCents,
				row.realizedLossCents,
			]),
		]
			.map((row) => row.map(csvCell).join(","))
			.join("\n");
	}
	if (kind === "assets") {
		return [
			[
				"asset_id",
				"description",
				"asset_class",
				"jurisdiction",
				"state",
				"funding_ready",
			],
			...snapshot.assets.map((item) => [
				item.asset.assetId,
				item.asset.description,
				item.asset.assetClass,
				item.asset.jurisdiction,
				item.state,
				item.fundingReady,
			]),
		]
			.map((row) => row.map(csvCell).join(","))
			.join("\n");
	}
	if (kind === "loans") {
		return [
			[
				"loan_id",
				"asset_id",
				"borrower_ref",
				"status",
				"currency",
				"principal_cents",
				"remaining_cents",
				"defaulted_cents",
				"recovered_cents",
			],
			...snapshot.loans.map(({ loan }) => [
				loan.loanId,
				loan.assetId,
				loan.borrowerRef,
				loan.status,
				loan.currency,
				loan.principalCents,
				loan.remainingPrincipalCents,
				loan.defaultedPrincipalCents,
				loan.recoveredCents,
			]),
		]
			.map((row) => row.map(csvCell).join(","))
			.join("\n");
	}
	return [
		[
			"event_id",
			"asset_id",
			"from_state",
			"to_state",
			"actor_ref",
			"created_at",
			"event_hash",
		],
		...snapshot.auditTrail.map((event) => [
			event.eventId,
			event.assetId,
			event.fromState,
			event.toState,
			event.actorRef,
			event.createdAt,
			event.eventHash,
		]),
	]
		.map((row) => row.map(csvCell).join(","))
		.join("\n");
}
