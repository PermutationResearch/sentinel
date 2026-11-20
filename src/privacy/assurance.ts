export const PRIVACY_LAUNCH_EVIDENCE_KINDS = [
	"privacy_threat_model_review",
	"data_protection_impact_assessment",
	"privacy_legal_opinion",
	"privacy_operational_controls_audit",
	"retention_and_deletion_test",
	"privacy_incident_response_tabletop",
] as const;

export type PrivacyLaunchEvidenceKind =
	(typeof PRIVACY_LAUNCH_EVIDENCE_KINDS)[number];

export const PRIVACY_ASSURANCE_CONTROLS: ReadonlyArray<{
	kind: PrivacyLaunchEvidenceKind;
	artifact: string;
	providerRoles: readonly string[];
	acceptance: readonly string[];
}> = [
	{
		kind: "privacy_threat_model_review",
		artifact: "docs/privacy/threat-model.md",
		providerRoles: ["privacy_auditor", "security_auditor"],
		acceptance: [
			"independent review covers correlation, insider, seizure, provider, AI, and tenant-boundary threats",
			"no unresolved critical or high findings",
		],
	},
	{
		kind: "data_protection_impact_assessment",
		artifact: "docs/privacy/dpia.md",
		providerRoles: ["privacy_auditor", "privacy_counsel"],
		acceptance: [
			"jurisdiction-specific controller, processor, legal-basis, transfer, and rights analysis is complete",
			"residual risks and accountable owners are accepted",
		],
	},
	{
		kind: "privacy_legal_opinion",
		artifact: "jurisdiction-specific external legal opinion",
		providerRoles: ["privacy_counsel", "legal_counsel"],
		acceptance: [
			"opinion covers credit decisioning, subject rights, retention, disclosure, and cross-border processing",
			"opinion is current for the exact legal entity, product, data flow, and jurisdiction",
		],
	},
	{
		kind: "privacy_operational_controls_audit",
		artifact: "docs/privacy/operations-runbook.md",
		providerRoles: ["privacy_auditor", "operational_auditor"],
		acceptance: [
			"access grants, receipts, disputes, legal holds, erasure, vendor events, and recovery procedures were sampled",
			"segregation of duties and evidence integrity were observed in operation",
		],
	},
	{
		kind: "retention_and_deletion_test",
		artifact: "docs/privacy/retention-schedule.md",
		providerRoles: ["privacy_auditor", "operational_auditor"],
		acceptance: [
			"expiry, legal hold, deletion, backup expiry, derived-data purge, and crypto-shredding were rehearsed",
			"reconciliation found no surviving unauthorized copy or dangling identifier",
		],
	},
	{
		kind: "privacy_incident_response_tabletop",
		artifact: "docs/privacy/privacy-incident-response.md",
		providerRoles: ["privacy_auditor", "security_auditor"],
		acceptance: [
			"key compromise, tenant escape, compelled disclosure, malicious insider, and provider breach were exercised",
			"notification, containment, evidence preservation, and subject communication owners met the approved timings",
		],
	},
];

export function privacyEvidenceProviderRoles(
	kind: PrivacyLaunchEvidenceKind,
): readonly string[] {
	const control = PRIVACY_ASSURANCE_CONTROLS.find(
		(candidate) => candidate.kind === kind,
	);
	if (!control) throw new Error(`Unknown privacy assurance evidence: ${kind}`);
	return control.providerRoles;
}

export function evaluatePrivacyAssurance(presentEvidence: Iterable<string>): {
	privacyAssuranceReady: boolean;
	missing: PrivacyLaunchEvidenceKind[];
	readyForRealCapital: false;
} {
	const present = new Set(presentEvidence);
	const missing = PRIVACY_LAUNCH_EVIDENCE_KINDS.filter(
		(kind) => !present.has(kind),
	);
	return {
		privacyAssuranceReady: missing.length === 0,
		missing,
		readyForRealCapital: false,
	};
}
