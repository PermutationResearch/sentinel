function absoluteUrl(baseUrl: string, path: string): string {
	return `${baseUrl.replace(/\/$/, "")}${path}`;
}

export function buildOpenApiDocument(baseUrl: string) {
	const normalizedBaseUrl = baseUrl.replace(/\/$/, "");

	return {
		openapi: "3.1.0",
		info: {
			title: "Sentinel API Security",
			version: "2026-07-09",
			description:
				"Discovery and integration contract for the Sentinel API security gateway and agent credit decision-support layer.",
		},
		servers: [{ url: normalizedBaseUrl }],
		"x-agent-api-security": {
			manifest: absoluteUrl(
				normalizedBaseUrl,
				"/.well-known/api-security.json",
			),
			agentManifest: absoluteUrl(
				normalizedBaseUrl,
				"/.well-known/agent-security.json",
			),
			trustReceipts: absoluteUrl(
				normalizedBaseUrl,
				"/.well-known/sentinel-keys.json",
			),
			clientManifestTemplate: absoluteUrl(
				normalizedBaseUrl,
				"/trust/{clientId}/agent-security.json",
			),
		},
		components: {
			securitySchemes: {
				apiKey: {
					type: "apiKey",
					in: "header",
					name: "x-api-key",
				},
				proxyToken: {
					type: "apiKey",
					in: "header",
					name: "x-proxy-token",
				},
				signedDelegationUserId: {
					type: "apiKey",
					in: "header",
					name: "x-secure-user-id",
				},
			},
			schemas: {
				SecurityManifest: {
					type: "object",
					required: [
						"version",
						"kind",
						"service",
						"discovery",
						"securityGateway",
						"auth",
						"identity",
						"routes",
						"evidence",
						"integrations",
					],
					properties: {
						version: { type: "string", const: "2026-07-06" },
						kind: {
							type: "string",
							const: "agent-api-security-manifest",
						},
						service: {
							type: "object",
							required: ["name", "baseUrl"],
							properties: {
								name: { type: "string" },
								baseUrl: { type: "string", format: "uri" },
							},
						},
						discovery: { type: "object" },
						securityGateway: { type: "object" },
						auth: { type: "object" },
						identity: { type: "object" },
						routes: {
							type: "array",
							items: { type: "object" },
						},
						evidence: { type: "object" },
						integrations: { type: "object" },
					},
				},
				Error: {
					type: "object",
					properties: {
						error: { type: "string" },
						requestId: { type: "string" },
					},
				},
				CreditEventInput: {
					type: "object",
					required: ["idempotencyKey", "type", "amountCents"],
					properties: {
						agentId: { type: "integer", minimum: 0 },
						idempotencyKey: { type: "string", maxLength: 120 },
						type: {
							type: "string",
							enum: [
								"facility-opened",
								"repayment-on-time",
								"repayment-late",
								"delinquency",
								"default",
								"payment-settled",
								"chargeback",
								"collateral-verified",
							],
						},
						amountCents: { type: "integer", minimum: 1 },
						currency: { type: "string", default: "USD" },
						facilityId: { type: "string" },
						occurredAt: { type: "string", format: "date-time" },
						verified: {
							type: "boolean",
							default: false,
							description:
								"Admin/verifier only. Unverified events remain pending and never affect a financial score.",
						},
						verificationSource: { type: "string", default: "manual" },
						validatorRef: { type: "string" },
						evidenceHash: { type: "string" },
						evidenceUri: { type: "string", format: "uri" },
					},
				},
				CreditProfile: {
					type: "object",
					required: [
						"agentId",
						"financialScore",
						"confidence",
						"riskTier",
						"reasonCodes",
						"metrics",
					],
					properties: {
						agentId: { type: "integer" },
						financialScore: {
							type: ["integer", "null"],
							minimum: 0,
							maximum: 100,
						},
						confidence: { type: "number", minimum: 0, maximum: 1 },
						riskTier: {
							type: "string",
							enum: ["unrated", "low", "moderate", "elevated", "high"],
						},
						reasonCodes: { type: "array", items: { type: "string" } },
						metrics: { type: "object" },
					},
				},
				CreditDecision: {
					type: "object",
					required: [
						"policyVersion",
						"decision",
						"reasonCodes",
						"recommendedTerms",
						"advisoryOnly",
					],
					properties: {
						policyVersion: { type: "string" },
						decision: {
							type: "string",
							enum: ["approve", "review", "decline"],
						},
						reasonCodes: { type: "array", items: { type: "string" } },
						recommendedTerms: { type: "object" },
						advisoryOnly: { type: "boolean", const: true },
					},
				},
			},
		},
		paths: {
			"/health": {
				get: {
					summary: "Service health",
					responses: {
						"200": { description: "Service status" },
					},
				},
			},
			"/.well-known/api-security.json": {
				get: {
					summary: "Global API security discovery manifest",
					responses: {
						"200": {
							description: "Agent/API security discovery manifest",
							content: {
								"application/json": {
									schema: {
										$ref: "#/components/schemas/SecurityManifest",
									},
								},
							},
						},
					},
				},
			},
			"/.well-known/agent-security.json": {
				get: {
					summary: "Alias agent security discovery manifest",
					responses: {
						"200": {
							description: "Alias of the global API security manifest",
							content: {
								"application/json": {
									schema: {
										$ref: "#/components/schemas/SecurityManifest",
									},
								},
							},
						},
					},
				},
			},
			"/.well-known/sentinel-keys.json": {
				get: {
					summary: "Trust receipt verification keys",
					responses: {
						"200": { description: "Public verification key set" },
					},
				},
			},
			"/trust/{clientId}/agent-security.json": {
				get: {
					summary: "Client-specific API security manifest",
					parameters: [
						{
							name: "clientId",
							in: "path",
							required: true,
							schema: { type: "string" },
						},
					],
					responses: {
						"200": {
							description: "Client-specific API security manifest",
							content: {
								"application/json": {
									schema: {
										$ref: "#/components/schemas/SecurityManifest",
									},
								},
							},
						},
						"404": {
							description: "Unknown client",
							content: {
								"application/json": {
									schema: { $ref: "#/components/schemas/Error" },
								},
							},
						},
					},
				},
			},
			"/proxy/register": {
				post: {
					summary: "Register an upstream API behind Sentinel",
					security: [{ apiKey: [] }],
					responses: {
						"201": { description: "Proxy client registered" },
					},
				},
			},
			"/proxy/{clientId}/{path}": {
				get: {
					summary: "Protected API proxy",
					security: [{ apiKey: [] }, { proxyToken: [] }],
					parameters: [
						{
							name: "clientId",
							in: "path",
							required: true,
							schema: { type: "string" },
						},
						{
							name: "path",
							in: "path",
							required: true,
							schema: { type: "string" },
						},
					],
					responses: {
						"200": { description: "Upstream response after security policy" },
					},
				},
				post: {
					summary: "Protected API proxy",
					security: [{ apiKey: [] }, { proxyToken: [] }],
					responses: {
						"200": { description: "Upstream response after security policy" },
					},
				},
			},
			"/inspect": {
				post: {
					summary: "Inspect a prompt or request payload",
					security: [{ apiKey: [] }],
					responses: {
						"200": { description: "Inspection decision" },
					},
				},
			},
			"/reputation/{actorId}": {
				get: {
					summary: "Fetch an actor reputation score",
					security: [{ apiKey: [] }],
					parameters: [
						{
							name: "actorId",
							in: "path",
							required: true,
							schema: { type: "string" },
						},
					],
					responses: {
						"200": { description: "Actor reputation summary" },
					},
				},
			},
			"/reputation/governance/model": {
				get: {
					summary: "Inspect the governed security-reputation formula",
					description:
						"Returns the deterministic rules artifact, weights, range, and explicit decision-support-only authority. This is not an AI prediction model.",
					security: [{ apiKey: [] }],
					responses: { "200": { description: "Versioned score policy" } },
				},
			},
			"/reputation/providers/{providerId}/revoke": {
				post: {
					summary: "Revoke a reputation evidence provider",
					description:
						"Security-officer action that revokes the provider, disables its portable bindings, excludes its evidence from scoring, invalidates affected caches, and records an immutable audit/outbox event.",
					security: [{ apiKey: [] }],
					responses: {
						"200": { description: "Provider and dependent authority revoked" },
						"403": { description: "Authority or segregation failure" },
					},
				},
			},
			"/reputation/identity/resolve": {
				post: {
					summary: "Resolve a provider-verified portable agent identity",
					description:
						"Resolves only active, unexpired, independently approved wallet, DID, Privy, SPIFFE, internal, or ERC-8004 bindings.",
					security: [{ apiKey: [] }],
					responses: {
						"200": { description: "Canonical agent identity" },
						"404": { description: "Verified identity not found" },
					},
				},
			},
			"/reputation/identity/request-proof/payload": {
				post: {
					summary: "Build a request-bound portable identity assertion payload",
					description:
						"Produces canonical bytes for an approved identity provider to sign. Assertions expire after five minutes and use a single-use nonce.",
					security: [{ apiKey: [] }],
					responses: { "200": { description: "Canonical signing payload" } },
				},
			},
			"/reputation/identity/request-proof/verify": {
				post: {
					summary: "Verify and consume a portable identity assertion",
					description:
						"Verifies provider signature, organization, binding status, route, method, timestamp, and nonce replay protection.",
					security: [{ apiKey: [] }],
					responses: {
						"200": { description: "Verified request identity" },
						"401": { description: "Invalid, expired, or replayed assertion" },
					},
				},
			},
			"/integrations/erc8004/mapping": {
				get: {
					summary: "Read the authority-gated ERC-8004 mapping",
					description:
						"Returns a cache mapping only while its provider-verified portable identity binding remains active.",
					security: [{ apiKey: [] }],
					responses: { "200": { description: "Verified mapping status" } },
				},
				put: {
					summary: "Activate a previously verified ERC-8004 mapping",
					description:
						"Fails closed unless the ERC-8004 identifier is already bound to this canonical agent by an active approved provider binding.",
					security: [{ apiKey: [] }],
					responses: {
						"200": { description: "Verified mapping activated" },
						"403": { description: "Verified binding required" },
					},
				},
			},
			"/credit/events": {
				post: {
					summary: "Record an idempotent financial-history event",
					description:
						"Tenant-submitted events remain pending. Only an authorized verifier can create score-bearing verified events.",
					security: [{ apiKey: [] }],
					requestBody: {
						required: true,
						content: {
							"application/json": {
								schema: { $ref: "#/components/schemas/CreditEventInput" },
							},
						},
					},
					responses: {
						"201": { description: "Credit event recorded" },
						"409": { description: "Idempotency key payload conflict" },
					},
				},
			},
			"/credit/events/{eventId}/verification": {
				post: {
					summary: "Finalize a pending credit event as verified or rejected",
					description:
						"Admin/verifier only. A final verification state cannot be changed to a different state.",
					security: [{ apiKey: [] }],
					parameters: [
						{
							name: "eventId",
							in: "path",
							required: true,
							schema: { type: "string" },
						},
					],
					responses: {
						"200": { description: "Verification finalized" },
						"409": { description: "Verification is already final" },
					},
				},
			},
			"/agents/{agentId}/credit/profile": {
				get: {
					summary: "Fetch a separate financial reputation profile",
					security: [{ apiKey: [] }],
					parameters: [
						{
							name: "agentId",
							in: "path",
							required: true,
							schema: { type: "integer", minimum: 0 },
						},
					],
					responses: {
						"200": {
							description:
								"Financial profile built only from verified credit events",
							content: {
								"application/json": {
									schema: { $ref: "#/components/schemas/CreditProfile" },
								},
							},
						},
					},
				},
			},
			"/credit/decisions": {
				post: {
					summary: "Generate an explainable advisory credit decision",
					description:
						"Static, rules-based advisory underwriting combining verified financial history, collateral, and capped behavioral reputation. Learned term selection is disabled; shadow outputs cannot fund.",
					security: [{ apiKey: [] }],
					responses: {
						"200": {
							description: "Advisory approve, review, or decline decision",
							content: {
								"application/json": {
									schema: { $ref: "#/components/schemas/CreditDecision" },
								},
							},
						},
					},
				},
			},
			"/credit/learning": {
				get: {
					summary: "Inspect retirement status of the legacy credit bandit",
					description:
						"Reports that legacy per-event term-bandit learning is retired and has no underwriting or funding authority.",
					security: [{ apiKey: [] }],
					responses: { "200": { description: "Credit learning snapshot" } },
				},
			},
			"/credit/learning/backfill": {
				post: {
					summary: "Retired legacy credit-bandit backfill endpoint",
					description:
						"Always returns a retired-endpoint conflict. Only governed terminal facility outcomes can enter shadow evaluation.",
					security: [{ apiKey: [] }],
					responses: { "409": { description: "Backfill retired" } },
				},
			},
			"/tee/owned-snp/measurements": {
				post: {
					summary: "Register an AMD SEV-SNP launch measurement",
					description:
						"A security officer of the organization registers a measurement with its TCB minimums. It stays pending until a different organization admin approves it. Held in memory; lost on restart.",
					security: [{ apiKey: [] }],
					responses: {
						"201": { description: "Measurement registered, pending approval" },
						"403": { description: "Not a member, or role missing" },
						"409": { description: "Measurement already registered" },
					},
				},
			},
			"/tee/owned-snp/measurements/approve": {
				post: {
					summary: "Approve a registered measurement",
					description:
						"Requires an organization admin other than the registrar, restating the registered TCB minimums.",
					security: [{ apiKey: [] }],
					responses: {
						"200": { description: "Measurement active" },
						"404": { description: "Measurement not registered" },
						"409": {
							description: "Same person, other minimums, or not pending",
						},
					},
				},
			},
			"/tee/owned-snp/measurements/revoke": {
				post: {
					summary: "Revoke a measurement",
					description:
						"A security officer revokes a measurement. Answers signed by keys admitted under it stop verifying.",
					security: [{ apiKey: [] }],
					responses: {
						"200": { description: "Measurement revoked" },
						"404": { description: "No active measurement" },
					},
				},
			},
			"/tee/owned-snp/key-records": {
				post: {
					summary: "Admit a key record published on Solana",
					description:
						"Checks an owned-snp.key-record.v1 record against its Solana memo transaction, then runs its hardware evidence through the configured AMD verifier under the organization's approved measurement. Solana fixes when the record appeared; it does not check the hardware evidence.",
					security: [{ apiKey: [] }],
					responses: {
						"200": { description: "Record was already admitted" },
						"201": { description: "Record admitted" },
						"422": { description: "Record, transaction or evidence refused" },
						"502": { description: "Solana node or verifier program failed" },
						"503": { description: "No Solana node or verifier configured" },
					},
				},
			},
			"/tee/owned-snp/answers/verify": {
				post: {
					summary: "Verify an answer signed inside the guest",
					description:
						"Checks an owned-snp.answer-receipt.v1 receipt and the answer text against a key record this organization admitted.",
					security: [{ apiKey: [] }],
					responses: {
						"200": { description: "Answer verified" },
						"404": { description: "No admitted record for this answer key" },
						"422": { description: "Answer, signature or measurement refused" },
					},
				},
			},
			"/custody/workspace": {
				get: {
					summary: "Unified custody-first lending workspace snapshot",
					description:
						"Organization-scoped portfolio, assets, borrowers, loans, entitlements, providers, compliance, committee, audit, and agent-security posture. Requires organizationId and active membership.",
					security: [{ apiKey: [] }],
					parameters: [
						{
							name: "organizationId",
							in: "query",
							required: true,
							schema: { type: "string" },
						},
					],
					responses: { "200": { description: "Workspace snapshot" } },
				},
			},
			"/custody/policies/{policyId}/approve": {
				post: {
					summary: "Activate a custody-credit policy draft",
					description:
						"Requires a second authenticated policy approver distinct from the draft creator.",
					security: [{ apiKey: [] }],
					parameters: [
						{
							name: "policyId",
							in: "path",
							required: true,
							schema: { type: "string" },
						},
					],
					responses: {
						"200": { description: "Policy activated" },
						"409": { description: "Segregation or policy conflict" },
					},
				},
			},
			"/custody/policies": {
				get: {
					summary: "List versioned custody-credit policies",
					description:
						"Returns active and retired asset-class and jurisdiction underwriting boundaries.",
					security: [{ apiKey: [] }],
					responses: { "200": { description: "Policy registry" } },
				},
				post: {
					summary: "Create a custody-credit policy draft",
					description:
						"Creates a draft using the authenticated principal. A second authenticated principal must activate it through the approval route.",
					security: [{ apiKey: [] }],
					responses: {
						"201": { description: "Policy draft created" },
						"422": { description: "Invalid limits or approval evidence" },
					},
				},
			},
			"/custody/shadow": {
				get: {
					summary: "Inspect shadow credit optimization performance",
					description:
						"Returns models, recommendations, actual decisions, delayed outcomes, offline evaluation, and fairness monitoring. Shadow outputs have no funding authority.",
					security: [{ apiKey: [] }],
					responses: { "200": { description: "Shadow credit dashboard" } },
				},
			},
			"/custody/shadow/models": {
				get: {
					summary: "List governed shadow-credit models",
					security: [{ apiKey: [] }],
					responses: { "200": { description: "Shadow model registry" } },
				},
				post: {
					summary: "Register a draft shadow-credit model",
					security: [{ apiKey: [] }],
					responses: { "201": { description: "Draft model registered" } },
				},
			},
			"/custody/shadow/ope": {
				get: {
					summary: "Off-policy evaluation of a LinUCB policy on the shadow log",
					description:
						"Chronological train/holdout split with IPS/SNIPS estimates against logged propensities. Advisory only; promotion requires the shadow model registry gate.",
					security: [{ apiKey: [] }],
					responses: { "200": { description: "LinUCB OPE report" } },
				},
			},
			"/custody/shadow/contexts": {
				get: {
					summary: "List immutable shadow borrower/asset context snapshots",
					description:
						"Returns hash-chained snapshots with borrower references and fairness cohorts represented only by one-way hashes.",
					security: [{ apiKey: [] }],
					responses: { "200": { description: "Shadow context snapshots" } },
				},
			},
			"/custody/shadow/models/{modelId}/{action}": {
				post: {
					summary: "Approve or promote a shadow-credit model",
					description:
						"Creation, approval, and promotion require three distinct authorities.",
					security: [{ apiKey: [] }],
					responses: { "200": { description: "Model status updated" } },
				},
			},
			"/custody/governance/proposals/{proposalId}/shadow-recommendations": {
				post: {
					summary: "Generate policy-safe shadow credit offers",
					description:
						"Captures an immutable context and scores only the exact committee-approved candidate terms. Recommendation probabilities are shadow diagnostics, not funding authority or observed behavior propensities.",
					security: [{ apiKey: [] }],
					responses: {
						"201": { description: "Shadow recommendation recorded" },
						"409": { description: "Context or policy gate unavailable" },
					},
				},
			},
			"/custody/shadow/recommendations/{recommendationId}/actual-decision": {
				post: {
					summary: "Record the actual decision beside a shadow recommendation",
					description:
						"Append-only comparison record. Committee/manual decisions record propensity as unavailable and remain ineligible for OPE unless a separately governed randomized policy exists in the future.",
					security: [{ apiKey: [] }],
					responses: {
						"201": { description: "Actual decision recorded" },
						"409": { description: "Immutable decision conflict" },
					},
				},
			},
			"/custody/assets/{assetId}/proposals": {
				post: {
					summary: "Create a governed credit proposal",
					description:
						"Agent borrowers are assessed by the Sentinel security layer before entering committee.",
					security: [{ apiKey: [] }],
					parameters: [
						{
							name: "assetId",
							in: "path",
							required: true,
							schema: { type: "string" },
						},
					],
					responses: {
						"201": { description: "Proposal created" },
						"409": {
							description: "Security hard block or governance conflict",
						},
					},
				},
			},
			"/custody/governance/proposals/{proposalId}/decisions": {
				post: {
					summary: "Record a segregated credit-committee decision",
					description:
						"Credit, risk, compliance, security, and operations approvals require distinct actors.",
					security: [{ apiKey: [] }],
					parameters: [
						{
							name: "proposalId",
							in: "path",
							required: true,
							schema: { type: "string" },
						},
					],
					responses: { "200": { description: "Decision recorded" } },
				},
			},
			"/custody/assets/{assetId}/fund": {
				post: {
					summary: "Fund an eligible, committee-approved custody-first loan",
					description:
						"Real-capital funding is disabled. The route works only in explicit no-real-capital simulation and still fails closed unless legal, custody, valuation, compliance, entitlement, committee, and fresh agent-security gates pass. Shadow or bandit identifiers are rejected.",
					security: [{ apiKey: [] }],
					responses: {
						"201": { description: "Pilot funding journal posted" },
						"403": { description: "Funding switch or live-mode gate blocked" },
						"422": { description: "Funding evidence or security gate failed" },
					},
				},
			},
			"/custody/loans/{loanId}/service/{command}": {
				post: {
					summary: "Post repayment, default, or recovery servicing command",
					security: [{ apiKey: [] }],
					responses: { "201": { description: "Balanced journal posted" } },
				},
			},
			"/custody/compliance/cases": {
				get: {
					summary: "List KYC/AML and asset-compliance cases",
					security: [{ apiKey: [] }],
					responses: { "200": { description: "Compliance cases" } },
				},
				post: {
					summary: "Open a compliance case",
					security: [{ apiKey: [] }],
					responses: { "201": { description: "Case opened" } },
				},
			},
			"/custody/launch/readiness/{jurisdiction}": {
				get: {
					summary: "Inspect fail-closed launch evidence readiness",
					description:
						"Organization- and jurisdiction-scoped. Only accepted, unexpired artifacts with zero unresolved critical/high findings count; this never enables real capital by itself.",
					security: [{ apiKey: [] }],
					responses: { "200": { description: "Launch evidence status" } },
				},
			},
			"/custody/live/providers": {
				post: {
					summary: "Create a KYB-bound live-provider draft",
					description:
						"PostgreSQL transaction/outbox path. Activation requires a distinct second authenticated provider administrator.",
					security: [{ apiKey: [] }],
					responses: { "201": { description: "Provider draft created" } },
				},
			},
			"/custody/launch/evidence": {
				post: {
					summary: "Record signed independent launch evidence as pending",
					description:
						"Verifies the registered provider signature and authority. A distinct second authenticated auditor must accept the record.",
					security: [{ apiKey: [] }],
					responses: { "201": { description: "Evidence draft recorded" } },
				},
			},
		},
	};
}
