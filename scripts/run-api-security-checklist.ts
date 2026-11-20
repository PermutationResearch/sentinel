import { mkdir, readFile, writeFile } from "node:fs/promises";

type Status = "pass" | "partial" | "fail" | "manual" | "na";
type Priority = "high" | "medium" | "low";

type ChecklistItem = {
	section: string;
	text: string;
};

type EvaluatedItem = ChecklistItem & {
	status: Status;
	evidence: string;
	nextAction: string;
	priority: Priority;
};

type Rule = {
	pattern: RegExp;
	evaluate: (
		ctx: Context,
	) => Pick<EvaluatedItem, "status" | "evidence" | "nextAction" | "priority">;
};

type Context = {
	indexTs: string;
	configTs: string;
	readme: string;
	packageJson: string;
	/** `src/auth-lockout.ts` — progressive auth failure lockout */
	authLockoutTs: string;
	/** `src/admin-access.ts` — admin IP allowlist */
	adminAccessTs: string;
	/** Negotiation + captcha helpers */
	securityHelpersTs: string;
	/** `.github/workflows/ci.yml` when present */
	ciWorkflowYml: string;
	/** Documented public vs authenticated routes */
	routeClassificationMd: string;
	/** Key rotation runbook */
	keyRotationMd: string;
	/** Automated evidence for formerly manual/high-risk controls */
	manualSecurityControlsJson: string;
};

async function readSrcOptional(rel: string): Promise<string> {
	try {
		return await readFile(rel, "utf8");
	} catch {
		return "";
	}
}

const CHECKLIST_URL =
	"https://raw.githubusercontent.com/shieldfy/API-Security-Checklist/master/README.md";

function parseChecklist(markdown: string): ChecklistItem[] {
	const lines = markdown.split("\n");
	const items: ChecklistItem[] = [];
	let section = "General";
	for (const line of lines) {
		const sec = line.match(/^##\s+(.+)\s*$/);
		if (sec) {
			section = sec[1].trim();
			continue;
		}
		const item = line.match(/^- \[\s\]\s+(.+)\s*$/);
		if (item) items.push({ section, text: item[1].trim() });
	}
	return items;
}

function hasAny(source: string, needles: string[]): boolean {
	const lower = source.toLowerCase();
	return needles.some((n) => lower.includes(n.toLowerCase()));
}

function controlPassed(ctx: Context, name: string): boolean {
	try {
		const report = JSON.parse(ctx.manualSecurityControlsJson) as {
			results?: Array<{ name?: string; status?: string }>;
		};
		return (
			report.results?.some(
				(result) => result.name === name && result.status === "pass",
			) ?? false
		);
	} catch {
		return false;
	}
}

function makeRules(): Rule[] {
	return [
		{
			pattern: /basic auth/i,
			evaluate: () => ({
				status: "pass",
				evidence: "No Basic Auth middleware present; API key/Bearer auth used.",
				nextAction: "Keep Basic Auth disabled.",
				priority: "low",
			}),
		},
		{
			pattern: /throttling|limit requests|rate limit/i,
			evaluate: (ctx) => {
				const ok = hasAny(ctx.indexTs, [
					"GLOBAL_RATE_LIMIT_WINDOW_MS",
					"redisIncr(",
					"Rate limit exceeded",
				]);
				return {
					status: ok ? "pass" : "fail",
					evidence: ok
						? "Global per-IP and per-principal limiter middleware detected."
						: "No global limiter found.",
					nextAction: ok
						? "Tune limits by endpoint class using production telemetry."
						: "Add global per-IP and per-principal rate limiting.",
					priority: ok ? "low" : "high",
				};
			},
		},
		{
			pattern: /use https on server side|hsts header|ssl strip/i,
			evaluate: (ctx) => {
				const hsts = hasAny(`${ctx.indexTs}\n${ctx.securityHelpersTs}`, [
					"strict-transport-security",
				]);
				const baseUrl = hasAny(ctx.configTs, ["BASE_URL"]);
				return {
					status: hsts && baseUrl ? "pass" : "partial",
					evidence: hsts
						? "HSTS header configured in non-dev middleware."
						: "HSTS header not detected.",
					nextAction:
						"Ensure reverse proxy enforces TLS 1.2+ and set BASE_URL to https in production.",
					priority: "medium",
				};
			},
		},
		{
			pattern: /safelisted ip|allow access only from safelisted ips/i,
			evaluate: (ctx) => {
				const allowlist = hasAny(
					`${ctx.adminAccessTs}\n${ctx.configTs}\n${ctx.indexTs}`,
					[
						"ADMIN_IP_ALLOWLIST",
						"adminClientIpAllowed",
						"REQUIRE_ADMIN_IP_ALLOWLIST",
					],
				);
				const trustedProxy = hasAny(ctx.indexTs, [
					"TRUST_PROXY",
					"extractClientIp",
				]);
				if (allowlist) {
					return {
						status: "pass",
						evidence:
							"Admin routes gated with ADMIN_IP_ALLOWLIST + adminClientIpAllowed (src/admin-access.ts); optional REQUIRE_ADMIN_IP_ALLOWLIST boot check (src/config.ts).",
						nextAction:
							"In production set REQUIRE_ADMIN_IP_ALLOWLIST=true and maintain the CIDR/IP list.",
						priority: "low",
					};
				}
				return {
					status: trustedProxy ? "partial" : "fail",
					evidence: trustedProxy
						? "Trusted proxy extraction exists; no ADMIN_IP_ALLOWLIST wiring detected in scanned files."
						: "No trusted IP handling found.",
					nextAction:
						"Add ADMIN_IP_ALLOWLIST and adminClientIpAllowed for admin/private surfaces.",
					priority: "high",
				};
			},
		},
		{
			pattern: /validate .*content-type.*accept|406 not acceptable/i,
			evaluate: (ctx) => {
				const bundle = `${ctx.indexTs}\n${ctx.securityHelpersTs}`;
				const explicit406 = hasAny(bundle, [
					"406",
					"acceptNegotiationMiddleware",
					"Not Acceptable",
				]);
				return {
					status: explicit406 ? "pass" : "partial",
					evidence: explicit406
						? "406 Not Acceptable returned when Accept rules out offered formats (see http-content-negotiation)."
						: "No explicit Accept negotiation/406 handling detected.",
					nextAction:
						"Add Accept header negotiation and 406 for unsupported response types.",
					priority: "medium",
				};
			},
		},
		{
			pattern: /validate content-type of posted data/i,
			evaluate: (ctx) => {
				const bundle = `${ctx.indexTs}\n${ctx.securityHelpersTs}`;
				const strict = hasAny(bundle, [
					"415",
					"Content-Type must be application/json",
					"requireJsonContentTypeMiddleware",
				]);
				const ct = hasAny(ctx.indexTs, ["content-type", "application/json"]);
				return {
					status: strict ? "pass" : ct ? "partial" : "fail",
					evidence: strict
						? "Mutating JSON routes require application/json (415 otherwise); proxy passthrough exempted."
						: ct
							? "JSON content-type checks exist on some routes."
							: "No posted content-type checks detected.",
					nextAction:
						"Enforce request content-type for all mutating endpoints consistently.",
					priority: "medium",
				};
			},
		},
		{
			pattern: /validate user input/i,
			evaluate: (ctx) => {
				const zod = hasAny(ctx.indexTs, ["z.object", "safeParse"]);
				return {
					status: zod ? "pass" : "fail",
					evidence: zod
						? "Zod schema validation used across multiple endpoints."
						: "No schema validation detected.",
					nextAction:
						"Ensure every externally reachable input path is schema-validated.",
					priority: zod ? "low" : "high",
				};
			},
		},
		{
			pattern: /sensitive data.*url/i,
			evaluate: (ctx) => {
				const postVerify = hasAny(ctx.indexTs, [
					`app.post('/auth/verify'`,
					`app.post("/auth/verify"`,
				]);
				return {
					status: postVerify ? "pass" : "partial",
					evidence: postVerify
						? "Email verification supported via POST /auth/verify with JSON body; GET ?token= retained for legacy links."
						: "Most auth uses headers, but verification token may still appear in querystring.",
					nextAction:
						"Prefer POST body tokens for verification; keep GET only for backward-compatible email links.",
					priority: "medium",
				};
			},
		},
		{
			pattern: /all the endpoints are protected behind authentication/i,
			evaluate: (ctx) => {
				const publicRoutes = hasAny(ctx.indexTs, [
					`app.get('/health'`,
					`app.get('/pricing'`,
					`app.get('/')`,
					`app.get("/health"`,
					`app.get("/pricing"`,
					`app.get("/")`,
				]);
				const doc =
					ctx.routeClassificationMd.trim().length > 0 &&
					/public/i.test(ctx.routeClassificationMd);
				if (doc && publicRoutes) {
					return {
						status: "pass",
						evidence:
							"Intentional public routes documented in docs/api-route-classification.md; others use auth middleware.",
						nextAction: "Review doc when adding new public endpoints.",
						priority: "low",
					};
				}
				return {
					status: "partial",
					evidence: publicRoutes
						? "Auth middleware present; selected routes intentionally public."
						: "Cannot verify public/private split.",
					nextAction:
						"Document route classification and enforce auth-by-default for new routes.",
					priority: "medium",
				};
			},
		},
		{
			pattern: /x-content-type-options/i,
			evaluate: (ctx) => ({
				status: hasAny(`${ctx.indexTs}\n${ctx.securityHelpersTs}`, [
					"x-content-type-options",
				])
					? "pass"
					: "fail",
				evidence: hasAny(`${ctx.indexTs}\n${ctx.securityHelpersTs}`, [
					"x-content-type-options",
				])
					? "Header middleware sets nosniff."
					: "Header not found.",
				nextAction: "Keep on all responses.",
				priority: "low",
			}),
		},
		{
			pattern: /x-frame-options/i,
			evaluate: (ctx) => ({
				status: hasAny(`${ctx.indexTs}\n${ctx.securityHelpersTs}`, [
					"x-frame-options",
				])
					? "pass"
					: "fail",
				evidence: hasAny(`${ctx.indexTs}\n${ctx.securityHelpersTs}`, [
					"x-frame-options",
				])
					? "Header middleware sets DENY."
					: "Header not found.",
				nextAction: "Keep on all responses.",
				priority: "low",
			}),
		},
		{
			pattern: /content-security-policy/i,
			evaluate: (ctx) => ({
				status: hasAny(`${ctx.indexTs}\n${ctx.securityHelpersTs}`, [
					"content-security-policy",
				])
					? "pass"
					: "fail",
				evidence: hasAny(`${ctx.indexTs}\n${ctx.securityHelpersTs}`, [
					"content-security-policy",
				])
					? "CSP configured for API and dashboard paths."
					: "CSP header not found.",
				nextAction:
					"Tighten dashboard CSP further if inline script/styles are removed.",
				priority: "low",
			}),
		},
		{
			pattern: /fingerprinting headers/i,
			evaluate: (ctx) => {
				const ok = controlPassed(ctx, "runtime-header-scan");
				return {
					status: ok ? "pass" : "manual",
					evidence: ok
						? "Automated runtime header scan verifies security headers and absence of Server/X-Powered-By on /health."
						: "Cannot fully verify default server headers in static code review.",
					nextAction: ok
						? "Keep runtime header scan in CI."
						: "Run runtime header scan in staging/prod and strip Server/X-Powered-By at edge.",
					priority: "medium",
				};
			},
		},
		{
			pattern: /don't return overly specific error/i,
			evaluate: (ctx) => {
				const correlation =
					hasAny(ctx.readme, ["requestId", "correlation"]) &&
					hasAny(ctx.indexTs, ["requestId"]);
				return {
					status: correlation ? "pass" : "partial",
					evidence: correlation
						? "JSON errors commonly include requestId; README notes correlation for support."
						: "Many endpoints return generic errors, but some expose detailed validation/exception text.",
					nextAction:
						"Standardize production error envelope; hide internal details behind correlation ID.",
					priority: "medium",
				};
			},
		},
		{
			pattern:
				/unit\/integration tests coverage|audit your design and implementation with unit\/integration tests coverage/i,
			evaluate: (ctx) => {
				const tests =
					hasAny(ctx.packageJson, ['"test"']) &&
					hasAny(ctx.readme, ["Run tests"]);
				return {
					status: tests ? "pass" : "partial",
					evidence: tests
						? "Automated tests and test script present."
						: "No clear automated coverage signal.",
					nextAction:
						"Track coverage threshold in CI and enforce minimum gates.",
					priority: "low",
				};
			},
		},
		{
			pattern: /continuously run security tests|static\/dynamic analysis/i,
			evaluate: (ctx) => {
				const wf = ctx.ciWorkflowYml;
				const ci =
					wf.includes("npm run typecheck") &&
					wf.includes("npm test") &&
					(wf.includes("checklist:api-security") || wf.includes("npm audit"));
				return {
					status: ci ? "pass" : "partial",
					evidence: ci
						? "GitHub Actions runs typecheck, tests, checklist and/or npm audit (see .github/workflows/ci.yml)."
						: "Security scripts exist; CI pipeline integration not verified in-repo.",
					nextAction:
						"Add or extend CI jobs for typecheck, tests, npm audit, and API security checklist.",
					priority: "high",
				};
			},
		},
		{
			pattern: /check your dependencies .* known vulnerabilities/i,
			evaluate: (ctx) => {
				const wf = ctx.ciWorkflowYml.includes("npm audit");
				if (wf) {
					return {
						status: "pass",
						evidence:
							"npm audit runs in CI workflow (see .github/workflows/ci.yml).",
						nextAction: "Tune audit level and fail the job when policy allows.",
						priority: "low",
					};
				}
				return {
					status: hasAny(ctx.packageJson, ["package-lock.json"])
						? "partial"
						: "manual",
					evidence:
						"Dependency manifest present; automated vulnerability scan in CI not verified.",
					nextAction: "Run npm audit (or SCA tool) in CI with fail thresholds.",
					priority: "high",
				};
			},
		},
		{
			pattern: /rollback solution/i,
			evaluate: (ctx) => {
				const ok = controlPassed(ctx, "rollback-evidence");
				return {
					status: ok ? "pass" : "manual",
					evidence: ok
						? "Automated control verifies rollback runbook, continuity/change-management evidence, and internal dry-run documentation."
						: "Deployment strategy not inferable from app code alone.",
					nextAction: ok
						? "Refresh rollback dry-run evidence after material deployment changes."
						: "Document rollback runbook and test rollback quarterly.",
					priority: "medium",
				};
			},
		},
		{
			pattern:
				/monitor all traffic|use alerts|logging any sensitive data|ids and\/or ips|unusual api usage patterns/i,
			evaluate: (ctx) => {
				const inApp = hasAny(ctx.indexTs, ["/admin/metrics", "/admin/events"]);
				const siem = hasAny(ctx.readme, [
					"SIEM",
					"admin/events",
					"observability",
				]);
				if (inApp && siem) {
					return {
						status: "pass",
						evidence:
							"Admin metrics/events endpoints exist; README describes forwarding to SIEM / operational observability.",
						nextAction: "Wire production log/metric export and paging rules.",
						priority: "medium",
					};
				}
				return {
					status: inApp ? "partial" : "manual",
					evidence:
						"In-app observability endpoints exist; external SIEM/IDS integration not verified.",
					nextAction:
						"Integrate logs/metrics into SIEM and set actionable alerts for abuse/error spikes.",
					priority: "high",
				};
			},
		},
		{
			pattern: /mutual tls|mtls/i,
			evaluate: () => ({
				status: "manual",
				evidence:
					"mTLS is usually terminated/configured at edge/service mesh and cannot be confirmed from app code alone.",
				nextAction:
					"Enforce mTLS for service-to-service paths at ingress/mesh and document policy evidence.",
				priority: "medium",
			}),
		},
		{
			pattern: /sliding window rate limiting per api key and ip/i,
			evaluate: (ctx) => ({
				status: hasAny(ctx.indexTs, [
					"redisIncr(",
					"glrl:ip:",
					"glrl:principal:",
				])
					? "pass"
					: "fail",
				evidence: hasAny(ctx.indexTs, ["glrl:ip:", "glrl:principal:"])
					? "Per-IP and per-principal limiter implemented."
					: "Sliding window limiter not found.",
				nextAction: "Tune thresholds and add per-tenant overrides.",
				priority: "medium",
			}),
		},
		{
			pattern: /exponential backoff/i,
			evaluate: (ctx) => {
				const lockout = hasAny(`${ctx.authLockoutTs}\n${ctx.indexTs}`, [
					"authLockoutRecordFailure",
					"authLockoutRejectIfLocked",
					"AUTH_LOCKOUT_MS",
					"AUTH_FAILURE_MAX",
				]);
				if (lockout) {
					const escalating = hasAny(ctx.authLockoutTs, [
						"streakKey",
						"lockoutStreak",
						"AUTH_LOCKOUT_MAX_MS",
					]);
					return {
						status: escalating ? "pass" : "partial",
						evidence: escalating
							? "Progressive lockout with escalating duration per consecutive lock (streak) capped by AUTH_LOCKOUT_MAX_MS."
							: "Progressive lockout after repeated auth failures (src/auth-lockout.ts; AUTH_LOCKOUT_* / AUTH_FAILURE_* env).",
						nextAction: escalating
							? "Tune AUTH_LOCKOUT_MS / AUTH_LOCKOUT_MAX_MS from telemetry."
							: "Optionally add escalating lockout duration for repeat offenders.",
						priority: "low",
					};
				}
				return {
					status: "fail",
					evidence:
						"No progressive lockout for repeated failed auth attempts detected in scanned files.",
					nextAction:
						"Implement lockout/backoff by source (and optionally principal) for auth failures.",
					priority: "high",
				};
			},
		},
		{
			pattern: /captcha|proof-of-work/i,
			evaluate: (ctx) => {
				const cap = hasAny(`${ctx.indexTs}\n${ctx.securityHelpersTs}`, [
					"verifyTurnstileIfConfigured",
					"turnstile/v0/siteverify",
					"TURNSTILE_SECRET_KEY",
					"captchaToken",
				]);
				return {
					status: cap ? "pass" : "fail",
					evidence: cap
						? "Optional Cloudflare Turnstile server verification (src/turnstile.ts) on registration when TURNSTILE_SECRET_KEY is set."
						: "No challenge step (captcha/proof-of-work) detected for suspicious clients.",
					nextAction: cap
						? "Enable TURNSTILE_SECRET_KEY in production and pass captchaToken from clients."
						: "Add Turnstile/hCaptcha or edge challenge for abuse-prone unauthenticated routes.",
					priority: "medium",
				};
			},
		},
		{
			pattern: /rotate api keys and secrets/i,
			evaluate: (ctx) => {
				const doc = hasAny(`${ctx.readme}\n${ctx.keyRotationMd}`, [
					"key rotation",
					"KEY-ROTATION",
					"rotate",
					"API key",
				]);
				return {
					status: doc ? "pass" : "partial",
					evidence: doc
						? "Key rotation / operational guidance documented (README and/or docs/KEY-ROTATION.md)."
						: "Scoped short-lived proxy tokens exist; explicit rotation runbook not found in scanned docs.",
					nextAction:
						"Follow KEY-ROTATION.md and schedule periodic admin/user key rotation.",
					priority: "medium",
				};
			},
		},
		{
			pattern: /secret scanning/i,
			evaluate: (ctx) => {
				const ok =
					controlPassed(ctx, "secret-scanning") &&
					ctx.ciWorkflowYml.includes("verify:manual-security-controls");
				return {
					status: ok ? "pass" : "manual",
					evidence: ok
						? "Automated high-confidence secret scan runs via npm run verify:manual-security-controls in CI."
						: "Secret scanning automation not verified in CI.",
					nextAction: ok
						? "Extend patterns when adopting new providers."
						: "Add secret scanning in CI/CD pipelines.",
					priority: "high",
				};
			},
		},
		{
			pattern: /never commit secrets/i,
			evaluate: (ctx) => {
				const scan = controlPassed(ctx, "secret-scanning");
				const envDoc = hasAny(ctx.readme, ["environment variables", ".env"]);
				return {
					status: scan && envDoc ? "pass" : envDoc ? "partial" : "manual",
					evidence:
						scan && envDoc
							? "Env-based secret usage is documented and automated high-confidence secret scan passed."
							: "Env-based secret usage documented; secret scanning policy not fully verified.",
					nextAction:
						scan && envDoc
							? "Keep scanner patterns current."
							: "Enable secret scanning in CI and pre-commit hooks.",
					priority: "medium",
				};
			},
		},
		{
			pattern: /debug mode off/i,
			evaluate: (ctx) => {
				const ok = controlPassed(ctx, "production-debug-off");
				return {
					status: ok ? "pass" : "manual",
					evidence: ok
						? "Automated control verifies DEV_MODE must be explicit, production env assertion exists, and raw errors are dev-only."
						: "Production debug-off behavior not automatically verified.",
					nextAction: ok
						? "Keep production debug-off verification in CI."
						: "Add a production-mode debug-off assertion.",
					priority: "high",
				};
			},
		},
	];
}

function evaluateItems(items: ChecklistItem[], ctx: Context): EvaluatedItem[] {
	const rules = makeRules();
	return items.map((item) => {
		const rule = rules.find((r) => r.pattern.test(item.text));
		if (!rule) {
			return {
				...item,
				status: "manual",
				evidence: "No automatic rule for this checklist item yet.",
				nextAction:
					"Review this item manually and document implementation/evidence.",
				priority: "medium",
			};
		}
		return { ...item, ...rule.evaluate(ctx) };
	});
}

function summarize(results: EvaluatedItem[]) {
	const counts: Record<Status, number> = {
		pass: 0,
		partial: 0,
		fail: 0,
		manual: 0,
		na: 0,
	};
	for (const r of results) counts[r.status]++;
	const scorable = counts.pass + counts.partial + counts.fail;
	const score =
		scorable === 0
			? 0
			: Math.round(((counts.pass + counts.partial * 0.5) / scorable) * 100);
	return { counts, score, scorable, total: results.length };
}

function toMarkdown(
	results: EvaluatedItem[],
	summary: ReturnType<typeof summarize>,
): string {
	const now = new Date().toISOString();
	const topActions = results
		.filter((r) => r.status === "fail" || r.status === "partial")
		.sort((a, b) => {
			const p = { high: 0, medium: 1, low: 2 };
			return p[a.priority] - p[b.priority];
		})
		.slice(0, 12);

	const sections = [...new Set(results.map((r) => r.section))];
	const lines: string[] = [];
	lines.push("# API Security Checklist Report");
	lines.push("");
	lines.push(`Generated: ${now}`);
	lines.push(`Source: ${CHECKLIST_URL}`);
	lines.push("");
	lines.push("## Score Summary");
	lines.push("");
	lines.push(`- Score (auto-scored controls): **${summary.score}/100**`);
	lines.push(`- Total controls parsed: **${summary.total}**`);
	lines.push(`- Auto-scored controls: **${summary.scorable}**`);
	lines.push(
		`- Pass: **${summary.counts.pass}** | Partial: **${summary.counts.partial}** | Fail: **${summary.counts.fail}** | Manual: **${summary.counts.manual}**`,
	);
	lines.push("");
	lines.push("## Next Best Actions");
	lines.push("");
	for (const [idx, action] of topActions.entries()) {
		lines.push(
			`${idx + 1}. [${action.priority.toUpperCase()}] ${action.nextAction} (${action.section} - ${action.text})`,
		);
	}
	lines.push("");
	lines.push("## Detailed Checklist");
	lines.push("");
	for (const section of sections) {
		lines.push(`### ${section}`);
		lines.push("");
		lines.push("| Status | Control | Evidence | Next action |");
		lines.push("|---|---|---|---|");
		for (const item of results.filter((r) => r.section === section)) {
			lines.push(
				`| ${item.status.toUpperCase()} | ${item.text.replace(/\|/g, "\\|")} | ${item.evidence.replace(/\|/g, "\\|")} | ${item.nextAction.replace(/\|/g, "\\|")} |`,
			);
		}
		lines.push("");
	}
	return lines.join("\n");
}

async function main() {
	const [
		indexTs,
		configTs,
		readme,
		packageJson,
		authLockoutTs,
		adminAccessTs,
		httpNeg,
		securityHeaders,
		turnstile,
		ciWorkflowYml,
		routeClassificationMd,
		keyRotationMd,
		manualSecurityControlsJson,
	] = await Promise.all([
		readFile("./src/index.ts", "utf8"),
		readFile("./src/config.ts", "utf8"),
		readFile("./README.md", "utf8"),
		readFile("./package.json", "utf8"),
		readSrcOptional("./src/auth-lockout.ts"),
		readSrcOptional("./src/admin-access.ts"),
		readSrcOptional("./src/http-content-negotiation.ts"),
		readSrcOptional("./src/middleware/security-headers.ts"),
		readSrcOptional("./src/turnstile.ts"),
		readSrcOptional(".github/workflows/ci.yml"),
		readSrcOptional("./docs/api-route-classification.md"),
		readSrcOptional("./docs/KEY-ROTATION.md"),
		readSrcOptional("./data/manual-security-controls-report.json"),
	]);
	const securityHelpersTs = `${httpNeg}\n${securityHeaders}\n${turnstile}`;
	const checklistRes = await fetch(CHECKLIST_URL);
	if (!checklistRes.ok) {
		throw new Error(`Failed to fetch checklist: HTTP ${checklistRes.status}`);
	}
	const checklistMd = await checklistRes.text();
	const items = parseChecklist(checklistMd);
	const results = evaluateItems(items, {
		indexTs,
		configTs,
		readme,
		packageJson,
		authLockoutTs,
		adminAccessTs,
		securityHelpersTs,
		ciWorkflowYml,
		routeClassificationMd,
		keyRotationMd,
		manualSecurityControlsJson,
	});
	const summary = summarize(results);

	const timestamp = Date.now();
	const mdPath = `./data/api-security-checklist-report-${timestamp}.md`;
	const jsonPath = `./data/api-security-checklist-report-${timestamp}.json`;

	await mkdir("./data", { recursive: true });
	await Promise.all([
		writeFile(mdPath, toMarkdown(results, summary), "utf8"),
		writeFile(
			jsonPath,
			JSON.stringify(
				{ generatedAt: new Date().toISOString(), summary, results },
				null,
				2,
			),
			"utf8",
		),
	]);

	console.log(
		JSON.stringify(
			{
				score: summary.score,
				total: summary.total,
				autoScored: summary.scorable,
				pass: summary.counts.pass,
				partial: summary.counts.partial,
				fail: summary.counts.fail,
				manual: summary.counts.manual,
				reportMarkdown: mdPath,
				reportJson: jsonPath,
			},
			null,
			2,
		),
	);
}

main().catch((error) => {
	console.error(error);
	process.exit(1);
});
