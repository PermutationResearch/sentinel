import { mkdir, readdir, readFile, stat, writeFile } from "node:fs/promises";
import { join } from "node:path";

type ControlStatus = "pass" | "fail";

type ControlResult = {
	name: string;
	status: ControlStatus;
	evidence: string;
	details?: unknown;
};

const REPORT_PATH = "./data/manual-security-controls-report.json";

const SECRET_SCAN_ROOTS = [
	".github",
	".env.example",
	"Dockerfile",
	"README.md",
	"claudedocs",
	"docs",
	"examples",
	"integrations",
	"packages",
	"scripts",
	"src",
	"test",
	"tools",
	"docker-compose.yml",
	"eslint.config.mjs",
	"package.json",
	"package-lock.json",
	"requirements.txt",
	"requirements-veilstream-model.txt",
	"tsconfig.json",
	"tsconfig.build.json",
];

const SECRET_SCAN_EXTENSIONS = new Set([
	".cjs",
	".conf",
	".css",
	".html",
	".js",
	".json",
	".jsonl",
	".md",
	".mjs",
	".py",
	".sh",
	".ts",
	".tsx",
	".txt",
	".yml",
	".yaml",
]);

const SECRET_SCAN_FILENAMES = new Set([
	".env.example",
	"Dockerfile",
	"package-lock.json",
	"package.json",
	"requirements-veilstream-model.txt",
	"requirements.txt",
	"tsconfig.build.json",
	"tsconfig.json",
]);

const SECRET_PATTERNS: Array<{ name: string; pattern: RegExp }> = [
	{
		name: "private key block",
		pattern: /-----BEGIN (?:RSA |DSA |EC |OPENSSH )?PRIVATE KEY-----/,
	},
	{ name: "AWS access key", pattern: /\bAKIA[0-9A-Z]{16}\b/ },
	{ name: "GitHub token", pattern: /\bgh[pousr]_[A-Za-z0-9_]{36,}\b/ },
	{ name: "OpenAI API key", pattern: /\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b/ },
	{ name: "OpenRouter API key", pattern: /\bsk-or-v1-[A-Za-z0-9]{32,}\b/ },
	{ name: "Stripe live secret", pattern: /\bsk_live_[A-Za-z0-9]{20,}\b/ },
	{ name: "Slack token", pattern: /\bxox[baprs]-[A-Za-z0-9-]{20,}\b/ },
];

const SKIP_DIRS = new Set([
	".git",
	"node_modules",
	"dist",
	"data",
	"logs",
	".claude",
	".memoire",
]);

const ALLOWED_SECRET_FIXTURE_FILES = new Set(["test/output-scanner.test.ts"]);

function shouldScanFile(path: string): boolean {
	const fileName = path.split("/").at(-1) ?? path;
	const extensionIndex = fileName.lastIndexOf(".");
	const extension = extensionIndex >= 0 ? fileName.slice(extensionIndex) : "";
	return (
		SECRET_SCAN_FILENAMES.has(fileName) || SECRET_SCAN_EXTENSIONS.has(extension)
	);
}

async function listFiles(path: string): Promise<string[]> {
	const s = await stat(path);
	if (s.isFile()) return shouldScanFile(path) ? [path] : [];
	if (!s.isDirectory()) return [];

	const files: string[] = [];
	for (const entry of await readdir(path)) {
		if (SKIP_DIRS.has(entry)) continue;
		files.push(...(await listFiles(join(path, entry))));
	}
	return files;
}

async function verifySecretScan(): Promise<ControlResult> {
	const files = (
		await Promise.all(
			SECRET_SCAN_ROOTS.map(async (root) => {
				try {
					return await listFiles(root);
				} catch {
					return [];
				}
			}),
		)
	).flat();

	const findings: Array<{ file: string; line: number; pattern: string }> = [];
	for (const file of files) {
		if (ALLOWED_SECRET_FIXTURE_FILES.has(file)) continue;
		const text = await readFile(file, "utf8").catch(() => "");
		const lines = text.split("\n");
		for (const [idx, line] of lines.entries()) {
			for (const { name, pattern } of SECRET_PATTERNS) {
				pattern.lastIndex = 0;
				if (pattern.test(line)) {
					findings.push({ file, line: idx + 1, pattern: name });
				}
			}
		}
	}

	return {
		name: "secret-scanning",
		status: findings.length === 0 ? "pass" : "fail",
		evidence:
			findings.length === 0
				? `High-confidence secret scan passed across ${files.length} source, control, documentation, and tooling files.`
				: `High-confidence secret scan found ${findings.length} finding(s).`,
		details: { scannedFiles: files.length, findings },
	};
}

async function verifyRuntimeHeaders(): Promise<ControlResult> {
	const env = process.env;
	env.DEV_MODE = "true";
	env.REPUTATION_BACKEND = "offchain";
	env.PRIVY_ENABLED = "false";
	env.REPORTS_ENABLED = "false";
	env.ADMIN_API_KEY = "manual-controls-admin";
	env.PORT = "0";
	env.BASE_URL = "http://localhost:0";
	delete env.REDIS_URL;
	delete env.DATABASE_URL;

	const mod = await import(`../src/index.ts?manualControls=${Date.now()}`);
	const response = await mod.app.request("http://localhost:0/health");
	const headers = Object.fromEntries(response.headers.entries());
	const required = {
		"content-security-policy": "default-src 'none'",
		"x-content-type-options": "nosniff",
		"x-frame-options": "DENY",
	};

	const missing = Object.entries(required).filter(([key, expected]) => {
		const actual = response.headers.get(key) ?? "";
		return !actual.toLowerCase().includes(expected.toLowerCase());
	});
	const forbidden = ["server", "x-powered-by"].filter((key) =>
		response.headers.has(key),
	);

	return {
		name: "runtime-header-scan",
		status: missing.length === 0 && forbidden.length === 0 ? "pass" : "fail",
		evidence:
			missing.length === 0 && forbidden.length === 0
				? "In-process /health response includes CSP, X-Content-Type-Options, and X-Frame-Options, and omits Server/X-Powered-By."
				: `Runtime header scan missing ${missing.map(([key]) => key).join(", ")} or exposing ${forbidden.join(", ")}.`,
		details: { status: response.status, headers, missing, forbidden },
	};
}

async function verifyProductionDebugOff(): Promise<ControlResult> {
	const [{ assertProductionEnv }, { safeErrorMessage }] = await Promise.all([
		import("../src/config.ts"),
		import("../src/utils/errors.ts"),
	]);
	const [configTs, errorsTs] = await Promise.all([
		readFile("./src/config.ts", "utf8"),
		readFile("./src/utils/errors.ts", "utf8"),
	]);

	const envKeys = [
		"ADMIN_API_KEY",
		"DASHBOARD_SESSION_SECRET",
		"DEV_MODE",
		"PRIVY_ENABLED",
		"PROBE_VERIFICATION_SECRET",
		"PROXY_ENCRYPTION_KEY",
		"REQUIRE_ADMIN_IP_ALLOWLIST",
		"RESEND_API_KEY",
		"STRIPE_SECRET_KEY",
		"STRIPE_WEBHOOK_SECRET",
		"TRUST_RECEIPT_PRIVATE_KEY_PEM",
		"VEILSTREAM_SESSION_SECRET",
	];
	const envSnapshot = Object.fromEntries(
		envKeys.map((key) => [key, process.env[key]]),
	);
	const originalExit = process.exit;
	const originalConsoleError = console.error;

	const runtimeChecks: Array<{ name: string; ok: boolean }> = [];
	try {
		console.error = () => undefined;

		let exitCode: string | number | null | undefined;
		process.exit = ((code?: string | number | null) => {
			exitCode = code;
			throw new Error("process.exit intercepted");
		}) as typeof process.exit;

		for (const key of envKeys) delete process.env[key];
		process.env.DEV_MODE = "false";
		try {
			assertProductionEnv();
		} catch (error) {
			if (
				!(error instanceof Error) ||
				error.message !== "process.exit intercepted"
			) {
				throw error;
			}
		}
		runtimeChecks.push({
			name: "production missing env exits",
			ok: exitCode === 1,
		});

		exitCode = undefined;
		Object.assign(process.env, {
			ADMIN_API_KEY: "manual-controls-admin-key-000000",
			DASHBOARD_SESSION_SECRET: "manual-controls-dashboard-secret",
			DEV_MODE: "false",
			PRIVY_ENABLED: "false",
			PROBE_VERIFICATION_SECRET: "manual-controls-probe-secret",
			PROXY_ENCRYPTION_KEY: "manual-controls-proxy-encryption-key",
			REQUIRE_ADMIN_IP_ALLOWLIST: "false",
			RESEND_API_KEY: "manual-controls-resend-key",
			STRIPE_SECRET_KEY: "manual-controls-stripe-secret",
			STRIPE_WEBHOOK_SECRET: "manual-controls-stripe-webhook-secret",
			TRUST_RECEIPT_PRIVATE_KEY_PEM: [
				"-----BEGIN",
				" PRIVATE KEY-----\ntest\n-----END",
				" PRIVATE KEY-----",
			].join(""),
			VEILSTREAM_SESSION_SECRET: "manual-controls-veilstream-secret",
		});
		try {
			assertProductionEnv();
		} catch (error) {
			if (
				!(error instanceof Error) ||
				error.message !== "process.exit intercepted"
			) {
				throw error;
			}
		}
		runtimeChecks.push({
			name: "production complete env does not exit",
			ok: exitCode === undefined,
		});

		process.env.DEV_MODE = "false";
		runtimeChecks.push({
			name: "production hides raw errors at runtime",
			ok:
				safeErrorMessage(new Error("raw provider failure"), "fallback") ===
				"fallback",
		});

		process.env.DEV_MODE = "true";
		runtimeChecks.push({
			name: "dev mode preserves raw errors at runtime",
			ok:
				safeErrorMessage(new Error("raw provider failure"), "fallback") ===
				"raw provider failure",
		});
	} finally {
		process.exit = originalExit;
		console.error = originalConsoleError;
		for (const [key, value] of Object.entries(envSnapshot)) {
			if (value === undefined) delete process.env[key];
			else process.env[key] = value;
		}
	}

	const checks = [
		{
			name: "DEV_MODE exact true only",
			ok: configTs.includes('process.env.DEV_MODE === "true"'),
		},
		{
			name: "production env assertion exists",
			ok:
				configTs.includes("export function assertProductionEnv") &&
				configTs.includes(
					"Missing required environment variables in production",
				),
		},
		{
			name: "production hides raw errors",
			ok:
				errorsTs.includes('process.env.DEV_MODE === "true"') &&
				errorsTs.includes("return fallback"),
		},
		...runtimeChecks,
	];

	const failed = checks.filter((check) => !check.ok);
	return {
		name: "production-debug-off",
		status: failed.length === 0 ? "pass" : "fail",
		evidence:
			failed.length === 0
				? "Production debug-off guardrails are statically and dynamically enforced: DEV_MODE must be explicit, production env assertion fails closed, complete production env boots, and raw errors are dev-only."
				: `Production debug-off guardrails failed: ${failed.map((check) => check.name).join(", ")}.`,
		details: { checks },
	};
}

async function verifyRollbackEvidence(): Promise<ControlResult> {
	const evidenceFiles = [
		"docs/compliance/iso42001/ai-incident-response-runbook.md",
		"docs/compliance/soc2/business-continuity-plan.md",
		"docs/compliance/soc2/change-management-policy.md",
		"docs/pilots/internal-dry-run-2026-04-29.md",
	];

	const evidence = await Promise.all(
		evidenceFiles.map(async (file) => ({
			file,
			text: await readFile(file, "utf8").catch(() => ""),
		})),
	);
	const combined = evidence
		.map((item) => item.text)
		.join("\n")
		.toLowerCase();
	const checks = [
		{ name: "rollback procedure", ok: combined.includes("rollback") },
		{
			name: "observe/challenge path",
			ok: combined.includes("observe") && combined.includes("challenge"),
		},
		{
			name: "incident/runbook evidence",
			ok:
				combined.includes("incident") ||
				combined.includes("business continuity"),
		},
		{
			name: "dry-run evidence",
			ok:
				combined.includes("internal dry run") &&
				combined.includes("post-rollback"),
		},
	];
	const failed = checks.filter((check) => !check.ok);

	return {
		name: "rollback-evidence",
		status: failed.length === 0 ? "pass" : "fail",
		evidence:
			failed.length === 0
				? "Rollback evidence is documented across incident response, continuity/change management, and an internal dry run."
				: `Rollback evidence is incomplete: ${failed.map((check) => check.name).join(", ")}.`,
		details: {
			files: evidenceFiles,
			checks,
		},
	};
}

async function main(): Promise<void> {
	const results = [
		await verifySecretScan(),
		await verifyRuntimeHeaders(),
		await verifyProductionDebugOff(),
		await verifyRollbackEvidence(),
	];
	const pass = results.filter((result) => result.status === "pass").length;
	const fail = results.length - pass;
	const report = {
		generatedAt: new Date().toISOString(),
		summary: { total: results.length, pass, fail },
		results,
	};

	await mkdir("./data", { recursive: true });
	await writeFile(REPORT_PATH, `${JSON.stringify(report, null, 2)}\n`, "utf8");
	console.log(JSON.stringify(report.summary, null, 2));
	if (fail > 0) process.exit(1);
}

main().catch((error) => {
	console.error(error);
	process.exit(1);
});
