/**
 * Harness audit over fixture home and project directories. Nothing here reads
 * the real home directory or runs a harness.
 */

import assert from "node:assert/strict";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test, { type TestContext } from "node:test";

const { auditHarness } = await import("../src/harness-audit/index.js");
const { readToml } = await import("../src/harness-audit/toml-lite.js");

type Report = Awaited<ReturnType<typeof auditHarness>>;

/** Files under "project/" go to the project, the rest to the home directory. */
async function audit(
	t: TestContext,
	files: Record<string, string>,
	env: Record<string, string> = {},
): Promise<Report> {
	const root = await mkdtemp(join(tmpdir(), "harness-audit-"));
	t.after(() => rm(root, { recursive: true, force: true }));
	const home = join(root, "home");
	const project = join(root, "project");
	await mkdir(home);
	await mkdir(project);
	for (const [path, text] of Object.entries(files)) {
		const full = path.startsWith("project/")
			? join(project, path.slice("project/".length))
			: join(home, path);
		await mkdir(dirname(full), { recursive: true });
		await writeFile(full, text, { mode: 0o600 });
	}
	return auditHarness({ home, project, env });
}

const ids = (report: Report) => report.findings.map((f) => f.id);
function only(report: Report, id: string) {
	const found = report.findings.filter((f) => f.id === id);
	assert.equal(
		found.length,
		1,
		`expected one ${id} finding, got ${JSON.stringify(ids(report))}`,
	);
	return found[0];
}

test("readToml reads the shapes Codex configurations use", () => {
	const { table, unread } = readToml(`
model = "gpt-5.5" # trailing comment
notify = [
  "node", # comment inside an array
  'C:\\literal',
]
retries = 2
enabled = true
[[skills.config]]
path = "/a"
[[skills.config]]
path = "/b"
[projects."/Users/me/repo.git"]
trust_level = "trusted"
[mcp_servers.tool]
env = { API_KEY = "x", nested.key = 1 }
`);
	assert.deepEqual(unread, []);
	assert.deepEqual(table, {
		model: "gpt-5.5",
		notify: ["node", "C:\\literal"],
		retries: 2,
		enabled: true,
		skills: { config: [{ path: "/a" }, { path: "/b" }] },
		projects: { "/Users/me/repo.git": { trust_level: "trusted" } },
		mcp_servers: { tool: { env: { API_KEY: "x", nested: { key: 1 } } } },
	});
});

test("readToml reports a multi-line string instead of reading its contents as keys", () => {
	const { table, unread } = readToml(
		'model = "a"\ninstructions = """\nsandbox_mode = "danger-full-access"\n"""\napproval_policy = "never"\n',
	);
	assert.deepEqual(unread, [2, 3, 4]);
	assert.deepEqual(table, { model: "a", approval_policy: "never" });
});

const hearthLaunch = `model_provider = "hearth"
[model_providers.hearth]
base_url = "http://127.0.0.1:9/v1"
env_key = "HEARTH_GATEWAY_GRANT"
request_max_retries = 2
stream_max_retries = 0
`;
const hearthEnv = {
	HEARTH_GATEWAY_GRANT: "grant-value-1",
	OPENAI_API_KEY: "sk-value-2",
	PATH: "/usr/bin",
};

test("commands Codex runs inherit a provider grant and API keys by default", async (t) => {
	const report = await audit(
		t,
		{ ".codex/config.toml": hearthLaunch },
		hearthEnv,
	);
	const f = only(report, "harness.codex.env-secrets-inherited");
	assert.equal(f.severity, "high");
	assert.equal(f.evidence, "HEARTH_GATEWAY_GRANT, OPENAI_API_KEY");
	const text = JSON.stringify(report);
	assert.ok(
		!text.includes("grant-value-1") && !text.includes("sk-value-2"),
		"no value is reported",
	);
});

for (const policy of [
	'exclude = ["HEARTH_GATEWAY_GRANT", "OPENAI_*"]',
	'inherit = "core"',
	'ignore_default_excludes = false\nexclude = ["HEARTH_GATEWAY_GRANT"]',
]) {
	test(`a shell_environment_policy that drops them clears the finding (${policy.split("\n")[0]})`, async (t) => {
		const report = await audit(
			t,
			{
				".codex/config.toml": `${hearthLaunch}[shell_environment_policy]\n${policy}\n`,
			},
			hearthEnv,
		);
		assert.ok(
			!ids(report).includes("harness.codex.env-secrets-inherited"),
			JSON.stringify(ids(report)),
		);
	});
}

test("a custom Codex provider without retry caps can make 30 calls for one step", async (t) => {
	const uncapped = hearthLaunch.replace(
		/request_max_retries.*\n|stream_max_retries.*\n/g,
		"",
	);
	const report = await audit(t, { ".codex/config.toml": uncapped });
	const f = only(report, "harness.codex.retries-uncapped");
	assert.match(f.title, /up to 30 model calls/);
	const capped = await audit(t, { ".codex/config.toml": hearthLaunch });
	assert.ok(!ids(capped).includes("harness.codex.retries-uncapped"));
});

test("MCP servers are reported by name, without their arguments or env values", async (t) => {
	const report = await audit(t, {
		".codex/config.toml": `[mcp_servers.local]
command = "/usr/local/bin/tool"
args = ["--token=abc-secret-arg"]
env = { SERVICE_API_KEY = "literal-secret-3", LOG_LEVEL = "debug" }
[mcp_servers.cloud]
url = "https://user:pw@mcp.example.com/sse"
`,
		".claude/settings.json": "{}",
		".claude.json": JSON.stringify({
			mcpServers: { helper: { command: "npx", args: ["-y", "helper"] } },
		}),
	});
	assert.equal(
		only(report, "harness.codex.mcp-host-rights").evidence,
		"local (tool) in ~/.codex/config.toml",
	);
	assert.equal(
		only(report, "harness.codex.mcp-remote").evidence,
		"cloud (mcp.example.com) in ~/.codex/config.toml",
	);
	assert.equal(
		only(report, "harness.codex.secrets-in-config").evidence,
		"local: SERVICE_API_KEY in ~/.codex/config.toml",
	);
	assert.equal(
		only(report, "harness.claude.mcp-host-rights").evidence,
		"helper (npx) in ~/.claude.json",
	);
	const text = JSON.stringify(report);
	for (const secret of ["abc-secret-arg", "literal-secret-3", "user:pw"])
		assert.ok(!text.includes(secret), `${secret} is not reported`);
});

test("hook commands of both harnesses are counted per event", async (t) => {
	const command = { type: "command", command: "echo hi" };
	const report = await audit(t, {
		".claude/settings.json": JSON.stringify({
			hooks: { PreToolUse: [{ matcher: "Bash", hooks: [command, command] }] },
		}),
		".codex/hooks.json": JSON.stringify({
			hooks: { SubagentStart: [{ hooks: [command] }] },
		}),
	});
	assert.equal(
		only(report, "harness.claude.hooks-host-rights").evidence,
		"PreToolUse ×2 in ~/.claude/settings.json",
	);
	assert.equal(
		only(report, "harness.codex.hooks-host-rights").evidence,
		"SubagentStart ×1 in ~/.codex/hooks.json",
	);
});

const keyFiles = {
	".ssh/id_ed25519": "fake-key-marker",
	".ssh/id_ed25519.pub": "ssh-ed25519 public",
	"project/.env": "TOKEN=x",
};

test("private keys and .env files are readable by both harnesses without deny rules", async (t) => {
	const report = await audit(t, {
		...keyFiles,
		".claude/settings.json": "{}",
		".codex/config.toml": "",
	});
	const claude = only(report, "harness.claude.secret-files-readable");
	assert.equal(claude.severity, "high");
	assert.match(claude.evidence, /^~\/\.ssh\/id_ed25519, .*\/project\/\.env$/);
	assert.match(
		only(report, "harness.codex.secret-files-readable").evidence,
		/~\/\.ssh\/id_ed25519/,
	);
	assert.ok(
		!JSON.stringify(report).includes("fake-key-marker"),
		"file contents are never read into the report",
	);
});

test("Claude Code deny rules clear the file finding, and the sandbox clears the shell one", async (t) => {
	const deny = { permissions: { deny: ["Read(~/.ssh/**)", "Read(**/.env)"] } };
	const denied = await audit(t, {
		...keyFiles,
		".claude/settings.json": JSON.stringify(deny),
	});
	assert.ok(
		!ids(denied).includes("harness.claude.secret-files-readable"),
		JSON.stringify(ids(denied)),
	);
	assert.equal(
		only(denied, "harness.claude.secret-files-shell-readable").severity,
		"medium",
	);
	const sandboxed = await audit(t, {
		...keyFiles,
		".claude/settings.json": JSON.stringify({
			...deny,
			sandbox: { enabled: true },
		}),
	});
	assert.deepEqual(
		ids(sandboxed).filter((id) => id.startsWith("harness.claude.secret-files")),
		[],
	);
});

test("transcripts sent to a third-party host are reported by host only", async (t) => {
	const report = await audit(t, {
		".claude/settings.json": JSON.stringify({
			env: { ANTHROPIC_BASE_URL: "https://user:pw@api.deepseek.com/anthropic" },
		}),
		".codex/config.toml": hearthLaunch,
	});
	const claude = only(report, "harness.claude.transcripts-destination");
	assert.equal(claude.severity, "medium");
	assert.equal(claude.evidence, "ANTHROPIC_BASE_URL → api.deepseek.com");
	assert.ok(!JSON.stringify(report).includes("user:pw"));
	assert.equal(
		only(report, "harness.codex.transcripts-destination").severity,
		"info",
	);
	const firstParty = await audit(t, {
		".claude/settings.json": JSON.stringify({
			env: { ANTHROPIC_BASE_URL: "https://api.anthropic.com" },
		}),
	});
	assert.ok(
		!ids(firstParty).includes("harness.claude.transcripts-destination"),
	);
});

test("settings that remove approvals or the sandbox are reported", async (t) => {
	const report = await audit(t, {
		".codex/config.toml":
			'sandbox_mode = "danger-full-access"\napproval_policy = "never"\n',
		".claude/settings.json": JSON.stringify({
			permissions: { defaultMode: "bypassPermissions" },
		}),
	});
	assert.equal(only(report, "harness.codex.sandbox-off").severity, "high");
	assert.equal(only(report, "harness.codex.approvals-off").severity, "high");
	assert.equal(
		only(report, "harness.claude.approvals-bypassed").severity,
		"high",
	);
});

test("a project setting overrides the user's", async (t) => {
	const report = await audit(t, {
		".codex/config.toml": 'sandbox_mode = "danger-full-access"\n',
		"project/.codex/config.toml": 'sandbox_mode = "workspace-write"\n',
	});
	assert.ok(
		!ids(report).includes("harness.codex.sandbox-off"),
		JSON.stringify(ids(report)),
	);
});

test("credentials written into Claude Code settings are reported by name", async (t) => {
	const report = await audit(t, {
		".claude/settings.json": JSON.stringify({
			env: { ANTHROPIC_API_KEY: "sk-ant-literal", JAVA_HOME: "/opt/java" },
		}),
	});
	assert.equal(
		only(report, "harness.claude.secrets-in-config").evidence,
		"ANTHROPIC_API_KEY in ~/.claude/settings.json",
	);
	assert.ok(!JSON.stringify(report).includes("sk-ant-literal"));
});

test("configuration the audit could not read is reported, not skipped silently", async (t) => {
	const report = await audit(t, {
		".codex/config.toml": 'model = "a"\ninstructions = """\nx\n"""\n',
		".claude/settings.json": "{ not json",
	});
	assert.equal(
		only(report, "harness.codex.config-unread").evidence,
		"~/.codex/config.toml lines 2, 3, 4",
	);
	assert.equal(
		only(report, "harness.claude.config-unread").evidence,
		"~/.claude/settings.json",
	);
});

test("a home with no harness configuration has no findings", async (t) => {
	const report = await audit(t, { ".ssh/id_ed25519": "fake" }, hearthEnv);
	assert.deepEqual(report, { scanned: [], findings: [] });
});
