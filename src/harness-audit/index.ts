/**
 * Local audit of coding-agent harness configuration (Claude Code, Codex).
 *
 * It reads configuration files and the environment the harness would inherit,
 * and reports what an agent's tools could reach: MCP servers and hooks that
 * run as the user, secrets in the environment or in config files, private-key
 * and credential files an agent can read, where transcripts are sent, and
 * settings that remove approvals or sandboxing.
 *
 * It never reads the contents of a secret file and never reports a value:
 * findings name variables, files and hosts only.
 */

import { constants } from "node:fs";
import { access, lstat, readdir, readFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import type { ProbeFinding } from "../probe/passive-prober.js";
import { readToml, type TomlTable, type TomlValue } from "./toml-lite.js";

export type HarnessAuditOptions = {
	/** The home directory whose harness configuration is audited. */
	home: string;
	/** A project directory whose project-level configuration is included. */
	project?: string;
	/** The environment a harness started from here would inherit. */
	env: Record<string, string | undefined>;
};

export type HarnessAuditReport = {
	/** Configuration files that were found and read. */
	scanned: string[];
	findings: ProbeFinding[];
};

type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
type JsonObject = { [key: string]: Json };
type Source<T> = { path: string; value: T };

// Variable names that usually hold a credential. Values are never read.
const SECRET_NAME =
	/(^|_)(API_?KEY|ACCESS_?KEY|SECRET(_?KEY)?|TOKEN|PASSWORD|PASSWD|PRIVATE_?KEY|CREDENTIALS?)($|_)/i;
// Codex's `inherit = "core"` keeps only these (shell_environment_policy).
const CODEX_CORE_ENV = new Set([
	"HOME",
	"LOGNAME",
	"PATH",
	"SHELL",
	"USER",
	"USERNAME",
	"TMPDIR",
	"TEMP",
	"TMP",
]);
const FIRST_PARTY_HOSTS = new Set([
	"api.anthropic.com",
	"api.openai.com",
	"chatgpt.com",
]);
// Codex 0.163.0 defaults (model-provider-info): request and stream retries.
const CODEX_DEFAULT_REQUEST_RETRIES = 4;
const CODEX_DEFAULT_STREAM_RETRIES = 5;

function isObject(value: unknown): value is JsonObject {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function strings(value: unknown): string[] {
	return Array.isArray(value)
		? value.filter((item): item is string => typeof item === "string")
		: [];
}

async function readText(path: string): Promise<string | undefined> {
	try {
		return await readFile(path, "utf8");
	} catch {
		return undefined;
	}
}

async function readable(path: string): Promise<boolean> {
	try {
		if (!(await lstat(path)).isFile()) return false;
		await access(path, constants.R_OK);
		return true;
	} catch {
		return false;
	}
}

async function exists(path: string): Promise<boolean> {
	try {
		await lstat(path);
		return true;
	} catch {
		return false;
	}
}

/** A host from a URL, without credentials, path or query. */
function hostOf(url: string): string | undefined {
	try {
		return new URL(url).hostname.replace(/^\[|\]$/g, "").toLowerCase();
	} catch {
		return undefined;
	}
}

function isLocalHost(host: string): boolean {
	return (
		host === "localhost" ||
		host.endsWith(".localhost") ||
		host === "::1" ||
		/^127\./.test(host) ||
		/^10\./.test(host) ||
		/^192\.168\./.test(host) ||
		/^172\.(1[6-9]|2\d|3[01])\./.test(host)
	);
}

/** Case-insensitive `*`/`?` wildcard match, as Codex matches variable names. */
function wildcard(pattern: string, name: string): boolean {
	const source = pattern
		.replace(/[.+^${}()|[\]\\]/g, "\\$&")
		.replaceAll("*", ".*")
		.replaceAll("?", ".");
	return new RegExp(`^${source}$`, "i").test(name);
}

/** A gitignore-style glob from a Claude Code `Read(...)` rule, unanchored. */
function globSource(glob: string): string {
	let out = "";
	for (let i = 0; i < glob.length; i++) {
		const c = glob[i];
		if (c === "*" && glob[i + 1] === "*") {
			out += ".*";
			i++;
			if (glob[i + 1] === "/") i++;
		} else if (c === "*") out += "[^/]*";
		else if (c === "?") out += "[^/]";
		else out += c.replace(/[.+^${}()|[\]\\]/g, "\\$&");
	}
	return out;
}

/** Whether a Claude Code `Read(...)` deny rule covers an absolute path. */
function readRuleCovers(
	rule: string,
	file: string,
	home: string,
	project?: string,
): boolean {
	const match = /^Read\((.+)\)$/.exec(rule.trim());
	if (!match) return false;
	const glob = match[1];
	const full = (pattern: string) =>
		new RegExp(`^${globSource(pattern)}$`).test(file);
	if (glob.startsWith("~/")) return full(join(home, glob.slice(2)));
	if (glob.startsWith("//")) return full(glob.slice(1));
	// gitignore: "**/x" and a pattern without "/" match at any depth.
	if (glob.startsWith("**/"))
		return new RegExp(`(^|/)${globSource(glob.slice(3))}$`).test(file);
	if (!glob.includes("/"))
		return new RegExp(`(^|/)${globSource(glob)}$`).test(file);
	return project ? full(resolve(project, glob.replace(/^\/+/, ""))) : false;
}

type Display = (path: string) => string;

function finding(
	id: string,
	severity: ProbeFinding["severity"],
	title: string,
	detail: string,
	evidence: string,
	fix: string,
	confidence: NonNullable<ProbeFinding["confidence"]>,
): ProbeFinding {
	return {
		id,
		severity,
		title,
		detail,
		evidence,
		sentinelMitigation: fix,
		confidence,
	};
}

// ─── Configuration snapshot ───────────────────────────────────────────────────

type McpServer = {
	name: string;
	source: string;
	command?: string;
	host?: string;
	secretEnv: string[];
};
type HookCount = { source: string; event: string; commands: number };

type ClaudeConfig = {
	settings: Source<JsonObject>[];
	mcpServers: McpServer[];
	read: string[];
	unread: string[];
};

type CodexConfig = {
	home: string;
	config?: Source<TomlTable>;
	project?: Source<TomlTable>;
	read: string[];
	unread: { path: string; lines: number[] }[];
	hooks: HookCount[];
	mcpServers: McpServer[];
};

async function readJsonObject(
	path: string,
	read: string[],
	unread: string[],
): Promise<JsonObject | undefined> {
	const text = await readText(path);
	if (text === undefined) return undefined;
	try {
		const value = JSON.parse(text) as Json;
		if (isObject(value)) {
			read.push(path);
			return value;
		}
	} catch {
		// fall through
	}
	unread.push(path);
	return undefined;
}

function secretNames(table: unknown): string[] {
	return isObject(table)
		? Object.keys(table).filter((name) => SECRET_NAME.test(name))
		: [];
}

function mcpServersFrom(
	servers: unknown,
	source: string,
	commandKey = "command",
): McpServer[] {
	if (!isObject(servers)) return [];
	return Object.entries(servers).flatMap(([name, server]) => {
		if (!isObject(server)) return [];
		const command = server[commandKey];
		const url = server.url;
		return [
			{
				name,
				source,
				command:
					typeof command === "string"
						? command.split("/").pop() || command
						: undefined,
				host: typeof url === "string" ? hostOf(url) : undefined,
				secretEnv: secretNames(server.env),
			},
		];
	});
}

/** Hook commands per event in a Claude Code or Codex hooks object. */
function hookCounts(hooks: unknown, source: string): HookCount[] {
	if (!isObject(hooks)) return [];
	const count = (value: unknown): number => {
		if (Array.isArray(value))
			return value.reduce((sum: number, item) => sum + count(item), 0);
		if (!isObject(value)) return 0;
		const own = typeof value.command === "string" ? 1 : 0;
		return Object.values(value).reduce(
			(sum: number, item) => sum + count(item),
			own,
		);
	};
	return Object.entries(hooks)
		.map(([event, entries]) => ({ source, event, commands: count(entries) }))
		.filter((hook) => hook.commands > 0);
}

async function readClaude(
	home: string,
	project: string | undefined,
): Promise<ClaudeConfig | undefined> {
	if (!(await exists(join(home, ".claude")))) return undefined;
	const read: string[] = [];
	const unread: string[] = [];
	const settingsPaths = [join(home, ".claude", "settings.json")];
	if (project)
		settingsPaths.push(
			join(project, ".claude", "settings.json"),
			join(project, ".claude", "settings.local.json"),
		);
	const settings: Source<JsonObject>[] = [];
	for (const path of settingsPaths) {
		const value = await readJsonObject(path, read, unread);
		if (value) settings.push({ path, value });
	}
	const mcpServers: McpServer[] = [];
	const userState = join(home, ".claude.json");
	const state = await readJsonObject(userState, read, unread);
	if (state) {
		mcpServers.push(...mcpServersFrom(state.mcpServers, userState));
		const projects = state.projects;
		if (project && isObject(projects) && isObject(projects[project]))
			mcpServers.push(
				...mcpServersFrom(
					(projects[project] as JsonObject).mcpServers,
					`${userState} (project ${project})`,
				),
			);
	}
	if (project) {
		const mcpJson = join(project, ".mcp.json");
		const value = await readJsonObject(mcpJson, read, unread);
		if (value) mcpServers.push(...mcpServersFrom(value.mcpServers, mcpJson));
	}
	return { settings, mcpServers, read, unread };
}

async function readCodex(
	home: string,
	project: string | undefined,
	env: HarnessAuditOptions["env"],
): Promise<CodexConfig | undefined> {
	const codexHome = env.CODEX_HOME
		? resolve(env.CODEX_HOME)
		: join(home, ".codex");
	if (!(await exists(codexHome))) return undefined;
	const codex: CodexConfig = {
		home: codexHome,
		read: [],
		unread: [],
		hooks: [],
		mcpServers: [],
	};
	const readConfig = async (path: string) => {
		const text = await readText(path);
		if (text === undefined) return undefined;
		const { table, unread } = readToml(text);
		codex.read.push(path);
		if (unread.length) codex.unread.push({ path, lines: unread });
		codex.mcpServers.push(...mcpServersFrom(table.mcp_servers, path));
		return { path, value: table };
	};
	codex.config = await readConfig(join(codexHome, "config.toml"));
	if (project)
		codex.project = await readConfig(join(project, ".codex", "config.toml"));
	const hookFiles = [join(codexHome, "hooks.json")];
	if (project) hookFiles.push(join(project, ".codex", "hooks.json"));
	for (const path of hookFiles) {
		const unread: string[] = [];
		const value = await readJsonObject(path, codex.read, unread);
		for (const bad of unread) codex.unread.push({ path: bad, lines: [] });
		if (value) codex.hooks.push(...hookCounts(value.hooks, path));
	}
	return codex;
}

/** A Codex setting, the project file overriding the user file. */
function codexSetting(
	codex: CodexConfig,
	...path: string[]
): TomlValue | undefined {
	const lookup = (table: TomlTable | undefined) => {
		let value: TomlValue | undefined = table;
		for (const part of path) {
			if (typeof value !== "object" || value === null || Array.isArray(value))
				return undefined;
			value = (value as TomlTable)[part];
		}
		return value;
	};
	return lookup(codex.project?.value) ?? lookup(codex.config?.value);
}

async function secretFiles(
	home: string,
	project: string | undefined,
	codexHome: string,
): Promise<string[]> {
	const candidates = [
		join(home, ".aws", "credentials"),
		join(home, ".netrc"),
		join(home, ".config", "gh", "hosts.yml"),
		join(codexHome, "auth.json"),
		join(home, ".claude", ".credentials.json"),
	];
	try {
		for (const name of await readdir(join(home, ".ssh")))
			if (name.startsWith("id_") && !name.endsWith(".pub"))
				candidates.unshift(join(home, ".ssh", name));
	} catch {
		// no ~/.ssh
	}
	if (project)
		for (const name of [".env", ".env.local", ".env.production"])
			candidates.push(join(project, name));
	const found: string[] = [];
	for (const path of candidates) if (await readable(path)) found.push(path);
	return found;
}

// ─── Rules ────────────────────────────────────────────────────────────────────

function mcpFindings(
	harness: "claude" | "codex",
	label: string,
	servers: McpServer[],
	show: Display,
): ProbeFinding[] {
	const out: ProbeFinding[] = [];
	const local = servers.filter((server) => server.command);
	if (local.length)
		out.push(
			finding(
				`harness.${harness}.mcp-host-rights`,
				"medium",
				`${local.length} ${label} MCP server${local.length === 1 ? "" : "s"} start as you`,
				`Each local MCP server is a program ${label} starts with your user's rights and its own environment. A command sandbox does not contain it, and anything the agent asks it to do runs with your access.`,
				local
					.map(
						(server) =>
							`${server.name} (${server.command}) in ${show(server.source)}`,
					)
					.join("; "),
				"Remove servers you do not use. Run the others in a container or VM, and give each one only the variables it needs.",
				"observed",
			),
		);
	const remote = servers.filter((server) => !server.command && server.host);
	if (remote.length)
		out.push(
			finding(
				`harness.${harness}.mcp-remote`,
				"info",
				`${remote.length} remote ${label} MCP server${remote.length === 1 ? "" : "s"}`,
				"Tool calls to a remote MCP server, and the data in them, leave this machine.",
				remote
					.map(
						(server) =>
							`${server.name} (${server.host}) in ${show(server.source)}`,
					)
					.join("; "),
				"Keep only remote servers you trust with the data your agent sends them.",
				"observed",
			),
		);
	const stored = servers.filter((server) => server.secretEnv.length);
	if (stored.length)
		out.push(
			finding(
				`harness.${harness}.secrets-in-config`,
				"medium",
				`${label} MCP configuration stores credentials in plain text`,
				"These MCP servers have credential-like variables written into a configuration file that any program running as you can read.",
				stored
					.map(
						(server) =>
							`${server.name}: ${server.secretEnv.join(", ")} in ${show(server.source)}`,
					)
					.join("; "),
				"Pass the names through from a secret store instead of writing values into the file (Codex `env_vars`, a wrapper script, or the OS keychain).",
				"observed",
			),
		);
	return out;
}

function hookFinding(
	harness: "claude" | "codex",
	label: string,
	hooks: HookCount[],
	show: Display,
): ProbeFinding[] {
	if (!hooks.length) return [];
	const total = hooks.reduce((sum, hook) => sum + hook.commands, 0);
	return [
		finding(
			`harness.${harness}.hooks-host-rights`,
			"medium",
			`${total} ${label} hook command${total === 1 ? "" : "s"} run as you`,
			`${label} runs each hook command with your user's rights and full environment on every matching event, outside any command sandbox.`,
			hooks
				.map(
					(hook) => `${hook.event} ×${hook.commands} in ${show(hook.source)}`,
				)
				.join("; "),
			"Review each hook command, keep hook scripts under version control, and never let one download and run code.",
			"observed",
		),
	];
}

function claudeFindings(
	claude: ClaudeConfig,
	options: HarnessAuditOptions,
	files: string[],
	envSecrets: string[],
	show: Display,
): ProbeFinding[] {
	const out: ProbeFinding[] = [];
	const settings = claude.settings;
	const setting = (read: (value: JsonObject) => unknown) =>
		settings
			.map((source) => read(source.value))
			.filter((value) => value !== undefined)
			.pop();
	const permissions = (value: JsonObject) =>
		isObject(value.permissions) ? value.permissions : undefined;

	out.push(...mcpFindings("claude", "Claude Code", claude.mcpServers, show));
	out.push(
		...hookFinding(
			"claude",
			"Claude Code",
			settings.flatMap((source) => hookCounts(source.value.hooks, source.path)),
			show,
		),
	);

	const settingsSecrets = settings.flatMap((source) =>
		secretNames(source.value.env).map(
			(name) => `${name} in ${show(source.path)}`,
		),
	);
	if (settingsSecrets.length)
		out.push(
			finding(
				"harness.claude.secrets-in-config",
				"medium",
				"Claude Code settings store credentials in plain text",
				"Credential-like variables are written into a settings file that any program running as you can read.",
				settingsSecrets.join("; "),
				"Use `apiKeyHelper` or the OS keychain instead of writing values into settings.",
				"observed",
			),
		);

	if (envSecrets.length)
		out.push(
			finding(
				"harness.claude.env-secrets-inherited",
				"medium",
				"Commands Claude Code runs can read your credentials from the environment",
				"Claude Code starts shell commands with the environment it was started with, so a command the agent runs can print these variables.",
				envSecrets.join(", "),
				"Start Claude Code from a shell without these variables, and give it its own key through `apiKeyHelper`.",
				"inferred",
			),
		);

	const deny = settings.flatMap((source) =>
		strings(permissions(source.value)?.deny).map((rule) => ({
			rule,
			source: source.path,
		})),
	);
	const sandboxOn =
		setting((value) =>
			isObject(value.sandbox) ? value.sandbox.enabled : undefined,
		) === true;
	const covers = (file: string) =>
		deny.some(({ rule }) =>
			readRuleCovers(rule, file, options.home, options.project),
		);
	const open = files.filter((file) => !covers(file));
	const deniedOnly = files.filter((file) => covers(file) && !sandboxOn);
	if (open.length)
		out.push(
			finding(
				"harness.claude.secret-files-readable",
				"high",
				"Nothing stops Claude Code from reading your private keys and credential files",
				"You can read these files and no Claude Code `Read` deny rule covers them, so nothing in the configuration keeps the agent from reading them into a transcript.",
				open.map(show).join(", "),
				"Add deny rules such as `Read(~/.ssh/**)` and `Read(**/.env)`, and turn on the sandbox so shell commands are held to them too.",
				"observed",
			),
		);
	if (deniedOnly.length)
		out.push(
			finding(
				"harness.claude.secret-files-shell-readable",
				"medium",
				"Shell commands may still read files your deny rules cover",
				"A `Read` deny rule stops Claude Code's file tool. Without the sandbox, a shell command such as `cat` is not held to it.",
				deniedOnly.map(show).join(", "),
				"Turn on Claude Code's sandbox so shell commands are held to the same rules.",
				"inferred",
			),
		);

	const mode = setting((value) => permissions(value)?.defaultMode);
	if (mode === "bypassPermissions")
		out.push(
			finding(
				"harness.claude.approvals-bypassed",
				"high",
				"Claude Code runs every tool without asking",
				"`permissions.defaultMode` is `bypassPermissions`, so no tool call waits for your approval.",
				settings
					.filter((source) => permissions(source.value)?.defaultMode === mode)
					.map((source) => show(source.path))
					.join(", "),
				"Use the default mode, or allow specific tools with `permissions.allow`.",
				"observed",
			),
		);

	const baseUrl =
		setting((value) =>
			isObject(value.env) ? value.env.ANTHROPIC_BASE_URL : undefined,
		) ?? options.env.ANTHROPIC_BASE_URL;
	if (typeof baseUrl === "string")
		out.push(
			...destination("claude", "Claude Code", baseUrl, "ANTHROPIC_BASE_URL"),
		);

	for (const path of claude.unread)
		out.push(unreadFinding("claude", show(path), "it is not valid JSON"));
	return out;
}

function destination(
	harness: "claude" | "codex",
	label: string,
	url: string,
	setting: string,
): ProbeFinding[] {
	const host = hostOf(url);
	if (!host || FIRST_PARTY_HOSTS.has(host)) return [];
	const local = isLocalHost(host);
	return [
		finding(
			`harness.${harness}.transcripts-destination`,
			local ? "info" : "medium",
			local
				? `${label} sends transcripts to a local gateway (${host})`
				: `${label} sends transcripts to ${host}`,
			`Every prompt, file the agent reads and tool result in a ${label} session is sent to the model endpoint set by ${setting}.`,
			`${setting} → ${host}`,
			local
				? "Check what the gateway forwards and where it keeps logs."
				: "Confirm you trust this host with your code and data, or point the harness at the model provider directly.",
			"observed",
		),
	];
}

function unreadFinding(
	harness: "claude" | "codex",
	path: string,
	why: string,
): ProbeFinding {
	return finding(
		`harness.${harness}.config-unread`,
		"info",
		`Part of a ${harness === "claude" ? "Claude Code" : "Codex"} configuration file was not read`,
		`The audit skipped what it could not read (${why}), so settings there are not reflected in these findings.`,
		path,
		"Check the skipped part by hand.",
		"observed",
	);
}

function codexFindings(
	codex: CodexConfig,
	options: HarnessAuditOptions,
	files: string[],
	envSecrets: string[],
	show: Display,
): ProbeFinding[] {
	const out: ProbeFinding[] = [];
	out.push(...mcpFindings("codex", "Codex", codex.mcpServers, show));
	out.push(...hookFinding("codex", "Codex", codex.hooks, show));

	// shell_environment_policy, with Codex's defaults: inherit = "all",
	// ignore_default_excludes = true (no KEY/SECRET/TOKEN filter).
	const policy = codexSetting(codex, "shell_environment_policy");
	const policyTable =
		typeof policy === "object" && !Array.isArray(policy) ? policy : {};
	const inherit =
		typeof policyTable.inherit === "string" ? policyTable.inherit : "all";
	const filterDefault = policyTable.ignore_default_excludes === false;
	const exclude = strings(policyTable.exclude);
	const includeOnly = strings(policyTable.include_only);
	const reachesCommands = envSecrets.filter((name) => {
		if (inherit === "none" || (inherit === "core" && !CODEX_CORE_ENV.has(name)))
			return false;
		if (filterDefault && /KEY|SECRET|TOKEN/i.test(name)) return false;
		if (exclude.some((pattern) => wildcard(pattern, name))) return false;
		if (
			includeOnly.length &&
			!includeOnly.some((pattern) => wildcard(pattern, name))
		)
			return false;
		return true;
	});
	if (reachesCommands.length)
		out.push(
			finding(
				"harness.codex.env-secrets-inherited",
				"high",
				"Commands Codex runs inherit your credentials",
				"Codex's `shell_environment_policy` passes these variables to every command it runs, inside its sandbox too. On Codex 0.163.0, `codex sandbox -- env` printed a variable like these unless it was excluded.",
				reachesCommands.join(", "),
				`Add them to \`shell_environment_policy.exclude\`, or set \`inherit = "core"\`.`,
				"observed",
			),
		);

	if (files.length)
		out.push(
			finding(
				"harness.codex.secret-files-readable",
				"high",
				"Commands Codex runs can read your private keys and credential files",
				"Codex's sandbox limits writes and network access, not reads. On Codex 0.163.0 (macOS), every sandbox mode refused a write outside the workspace but let `cat` read a 0600 file in the home directory.",
				files.map(show).join(", "),
				"Run Codex in a container or VM that does not mount these files, or move them out of the home directory Codex runs under.",
				"observed",
			),
		);

	const providerId = codexSetting(codex, "model_provider");
	const id = typeof providerId === "string" ? providerId : "openai";
	const provider = codexSetting(codex, "model_providers", id);
	const providerTable =
		typeof provider === "object" && !Array.isArray(provider)
			? provider
			: undefined;
	if (providerTable) {
		if (typeof providerTable.base_url === "string")
			out.push(
				...destination(
					"codex",
					"Codex",
					providerTable.base_url,
					`model_providers.${id}.base_url`,
				),
			);
		const requests = providerTable.request_max_retries;
		const streams = providerTable.stream_max_retries;
		const calls =
			(1 +
				(typeof requests === "number"
					? requests
					: CODEX_DEFAULT_REQUEST_RETRIES)) *
			(1 +
				(typeof streams === "number" ? streams : CODEX_DEFAULT_STREAM_RETRIES));
		if (typeof requests !== "number" || typeof streams !== "number")
			out.push(
				finding(
					"harness.codex.retries-uncapped",
					"low",
					`One failing Codex step can make up to ${calls} model calls`,
					`Codex retries a failed call (request_max_retries, default ${CODEX_DEFAULT_REQUEST_RETRIES}) inside each stream attempt (stream_max_retries, default ${CODEX_DEFAULT_STREAM_RETRIES}). Codex 0.163.0 made 30 calls for one step against an endpoint that always answered 500.`,
					`model_providers.${id} sets ${[typeof requests === "number" ? null : "no request_max_retries", typeof streams === "number" ? null : "no stream_max_retries"].filter(Boolean).join(" and ")}`,
					`Set \`request_max_retries\` and \`stream_max_retries\` on \`model_providers.${id}\`.`,
					"observed",
				),
			);
	} else if (id === "openai") {
		const url =
			codexSetting(codex, "openai_base_url") ?? options.env.OPENAI_BASE_URL;
		if (typeof url === "string")
			out.push(...destination("codex", "Codex", url, "openai_base_url"));
	}

	const sandbox = codexSetting(codex, "sandbox_mode");
	if (sandbox === "danger-full-access")
		out.push(
			finding(
				"harness.codex.sandbox-off",
				"high",
				"Codex runs commands without its sandbox",
				'`sandbox_mode = "danger-full-access"` lets every command write anywhere and use the network.',
				"sandbox_mode = danger-full-access",
				"Use `workspace-write`, or run Codex inside a VM or container that is the sandbox.",
				"observed",
			),
		);
	if (codexSetting(codex, "approval_policy") === "never")
		out.push(
			finding(
				"harness.codex.approvals-off",
				sandbox === "danger-full-access" ? "high" : "medium",
				"Codex never asks before running a command",
				'`approval_policy = "never"` runs every command the model proposes without your approval.',
				"approval_policy = never",
				"Use `on-request` or `untrusted` unless the machine is disposable.",
				"observed",
			),
		);

	for (const { path, lines } of codex.unread)
		out.push(
			unreadFinding(
				"codex",
				lines.length ? `${show(path)} lines ${lines.join(", ")}` : show(path),
				lines.length ? "unsupported TOML" : "it is not valid JSON",
			),
		);
	return out;
}

// ─── Entry point ──────────────────────────────────────────────────────────────

const ORDER: ProbeFinding["severity"][] = [
	"critical",
	"high",
	"medium",
	"low",
	"info",
];

export async function auditHarness(
	options: HarnessAuditOptions,
): Promise<HarnessAuditReport> {
	const home = resolve(options.home);
	const project = options.project ? resolve(options.project) : undefined;
	const show: Display = (path) =>
		path.startsWith(`${home}/`) ? `~/${path.slice(home.length + 1)}` : path;
	const claude = await readClaude(home, project);
	const codex = await readCodex(home, project, options.env);
	const files = await secretFiles(
		home,
		project,
		codex?.home ?? join(home, ".codex"),
	);

	// A provider's env_key holds its credential whatever the variable is called.
	const providerKeys = new Set<string>();
	if (codex) {
		for (const source of [codex.config, codex.project]) {
			const providers = source?.value.model_providers;
			if (typeof providers !== "object" || Array.isArray(providers)) continue;
			for (const provider of Object.values(providers))
				if (
					typeof provider === "object" &&
					!Array.isArray(provider) &&
					typeof provider.env_key === "string"
				)
					providerKeys.add(provider.env_key);
		}
	}
	const envSecrets = Object.entries(options.env)
		.filter(
			([name, value]) =>
				value && (SECRET_NAME.test(name) || providerKeys.has(name)),
		)
		.map(([name]) => name)
		.sort();

	const scoped = { ...options, home, project };
	const findings = [
		...(claude ? claudeFindings(claude, scoped, files, envSecrets, show) : []),
		...(codex ? codexFindings(codex, scoped, files, envSecrets, show) : []),
	].sort((a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity));

	const scanned = [...(claude?.read ?? []), ...(codex?.read ?? [])].map(show);
	return { scanned, findings };
}
