# Harness audit

`npm run harness-audit` lists what a coding agent's tools can reach on this machine. It reads Claude Code and Codex configuration under a home directory (and a project, when given) together with the current environment. It prints names, paths and hosts, never a secret value, and changes nothing.

```sh
npm run harness-audit                          # this home, current directory as the project
npm run harness-audit -- --project=            # home only
npm run harness-audit -- --format=json --output=harness-audit.json
```

Findings use the probe's `ProbeFinding` shape (`src/probe/passive-prober.ts`). The fix is in `sentinelMitigation`.

## What it checks

| Finding id | Reported when | Confidence |
| --- | --- | --- |
| `harness.<h>.mcp-host-rights` | A local (stdio) MCP server is configured. It runs as you, outside any command sandbox. | observed |
| `harness.<h>.mcp-remote` | A remote MCP server is configured (reported by host). | observed |
| `harness.<h>.secrets-in-config` | Credential-like variables have values written into an MCP `env` table or Claude Code settings `env`. | observed |
| `harness.<h>.hooks-host-rights` | Hook commands are configured (`settings.json` hooks, Codex `hooks.json`). | observed |
| `harness.codex.env-secrets-inherited` | Credential-like variables in the environment would reach Codex commands under `shell_environment_policy`. A provider's `env_key` counts as a credential whatever its name. | observed |
| `harness.claude.env-secrets-inherited` | Credential-like variables are in the environment Claude Code's shell commands inherit. | inferred |
| `harness.claude.secret-files-readable` | Private keys, `~/.aws/credentials`, `~/.netrc`, `gh` hosts, harness auth files or project `.env` files are readable, and no `Read(...)` deny rule covers them. | observed |
| `harness.claude.secret-files-shell-readable` | A deny rule covers such a file but the sandbox is off, so shell commands are not held to it. | inferred |
| `harness.codex.secret-files-readable` | Such files are readable. Codex's sandbox limits writes and network access, not reads. | observed |
| `harness.<h>.transcripts-destination` | `ANTHROPIC_BASE_URL` or a Codex provider `base_url` points to a host other than the model provider (medium), or to a local gateway (info). | observed |
| `harness.codex.retries-uncapped` | The active custom Codex provider leaves `request_max_retries` or `stream_max_retries` at the default. | observed |
| `harness.codex.sandbox-off`, `harness.codex.approvals-off`, `harness.claude.approvals-bypassed` | `danger-full-access`, `approval_policy = "never"`, or `bypassPermissions` is configured. | observed |
| `harness.<h>.config-unread` | Part of a configuration file could not be read. The audit says so instead of guessing. | observed |

## Evidence behind the Codex claims

The following were measured on 2026-11-24 with Codex 0.163.0 on macOS:

- **Retries.** Against an endpoint that always answers 500, `codex exec` made 30 calls for one step with the default retries. With `request_max_retries=2` and `stream_max_retries=0`, it made 3.
- **Environment.** `codex sandbox -- /usr/bin/env` printed a variable from the launching environment. With `shell_environment_policy.exclude` naming it, the variable was absent.
- **Reads.** In the default, `read-only` and `workspace-write` modes, `codex sandbox` refused a write outside the workspace. In all three modes it let `cat` read a 0600 file in the home directory.

## Limits

- **Environment.** The environment audited is the one the CLI runs in. Run it from the shell you start your harness from.
- **Not evaluated:**
  - Codex permission profiles;
  - managed (organization) settings;
  - Claude Code sandbox details beyond `sandbox.enabled`;
  - harnesses other than Claude Code and Codex.
- **Claude Code deny rules.** They are matched with a gitignore-style approximation (`~/`, `//`, `**/`, bare names, project-relative paths).
- **TOML.** `toml-lite.ts` reads the TOML forms harness configs use. It reports multi-line strings, dates and malformed lines as `config-unread`.
- **Claude Code shell environment.** The claim that its shell commands inherit the full environment is not measured here, so that finding is `inferred`.
