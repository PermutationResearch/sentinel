# @sentinel/sealed

Use Sealed's confidential model from Claude Code, Codex and your own code. Before anything is sent, this command
checks on your machine that the model runs in verified Intel TDX hardware with an approved release, and encrypts your
text to that hardware.

Developer preview. Needs Node 20.18.1 or later, a Sealed account and its API key.

```bash
npx @sentinel/sealed check
```

## Ask privately over files (MCP, for Claude Code and Codex)

`sealed mcp` adds one tool, `ask_privately`. Your agent names files and asks a question; this command reads the
files on your machine and sends them encrypted to the confidential model. The agent sees only its question and the
answer, never the file contents.

Claude Code:

```bash
claude mcp add --env SEALED_URL=https://<your chat host> --env SEALED_API_KEY=<your key> --env SEALED_ROOT=/absolute/path/to/folder --transport stdio sealed -- npx -y @sentinel/sealed mcp
```

Codex (`~/.codex/config.toml`; Codex does not expand `~` or `$VAR`, so use absolute paths):

```toml
[mcp_servers.private-chat]
command = "npx"
args = ["-y", "@sentinel/sealed", "mcp"]
env = { SEALED_URL = "https://<your chat host>", SEALED_API_KEY = "<your key>", SEALED_ROOT = "/absolute/path/to/folder" }
```

Files are read only inside `SEALED_ROOT` (links pointing outside it are refused), only as UTF-8 text, up to
512 KB each and 2 MB per question.

Limits to know:
- Your question and the file names come from your agent's own model, so its provider has them.
- The answer goes back to that model. It is asked to quote only what it needs, but it can still restate part of a file.

## A local OpenAI-compatible API

```bash
SEALED_URL=https://<your chat host> SEALED_API_KEY=<your key> npx @sentinel/sealed proxy
```

Point any OpenAI SDK or app at `http://127.0.0.1:8788/v1`, with the token the command prints as the API key. Your
account key stays in the command. The same server also serves Claude Code as its model, and prints the environment to
start Claude Code with.

What it seals and what it does not:
- Messages, tool results and replies are sealed.
- Tool-call names and arguments are not: they travel readable to the Sealed server and Phala's gateway, because
  Phala's encryption (E2EE v2) has no sealed form for them.
- Images are refused.

## Settings

| Variable | Used by | Meaning |
|---|---|---|
| `SEALED_URL` | all | Your Sealed server (https) |
| `SEALED_API_KEY` | all | Your API key; it never leaves this process |
| `SEALED_ROOT` | `mcp` | The only folder files may be read from (default: the current folder) |
| `SEALED_PORT` | `proxy` | Local port (default 8788) |
| `SEALED_MODEL` | all | The model your server serves (default: Phala's DeepSeek V4.1 Flash) |

Every request counts against your Sealed allowance.
