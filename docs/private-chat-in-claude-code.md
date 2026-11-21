# Private Chat from Claude Code, Codex and your own code

Status, 2026-11-21: **built, packaged as `@sentinel/private-chat` (not published), tested against a stand-in gateway;
the hardware check has run live, including from the packed package.** No real chat has gone through Phala yet, because
the account's key/credit is failing. Nothing is committed.

Users run it with `npx @sentinel/private-chat mcp | proxy | check` once it is published. The package
(`packages/private-chat`) holds one bundled command (`bin/private-chat.mjs`, built by
`scripts/build-private-chat-package.ts` from `src/private-chat-proxy/`) and depends only on `@phala/aci-verifier`. The
repository's `npm run private-chat:mcp` and `npm run private-chat:proxy` run the same code
(`src/private-chat-proxy/cli.ts`).

There are three ways in. All three share one road to the confidential model
(`src/private-chat-proxy/relay-client.ts`). On the person's machine it:
- checks Phala's hardware, with the same five checks the chat page runs (`src/chat-app/phala-connect.ts`);
- seals each request to the verified key (E2EE v2) and sends it through the Private Chat relay with the person's API
  key;
- opens the reply.

The hardware check is redone every 10 minutes, and once when the gateway refuses an encrypted request.

| Way in | Start | Who uses it | What stays private |
|---|---|---|---|
| **MCP tool `ask_privately`** | `npm run private-chat:mcp` (stdio) | Claude Code, Codex, any MCP client | The **files**: read on this machine and sent sealed. The agent sees only the question it wrote and the answer. |
| **OpenAI-compatible API** | `npm run private-chat:proxy` | Any app or SDK (`/v1/chat/completions`, `/v1/models`) | Everything the app sends and receives, except tool-call names and arguments if the app uses tools |
| **Claude Code's model** | `npm run private-chat:proxy` | Claude Code with `ANTHROPIC_BASE_URL` (`/v1/messages`) | Messages, file contents, tool results, replies; not tool-call names or arguments |

Settings for both commands (`src/private-chat-proxy/settings.ts`):
- `PRIVATE_CHAT_URL`: the Private Chat server, https only (http only for localhost).
- `PRIVATE_CHAT_API_KEY`: the person's key. It never leaves the helper.
- `PRIVATE_CHAT_MODEL`: optional.

Two more: `PRIVATE_CHAT_PORT` for the proxy (default 8788), and `PRIVATE_CHAT_ROOT` for the MCP server (the only folder
it reads from; default is its working folder).

## The MCP tool: ask privately over files

The agent calls `ask_privately` with a question and file paths. The server:
1. reads the files on this machine, only inside `PRIVATE_CHAT_ROOT`. Symlinks are resolved first, so a link pointing
   outside is refused. Only regular files are read, only valid UTF-8 text with no NUL bytes, 512 KB per file, 2 MB and
   20 files per call;
2. sends them sealed to the confidential model, with an instruction to quote only what the answer needs and never
   secrets;
3. returns the answer. A footer names the files sent and the verified hardware, and says their contents were not shown.

Honest limits:
- The question and the file names come from the agent's own model, so its provider (Anthropic, OpenAI) has them.
- The answer goes back to that model, and it can still restate part of a file despite the instruction.

Claude Code (syntax from code.claude.com/docs/en/mcp, read 2026-11-21):

```bash
claude mcp add --env PRIVATE_CHAT_URL=https://<host> --env PRIVATE_CHAT_API_KEY=<key> --env PRIVATE_CHAT_ROOT=/absolute/path/to/folder --transport stdio private-chat -- npx -y @sentinel/private-chat mcp
```

Codex, in `~/.codex/config.toml` (keys from `codex-rs/config/src/mcp_types.rs`, read 2026-11-21). Codex starts the
command without a shell, so use absolute paths; `~` and `$VAR` are not expanded.

```toml
[mcp_servers.private-chat]
command = "npx"
args = ["-y", "@sentinel/private-chat", "mcp"]
env = { PRIVATE_CHAT_URL = "https://<host>", PRIVATE_CHAT_API_KEY = "<key>", PRIVATE_CHAT_ROOT = "/absolute/path/to/folder" }
```

## The OpenAI-compatible API

`npm run private-chat:proxy` prints the base URL (`http://127.0.0.1:8788/v1`) and a token made for that launch. The
token is the API key apps use. The account key stays in the helper.

- Any model name is accepted; the helper always uses the relay's model.
- `developer` messages become `system`.
- Text parts are joined into plain text. Image and audio parts are refused with an OpenAI-shaped error, not dropped.
- Streaming works.

## Claude Code's model (built first)

The same proxy serves `/v1/messages`. It translates between Claude Code's Messages API and chat completions, including
tool use and streaming, with keep-alive pings. The proxy prints the environment to start Claude Code with, including
`CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`. Anthropic does not support routing Claude Code to non-Claude models, so
this works but is unsupported by them. Codex as a model (its Responses API) is not built. Its wire format was
researched: the system prompt arrives as the first developer message, tool-call arguments must arrive whole in the
final item event, and `response.completed` must carry an id.

## Security of the local helper

- **Loopback only.** The proxy listens on 127.0.0.1 and serves only loopback Host headers, so a web page cannot reach it
  by rebinding a domain.
- **Launch token.** Callers must send the launch token. The account key never goes to an app or agent.
- **No shared state.** The MCP server talks only over stdin/stdout, logs to stderr, and checks the hardware on the first
  question, not at launch.

## Changes outside the helper

- `src/chat-app/phala-connect.ts` (new): the hardware check and the sealing fetch, shared with the browser bundle
  (`phala-entry.ts`, now a thin wrapper; bundle rebuilt).
- `src/chat-app/e2ee-v2.ts` and `src/routes/chat-relay-phala.ts`: an assistant turn that only calls tools (no text) is
  allowed through. Every other message must be sealed, and each request needs at least one sealed message.

## What was tested

- `test/private-chat-proxy.test.ts`:
  - Messages-API translation both ways, and a streamed Claude Code tool-use turn through the helper;
  - the OpenAI API, whole and streamed, plus the image refusal and the model list;
  - `ask_privately` reading a file, sending it sealed and returning only the answer, plus every refusal: outside the
    folder, a symlink out, not UTF-8, a NUL byte, missing;
  - the launch token, the loopback Host check, and the retry after an encryption refusal.

  The tests run against a stand-in gateway that does real E2EE v2: it opens with its key and seals its replies. They
  also check that nothing private crosses the wire readable.
- Mutation checks: disabling any of the guards above turns a test red.
- `test/private-chat-package.test.ts`: the committed bundle matches its source; the package's version and verifier
  match the repository's; the built command handles help, version, unknown commands and missing settings, and keeps
  stdout clean in `mcp` mode.
- MCP over stdio: the real start command answered `initialize` (protocol 2025-06-18), listed `ask_privately`, and
  returned a readable tool error when the server was unreachable.
- Live, 2026-11-21: the real hardware check ran in Node against Phala's public attestation. It verified: Intel TDX
  `UpToDate`, app `0x89c51ab8…`, release on the Base allowlist, key `dstack-kms-e2ee-x25519-v1`.
- **Not tested:**
  - a real request through the relay to Phala (the account's key/credit is failing);
  - Phala's acceptance of tool-call turns with `content: null`;
  - the model's quality as a coding agent;
  - the MCP tool inside a live Claude Code or Codex session.

## Decisions still open

1. **Allowance:** every model call counts as one daily prompt. That's fine for `ask_privately` (one call per question)
   but too tight for an agent or an app in a loop.
2. **Billing (Stripe):** paid plans already go through Stripe. API and agent use likely need usage-based billing.
   Phala charges $0.30 per million input tokens, $1.20 per million output and $0.006 per million cached input for this
   model (live catalog, 2026-11-21).
3. **Tool calls in the clear** on the API and Claude Code routes: accept and disclose, as now, or move to a provider
   that encrypts the whole request (Tinfoil).
4. **Publishing the package:** `npm publish` from `packages/private-chat` needs three things from you:
   - the `@sentinel` npm scope, or another name;
   - a license (it says `UNLICENSED`, like `@sentinel/veilstream-browser`; people cannot legally run an UNLICENSED
     package from npm);
   - the public Private Chat URL users will put in `PRIVATE_CHAT_URL`.

   Packed and tried locally on 2026-11-21:
   - `npm pack`: 14.9 kB, 3 files.
   - `npx -p <tarball> private-chat --version`, `help` and `mcp` over stdio ran in an empty folder, with the verifier
     installed from the registry.
   - `private-chat check` passed the real hardware check against Phala, through a local stand-in for the relay's public
     routes.
