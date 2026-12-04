# Ollama + MCP tools with Telegram approvals (zero tunnel)

A local Ollama model gets filesystem tools over MCP. Reads run freely, every write pings your phone with
**Approve / Reject** buttons, and deletes are refused. Mont reaches Telegram by outbound long-polling, so no
ngrok, public URL or open port is involved, and the bot token never enters the model's context.

```
ollmcp / Cline / Continue / Open WebUI / Claude Code (ollama launch claude)   ← model: qwen3:8b, llama3.1:8b, …
   │ stdio MCP
   ▼
agent-gateway-sdk mcp-stdio ──── rules.json · SQLite audit log ──── Telegram (outbound long-poll) ──► 📱
   │ stdio MCP
   ▼
@modelcontextprotocol/server-filesystem $NOTES_DIR
```

## 1. Create the bot (1 minute)

1. In Telegram, message **@BotFather** → `/newbot` → copy the token.
2. Open a chat with your new bot and press **Start**. Bots can't message you first.
3. Get your chat id from **@userinfobot**. For a group, add the bot and use the `-100…` group id.

## 2. Configure Mont (1 minute)

```bash
cp -r examples/ollama-mcp-telegram-approval ~/ollama-mont && cd ~/ollama-mont
cp .env.example .env        # fill in the token, chat id and two absolute folders
npm install
npm run setup
```

`npm run setup`:
- copies `rules.json` into `MONT_DATA_DIR`
- saves the Telegram settings in Mont's SQLite store and sends a test message
- writes `servers.generated.json`, a standard `mcpServers` block with absolute paths

> On npm 11+, if `npm install` warns that `sqlite3` install scripts aren't allowed, run
> `npm install-scripts approve sqlite3` and then `npm rebuild sqlite3`.

## 3. Connect an Ollama MCP client

Pull a model that is good at tool calling first: `ollama pull qwen3:8b` (or `qwen2.5:14b`, `llama3.1:8b`, `mistral-small`).

**ollmcp** ([mcp-client-for-ollama](https://github.com/jonigl/mcp-client-for-ollama)):

```bash
pip install ollmcp        # or: uvx ollmcp
ollmcp --servers-json servers.generated.json --model qwen3:8b
```

**Claude Code on Ollama** (`ollama launch claude`):

```bash
claude mcp add notes-guarded -- npx -y agent-gateway-sdk mcp-stdio --data-dir /Users/yourname/.mont \
  -- npx -y @modelcontextprotocol/server-filesystem /Users/yourname/notes
ollama launch claude
```

**Cline / Continue / Open WebUI**: paste the `notes-guarded` entry from `servers.generated.json` into the client's
`mcpServers` settings. Continue and Cline use this format directly. Open WebUI connects to MCP over HTTP, so put
[`mcpo`](https://github.com/open-webui/mcpo) in front of the same command, or run Mont as `mcp-http` against an HTTP MCP server.

## 4. Try it

> *"Read my notes folder and write a file called todo.md with three tasks."*

- `list_directory` and `read_text_file` run straight away.
- `write_file` stops and your phone shows the tool, its arguments and Approve / Reject buttons.
- Tap **Approve** and the write runs and the model carries on. Tap **Reject**, or let the wait run out
  (`--wait-seconds`, default 300), and the model gets an `isError: true` tool result explaining that nothing was written.
- Ask it to delete a note and the call is refused by rule. No message is sent.

Telegram bot commands work from the same chat: `/pending`, `/status`, `/lockdown` (refuse everything), `/resume`.

## Rules ([`rules.json`](rules.json))

| Tool | Decision |
|---|---|
| `list_directory`, `directory_tree`, `search_files`, `get_file_info`, `read_text_file`, `read_file`, `list_allowed_directories` | `ALLOW` |
| `write_file`, `edit_file` | `REQUIRE_APPROVAL`, and `BLOCK` if the path contains `..` |
| `append_file`, `move_file` | `REQUIRE_APPROVAL` |
| `*delete*` | `BLOCK` |
| anything else (`read_multiple_files`, `copy_file`, `create_directory`, …) | blocked by default deny |

Edit `MONT_DATA_DIR/rules.json` at any time. The next tool call uses the new rules.

## Why approve at the proxy, not with an `ask_human` tool?

A model that has been prompt-injected (by a note, a web page or a file it read) can simply skip a voluntary
`ask_human` tool and call `write_file` directly. Mont sits between the client and the server, so a gated call
can't run without a human whatever the model decides. The Telegram token sits in Mont's database, out of the
model's reach. See [why voluntary ask_human MCP tools fail under prompt injection](https://montweel.com/blog/why-voluntary-ask-human-mcp-tools-fail-prompt-injection/).

## Notes

- **Community (free)** runs one phone channel: Telegram **or** Slack Socket Mode. Pro adds both, plus **Edit & Approve**
  (fix the arguments in a reply, then approve).
- Every call is recorded in `MONT_DATA_DIR/logs.db` as a SHA-256 hash-chained audit row. The admin console is at
  <http://127.0.0.1:3000/agent-admin/> while a session runs.
- Never commit `.env`. It is in this folder's `.gitignore`.

Guide: [How to add a fail-closed permission gate to LM Studio and Ollama MCP tools](https://montweel.com/blog/lm-studio-ollama-mcp-permission-gate/)
