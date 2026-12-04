# LM Studio filesystem guard

Let a local model in LM Studio read your project folder while every write waits for you, secret files
stay unreadable and deletes never happen.

```
LM Studio (Qwen / Llama / Mistral, any tool-calling model)
   │  stdio MCP
   ▼
agent-gateway-sdk mcp-stdio  ── rules.json · approvals · SQLite audit log (~/.mont)
   │  stdio MCP
   ▼
@modelcontextprotocol/server-filesystem /Users/yourname/projects
```

## Setup (2 minutes)

1. **Create the data folder and copy the rules**. Use an absolute path; `~` is not expanded inside `mcp.json`.

   ```bash
   mkdir -p /Users/yourname/.mont
   cp rules.json /Users/yourname/.mont/rules.json
   ```

   Windows (PowerShell): `mkdir C:\Users\yourname\.mont; copy rules.json C:\Users\yourname\.mont\rules.json`

2. **Add the server to LM Studio.** Open the **Program** tab in the right sidebar, choose **Install → Edit mcp.json**,
   and merge in [`mcp.json`](mcp.json) (macOS / Linux) or [`mcp.windows.json`](mcp.windows.json) (Windows).
   The file lives at `~/.lmstudio/mcp.json`. Replace `yourname` and the project path.

3. **Toggle `filesystem-guarded` on** in a chat and ask: *"List the files in my projects folder and summarise README.md."*

4. **Approve writes** in the admin console at <http://127.0.0.1:3000/agent-admin/>. The first-boot setup key is printed
   in LM Studio's MCP server log. You can also approve from your phone (see below).

## What the rules do ([`rules.json`](rules.json))

| Tool | Decision |
|---|---|
| `list_directory`, `directory_tree`, `search_files`, `get_file_info`, `list_allowed_directories` | `ALLOW` |
| `read_text_file`, `read_media_file`, `read_file` | `ALLOW`, but **`BLOCK`** for `.env*`, `.ssh`, `.aws`, `.gnupg`, `id_rsa*`, `*.pem` |
| `read_multiple_files` | `REQUIRE_APPROVAL`: it takes a `paths` array, which the regex can't inspect item by item |
| `write_file`, `edit_file`, `append_file` | `REQUIRE_APPROVAL`, and **`BLOCK`** if the path contains `..` |
| `create_directory`, `move_file`, `copy_file` | `REQUIRE_APPROVAL` |
| `*delete*`, `*remove*` | `BLOCK` (the reference server has no delete tool today; this covers forks and future versions) |
| anything else | blocked by default deny |

This was tested end to end against `@modelcontextprotocol/server-filesystem`:

```text
read notes.md                      OK      "hello from notes"
read .env                          REFUSED "Blocked by the Mont gateway: Tool "read_text_file" was blocked by a gateway policy."
write (approval, 5s timeout)       REFUSED "This tool call needed human approval and none was given in time (approval #1). It was not executed."
```

A refusal comes back to the model as a tool result with `isError: true`, so it can read the reason and recover.
It does not crash the chat.

## Why not just LM Studio's built-in confirmation?

LM Studio asks before each tool call, which is fine when you are watching the screen. Mont adds:

- **Argument rules.** An 8B model that hallucinates `../../.ssh/id_rsa` is stopped by the rule, whatever is clicked.
- **Enforcement when LM Studio runs headless.** If you serve the model through `lms server start` to a script or agent,
  there is no confirmation popup. The rules still apply because they live in the MCP server path.
- **Phone approvals with no tunnel.** Telegram long-polling or Slack Socket Mode let you approve writes from another room.
  Configure them in the admin console under **Gateway Setup → Notifications**.
- **A tamper-evident record.** Every call, allowed or refused, is a SHA-256 hash-chained row in `/Users/yourname/.mont/logs.db`.

## Tune it

- Edit `/Users/yourname/.mont/rules.json`. Changes apply on the next tool call, with no restart.
- To let writes through inside one folder automatically, add this tier to `write_file`'s `policies`, **after** the
  `no path traversal` tier. Tiers are checked in order and the first match wins, so `scratch/../` is still blocked:

  ```json
  { "name": "scratch folder", "when": [{ "field": "body.path", "op": "regex", "value": "^/Users/yourname/projects/scratch/" }], "mode": "ALLOW" }
  ```

- To generate a config for another client or server, use the
  [MCP Firewall Config Generator](https://montweel.com/tools/mcp-config-generator/).

Guide: [How to add a fail-closed permission gate to LM Studio and Ollama MCP tools](https://montweel.com/blog/lm-studio-ollama-mcp-permission-gate/)
