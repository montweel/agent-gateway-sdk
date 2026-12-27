# Mont (`agent-gateway-sdk`) — The Firewall Between AI Agents and Your APIs
[![npm version](https://img.shields.io/npm/v/agent-gateway-sdk?style=flat-square&color=cb3837)](https://www.npmjs.com/package/agent-gateway-sdk)
[![CI](https://github.com/montweel/agent-gateway-sdk/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/montweel/agent-gateway-sdk/actions/workflows/ci.yml)
[![Website](https://img.shields.io/badge/Website-montweel.com-6366f1?style=flat-square)](https://montweel.com)
[![Node.js](https://img.shields.io/badge/Node.js-%3E%3D20.17-10b981?style=flat-square)](https://nodejs.org)
[![TypeScript](https://img.shields.io/badge/TypeScript-Ready-3b82f6?style=flat-square)](https://www.typescriptlang.org/)
[![Database](https://img.shields.io/badge/Storage-Embedded%20SQLite%20WAL-f59e0b?style=flat-square)](https://www.sqlite.org/)
[![Docker](https://img.shields.io/badge/Docker-ready-0ea5e9?style=flat-square)](#deploy-with-docker)
[![License](https://img.shields.io/badge/License-Open--Core%20(See%20TERMS.md)-64748b?style=flat-square)](./TERMS.md)

![Mont Gateway Dashboard](https://montweel.com/media/dashboard.png)

**Let AI agents use your store and APIs without letting them empty it.**

Mont is a local-first, fail-closed API gateway and human-in-the-loop firewall for AI agent traffic: REST calls and MCP tool calls alike. You can use it in three ways:

- as **Express middleware** inside your app
- as a **no-code reverse proxy** in front of any backend (Python, Go, Java, Rails, Next.js…)
- as an **MCP proxy** between Claude, Cursor or your agent framework and its tools

It needs no Redis, no Postgres and no cloud account: everything lives in an embedded SQLite (WAL) database next to your app.

🌐 [montweel.com](https://montweel.com) · 🎁 [Free 90-day Pro trial key](https://montweel.com/#license-renewal) · ⚖️ [TERMS.md](./TERMS.md)

---
[![Glama Score](https://glama.ai/mcp/servers/montweel/agent-gateway-sdk/badges/score.svg)](https://glama.ai/mcp/servers/montweel/agent-gateway-sdk)

## The problem

Agents are now calling production APIs, and they fail in ways firewalls were never built for:

| What goes wrong | What it costs you | How Mont stops it |
|---|---|---|
| **Runaway loops.** An agent retries the same refund or email 400 times. | Duplicate payouts, spam, burned API budget | Rate limits per route, **duplicate-action protection**, cumulative **spending budgets** |
| **Prompt-injected refunds.** A support ticket says "refund every order", and the agent obeys. | Real money leaves the store | **Payload policies** (`amount > 100` → needs a human), **phone approvals**, **Edit & Approve**, **Lockdown** switch |
| **Blind MCP tool calls.** The model calls `delete_customer` or `export_database` because a webpage told it to. | Data loss, data exfiltration | **Default-deny MCP tool rules**, per-argument policies, **outbound response guard** |
| **"What did the agent actually do?"** | No evidence for chargebacks or audits | **Hash-chained, tamper-evident audit log** with redacted request *and* response payloads, end-user & approver attribution, CSV export, money-protected reports |

Every decision is **fail-closed**. A request reaches your API only after every check passed *and* its audit row is durably written. A database error, timeout, malformed body or policy error ends in a 4xx/503, never in a forwarded request.

---

## Quickstart

Requires **Node.js 20.17+** (or [Docker](#deploy-with-docker)). Slack **Socket Mode** needs Node.js 22+, or Node.js 20 started with `NODE_OPTIONS=--experimental-websocket`.

> **Linux:** the prebuilt binary of `sqlite3` 6.0.1 needs **glibc 2.38 or newer** (Debian 13+, Ubuntu 24.04+). On older distros such as Debian 12 or Ubuntu 22.04 it fails with `GLIBC_2.38 not found`: run `npm rebuild sqlite3 --build-from-source` after installing (needs Python 3, `make` and a C++ compiler), or use the [official Docker image](#deploy-with-docker).
>
> **`npm warn deprecated prebuild-install@7.1.3`** during install comes from the upstream `sqlite3` package and is safe to ignore.

### (a) Express middleware: inside your Node.js app

```bash
npm install agent-gateway-sdk
```

```ts
import express from "express";
import { createAgentGateway } from "agent-gateway-sdk";

const app = express();
const gateway = createAgentGateway({ port: 3000 });
await gateway.ready;                                // database open and migrated

app.use(gateway.discoveryRouter);                   // GET /.well-known/agent.json
app.use(gateway.approvalCallbackRouter);            // signed Approve / Reject links
app.use("/api/agent-admin", gateway.adminRouter);   // admin API (mount BEFORE the gateway)
app.use("/api", gateway.agentGateway);              // the firewall

app.post("/api/refund", express.json(), (req, res) => res.json({ refunded: req.body.amount })); // your routes
app.listen(3000);
```

### (b) Standalone no-code proxy: in front of any backend

```bash
npx agent-gateway-sdk start --target https://api.mystore.com
# agents call      http://127.0.0.1:8080/api/...
# admin console    http://127.0.0.1:3000/agent-admin/   (first-boot setup key is printed in the console)
```

### (c) MCP proxy: between your AI client and its tools

```bash
# stdio: put this in your MCP client config as the server "command"
npx agent-gateway-sdk mcp-stdio --data-dir ~/.mont -- npx -y @modelcontextprotocol/server-filesystem /data
# Streamable HTTP (+ legacy HTTP+SSE at /mcp/sse) in front of a remote MCP server
npx agent-gateway-sdk mcp-http --upstream http://127.0.0.1:9000/mcp
```

Use an **absolute** `--data-dir` (`/Users/you/.mont`, `C:\Users\you\.mont`) inside client JSON configs. Most MCP clients start the command without a shell, so `~` is not expanded. The [MCP Firewall Config Generator](https://montweel.com/tools/mcp-config-generator/) builds the wrapped client config, `rules.json` and a Compose file for you, all in the browser.

#### Works with local models (LM Studio & Ollama)

Mont wraps the **MCP server** (or the upstream REST API), not the LLM provider. The model on the other side makes no difference, so the same command works with a local model:

- **LM Studio:** **Program** tab → **Install** → **Edit `mcp.json`** (stored at `~/.lmstudio/mcp.json`), then use the same `mcpServers` entry you would give Claude Desktop. Starter: [`examples/lm-studio-filesystem-guard`](examples/lm-studio-filesystem-guard/).
- **Ollama:** Ollama itself does not speak MCP; the client that drives it does. Mont works with all of them: `ollama launch claude` (Claude Code on a local model, via `claude mcp add …`), [`ollmcp`](https://github.com/jonigl/mcp-client-for-ollama), Cline, Continue, Open WebUI (through `mcpo` or `mcp-http`), or your own Node / Python tool-calling loop. Starter: [`examples/ollama-mcp-telegram-approval`](examples/ollama-mcp-telegram-approval/).

Smaller local models (8B–32B) misfire tool arguments more often than frontier models: wrong paths, invented amounts, a `write` where a `read` was meant. A desktop "Allow this tool?" popup helps only while someone is watching the screen. Mont adds:

- **Fail-closed argument rules.** It checks `params.arguments` as `body.*`: a path regex, `amount <= 100`, `..` traversal. A call that matches nothing is blocked, and a value sent as text (`"250"`) is never coerced into a number.
- **Spending caps and duplicate protection**, enforced across sessions through the shared SQLite file.
- **Headless enforcement.** It works the same when the model runs behind `lms server start`, `ollama serve` or a script with no UI to click.
- **Zero-tunnel phone approvals.** Telegram long-polling or Slack Socket Mode, with no public URL or open port. The bot token stays in Mont, out of the model's context.
- **Proof.** Every call, allowed or refused, becomes a SHA-256 hash-chained row in SQLite.

Then open the admin console. **Gateway Setup** walks you through the rest without code:
- your upstream URL
- a one-click policy pack (E-commerce, FinTech, CRUD)
- phone approvals
- budgets
- business hours

**Try the disaster first:** run `npm run demo:shopify` in a clone of this repo. It shows a prompt-injected support bot refunding every order, first without Mont and then with it.

### Copy-paste starters

| Starter | What it shows |
|---|---|
| [`examples/lm-studio-filesystem-guard`](examples/lm-studio-filesystem-guard/) | LM Studio `mcp.json` (macOS/Linux + Windows): reads allowed, secret files blocked, writes need approval, deletes blocked |
| [`examples/ollama-mcp-telegram-approval`](examples/ollama-mcp-telegram-approval/) | Ollama MCP clients (`ollmcp`, `ollama launch claude`, Cline, Continue) behind `mcp-stdio`, with zero-tunnel Telegram Approve / Reject and a one-command setup |
| [`examples/express-stripe-refund-cap`](examples/express-stripe-refund-cap/) | TypeScript Express app: refunds up to $50 auto-allowed, larger ones held for a human, more than $500 blocked, a $200/hour hard budget, duplicate protection. No Redis. |
| [`examples/shopify-refund-demo`](examples/shopify-refund-demo/) | The interactive "AI refund disaster" demo |

---

## Performance & reliability

- **About 2 ms median latency:** 1.2–1.6 ms through the HTTP proxy at 50–600 req/s, and 1.9–2.5 ms with wire DLP at 50–400 req/s. A direct call without Mont took 0.1 ms.
- **900 req/s sustained** through one gateway with p95 ≤ 25 ms and p99 ≤ 50 ms, or 600 req/s with DLP scanning both directions.
- **0 errors, 0 lost audit rows and 0 leaked secrets** in 212,670 load-test requests. Every hash chain verified afterwards.
- **Batched audit writes (v2.4):** all waiting audit rows go to SQLite in one statement. That takes about 10x less of the main thread's time than one statement per row, with the same durability and hash chain.
- **15 of 16 chaos scenarios passed:** crashes, corrupt rules, and locked or broken databases all fail closed. The exception is an operating-system limit: after a `SIGKILL`, an MCP server that ignores its closed stdin keeps running.

| Workload | Load | Throughput | p50 | p95 | p99 |
|---|---|---|---|---|---|
| HTTP, enforce + audit | paced arrivals | **899 req/s** | 4.5 ms | 16.4 ms | 23.8 ms |
| HTTP + wire DLP, both directions | paced arrivals | **598 req/s** | 7.3 ms | 21.7 ms | 31.6 ms |
| MCP `tools/call` + tool pins + DLP | 10 connections | **1,257 req/s** | 7.2 ms | 13.1 ms | 16.9 ms |

Several processes can share one `logs.db`. They write to the same file, so a second process adds some throughput, a fourth hardly any more, and tail latency under a burst is higher than in the table above:

| Shared `logs.db`, burst of 25 connections per process | Combined throughput | Worst p99 | Lost or duplicate audit rows | Hash chain |
|---|---|---|---|---|
| 2 processes | 2,284 req/s | 59 ms | 0 | intact |
| 4 processes | 2,315 req/s | 237 ms | 0 | intact |

Medians of 3 runs of the shared-database scenario. The batched audit writer in v2.4 made the difference: v2.3 code measured the same way had a worst p99 of 199 ms with 2 processes and 736 ms with 4.

To use more CPU cores for more throughput, run one gateway with several workers instead (Pro and Agency). See [cluster mode](#multi-core-cluster-mode-pro-and-agency).

**What was measured:** these are end-to-end numbers (full proxy, wire DLP where listed, durable SQLite WAL persistence and SHA-256 hash chaining, with one Node.js JavaScript thread per gateway process) on a consumer laptop that also ran the load generator and the upstream, not an in-memory microbenchmark.

**In practice:** LLM reasoning and upstream API calls take 500–5,000 ms, so about 2 ms of median gateway overhead is 0.4% or less, and one local instance comfortably serves hundreds of concurrent agents.

**Reproduce it:** run `npm run benchmark` in a clone of this repo for the load test and the chaos suite (`npm run benchmark -- --full` for the longer run used here). Results vary with hardware and background load. These are from an Intel Core i5-1235U with 16 GB RAM, Windows 11 and Node 26, plugged in.

### Multi-core cluster mode (Pro and Agency)

```bash
npx agent-gateway-sdk start --target http://localhost:4000 --workers auto   # or a number, up to 64
npx agent-gateway-sdk mcp-http --upstream https://mcp.example.com/mcp --workers 4
```

`--workers <n>` runs `n` worker processes on the same port. They do the CPU work: HTTP and MCP parsing, rules, tool scanning and DLP. One more process, the primary, is the only one that opens `logs.db`. It also runs everything that must exist once: rate limits, budgets, approvals, Telegram / Slack / webhooks, license checks and the admin console.

| 128 connections | 1 worker | 2 workers | 4 workers |
|---|---|---|---|
| A: HTTP enforce + hash-chained audit | **1,985 req/s**, p95 90.2 ms, p99 115.1 ms | **2,698 req/s** (1.36x), p95 65.3 ms, p99 76.7 ms | **2,724 req/s** (1.37x), p95 69.3 ms, p99 79.4 ms |
| B: HTTP + wire DLP both ways | **1,323 req/s**, p95 148.1 ms, p99 167.8 ms | **1,650 req/s** (1.25x), p95 112.1 ms, p99 127.3 ms | **1,860 req/s** (1.41x), p95 106.1 ms, p99 124.6 ms |
| MCP tools/call + tool pins + DLP | **2,198 req/s**, p95 73.1 ms, p99 84.9 ms | **3,228 req/s** (1.47x), p95 55.4 ms, p99 62.2 ms | **3,315 req/s** (1.51x), p95 60.4 ms, p99 69.8 ms |

Medians of 3 rounds on the laptop described above, with the load generator and upstream on the same machine. Every request had one audit row, no secret leaked, and every hash chain verified. Run `npm run benchmark:cluster` to measure your own hardware. On this laptop two workers bring most of the gain. It has 2 fast and 8 slow cores, which the clients and the upstream also use, so further workers mostly land on slow ones. The primary was less than half busy with 4 workers. A server with more equal cores should gain more, but that has not been measured. At 32 connections, 2 or 4 workers brought between 0% and +50%.

- **How many:** `auto` is half of the logical CPU cores, at least 2 and at most 4. On a single core it is 1: one ordinary process, on every plan. Ask for more by number, for example `--workers 8`. You can also set `MONT_WORKERS` or `"workers"` in `config.json`. The flag wins over the variable, which wins over the file.
- **License:** more than one worker needs an active Pro or Agency license; the 7-day trial counts as Pro. Without one the gateway prints the reason and exits with code 1. It never falls back to one worker silently. `--workers 1`, the default, is free on every plan, never throttled, and runs without any cluster code. If a license ends while the cluster runs, it keeps running until the next restart.
- **Same answers everywhere:** limits and budgets are counted in one place. When an admin locks the gateway down, changes rules, approves a tool or revokes a key, the change is confirmed after all workers have it. A worker that does not answer within one second gets it as soon as it is free. Files edited by hand, and changes made by another process on the same `logs.db`, are picked up within a fraction of a second.
- **Fail-closed:** a worker forwards a request only after the primary has confirmed its audit row. If the primary is gone or takes longer than 4 seconds, the agent gets `503`.
- **Crashes:** a worker that dies is replaced at once, and with growing pauses if it keeps dying. Requests it was working on lose their connection; tool calls it was holding for approval expire. If the primary dies, all workers stop.
- **Health:** the dashboard header shows the workers. `GET /api/agent-admin/cluster` lists each one with its pid, state, restarts and audit rows, and `GET /metrics` has gauges.
- **Connections** are handed to the workers in turn on every platform. `NODE_CLUSTER_SCHED_POLICY=none` leaves it to the operating system, which can leave a worker idle.
- **Where:** `start` and `mcp-http`. `mcp-stdio` serves one client over one pipe and refuses more than one worker. Do not combine it with another process manager's cluster mode, such as pm2's.

---
## Feature & tier overview

Licenses are offline Ed25519 keys and nothing phones home. Every new install gets an instant 7-day Pro trial, and a [free 90-day Pro trial key](https://montweel.com/#license-renewal) needs no credit card.

| | **Community** (free forever) | **Pro** | **Agency** |
|---|:---:|:---:|:---:|
| Fail-closed firewall, reverse proxy, MCP proxy (stdio, Streamable HTTP, legacy SSE) | ✅ | ✅ | ✅ |
| Route rules, wildcard rules, payload policies, rate limits | ✅ | ✅ | ✅ |
| **Spending Budgets** & duplicate-action protection | ✅ | ✅ | ✅ |
| Approval queue + dashboard approvals, signed approval links | ✅ | ✅ | ✅ |
| Lockdown / Approval-only switch, business hours, alerts & daily digest | ✅ | ✅ | ✅ |
| PII & secret scrubber, outbound response guard, CSV export | ✅ | ✅ | ✅ |
| **In-flight redaction (DLP)**: secrets & PII masked in requests and responses, HTTP and MCP | ✅ | ✅ | ✅ |
| Shadow (dry-run) rules & Policy Time-Machine replay | ✅ | ✅ | ✅ |
| **Monitor mode** (dry run for the whole gateway or one rule) | ✅ | ✅ | ✅ |
| **Hash-Chained Audit Ledger**: every row chained | ✅ | ✅ | ✅ |
| **Compliance audit trail**: response capture, custom redaction keys, end-user & approver attribution | ✅ | ✅ | ✅ |
| **Industry compliance templates** (Fintech, Retail, Travel, Custom) | ✅ | ✅ | ✅ |
| **Auditor Evidence Pack** (attestation report + checksummed JSON bundle) | — | ✅ | ✅ |
| Hash-Chained Audit Ledger: one-click integrity **verification** | — | ✅ | ✅ |
| **Zero-Tunnel Telegram / Slack Approve & Reject** buttons & Telegram bot commands | ✅ 1 channel: Telegram bot/chat **or** Slack Socket Mode, on the single workspace | ✅ Telegram **and** Slack | ✅ Telegram **and** Slack |
| **Edit & Approve** (change a payload before it runs; API and chat) | — (`403`) | ✅ | ✅ |
| Compensating rollback webhook on Revoke | — | ✅ | ✅ |
| Agent discovery manifest (`/.well-known/agent.json`), unknown-endpoint report, approval idempotency | ✅ | ✅ | ✅ |
| Credential masking in the admin API & dashboard (Show / Copy for admins) | ✅ | ✅ | ✅ |
| **Multi-Workspace** (one install, many client stores) | 1 workspace | 3 workspaces | 25 workspaces (or as licensed) |
| **All-Clients Overview** dashboard | — | — | ✅ |
| **Multi-workspace / per-client Telegram chat / Slack channel** approval routing | — | — (all workspaces use the main chat) | ✅ |
| **[Multi-core cluster mode](#multi-core-cluster-mode-pro-and-agency)** (`--workers`) | 1 process, never throttled | ✅ | ✅ |
| Agent API keys | 2 | 500 | 500 |
| Team accounts (Admin / Read-only auditor), SSO header trust, Prometheus metrics, 7-day analytics | — | ✅ | ✅ |
| Price | $0 | $30/mo or $250/yr | [montweel.com](https://montweel.com) |

Activate a key in **Gateway Setup → License & Plan** and it takes effect immediately. You can also set `MONT_LICENSE_KEY`, or pass `licenseKey` to `createAgentGateway()`. If a license lapses, paid features switch off cleanly. Workspaces beyond the plan are refused (`402`), and their traffic is never forwarded unguarded.

A paid admin endpoint called without the right plan answers **`402 Payment Required`** with `proRequired: true` (plus `agencyRequired: true` for Agency-only features), the `feature` name and an `upgradeUrl`, so clients can show an upgrade prompt. The one exception is **Edit & Approve**: a Community `POST /approvals/:id/decide` that carries `modifiedBody` / `modifiedQuery` (or `decision: "EDIT_APPROVE"`) is refused with **`403 Forbidden`** (`feature: "payloadPatching"`, `proRequired: true`) and the pending approval is left untouched, so it can still be approved or rejected as is. Turning on both Telegram polling and Slack Socket Mode on Community is refused with `402` (`feature: "maxPhoneApprovalChannels"`). An invalid or forged key never unlocks anything. Free 90-day trial keys are limited to one per machine and must be activated within 100 days of first install.

---

## How it protects you

### 1. Rules: default deny, decided per route and per payload

Rule keys are `"/api/x"` (any method), `"POST /api/x"` (one method), or wildcards such as `"POST /api/*refund*"`. MCP tools use the pseudo-method `MCP` (`"MCP /api/mcp/tools/refund_order"`). A request that matches no rule is **blocked**.

| Mode | Effect |
|---|---|
| `ALLOW` | Forward to your API |
| `REQUIRE_APPROVAL` | Hold until a human approves (expires after 24 h) |
| `BLOCK` | Refuse with 403 |
| `SHADOW_BLOCK` / `SHADOW_APPROVAL` | **Dry run:** forward, but log what the rule *would* have done |

**Payload policies** inspect `body.*`, `query.*` and `headers.*` with `> < >= <= === !== contains in regex exists`. The first matching tier wins. Numbers are never coerced (`"250"` is not 250), and routes whose policies read the body only accept JSON.

```json
"POST /api/refund": {
  "mode": "REQUIRE_APPROVAL",
  "rateLimit": 30,
  "policies": [
    { "name": "small", "when": [{ "field": "body.amount", "op": "<=", "value": 100 }],  "mode": "ALLOW" },
    { "name": "huge",  "when": [{ "field": "body.amount", "op": ">",  "value": 1000 }], "mode": "BLOCK" }
  ],
  "budget": { "field": "body.amount", "max": 300, "windowMinutes": 60, "per": "global", "onExceed": "REQUIRE_APPROVAL" },
  "dedupe": { "fields": ["body.orderId"], "windowMinutes": 1440, "onDuplicate": "BLOCK" }
}
```

- **Spending budgets** cap the *total* an agent can move on its own. Twenty $90 refunds all pass an "≤ $100" tier; a $300/hour budget stops the fourth. Budgets can be global or per agent, are stored in SQLite, and are race-free under bursts. A missing or text amount counts as over budget.
- **Duplicate protection** refuses (or holds) a second action with the same field values while the first is allowed, waiting or done. A rejected attempt doesn't block a legitimate retry.
- **Starter policy packs** (E-commerce & Shopify, Stripe & FinTech, Internal CRUD) install in one click.

#### Monitor mode (dry run)

See what your rules *would* do on live traffic before you enforce them. Every rule, budget and rate limit is evaluated, but the request is forwarded and logged as `WOULD_BLOCK` or `WOULD_REQUIRE_APPROVAL`, with the rule and the reason.

> **Warning:** gateway-wide monitor mode bypasses default-deny and rule blocks. Endpoints and tools you never listed are forwarded too. The startup log and a banner on every dashboard tab say so.

| Set it with | Scope |
|---|---|
| `"policyMode": "monitor"` or `"enforce"` on a rule | that rule only; always wins |
| `--monitor` (`start`, `mcp-http`, `mcp-stdio`) or `createAgentGateway({ mode: "monitor" })` | the gateway, until restart |
| `MONT_MODE=monitor` | the gateway |
| `"mode": "monitor"` in `config.json` | the gateway |

The first one that is set wins, top to bottom; the default is `enforce`. To test one new rule while everything else stays enforced:

```json
"POST /api/refund": { "mode": "BLOCK", "policyMode": "monitor" }
```

- **Always enforced:** lockdown, approval-only mode, blocked callers, agent keys, workspace and license checks, malformed or oversized requests (including non-JSON bodies on payload-policy routes), the response guard, and fail-closed errors. Business hours are simulated.
- **Approval-only mode** holds every write even in monitor mode, including writes whose rule says `BLOCK`. A human can release them.
- **Budgets** count what enforce mode would have counted. A request that would have been stopped is forwarded but not added to the budget; its amount is reported separately (`moneyMonitored` in `GET /protection/summary`).
- **Filters:** `GET /logs?status=WOULD_BLOCK`, `status=WOULD_REQUIRE_APPROVAL`, or `shadow=1` for every dry-run hit. `SHADOW_*` rules work as before (logged as `ALLOWED` with a shadow marker).
- **Upgrading from 2.2 or older:** `logs.db` is migrated on first start and existing rows keep their hashes. Restart *every* gateway process that shares the data folder before using monitor mode. An older process does not know the `policy_mode` column and could seal a monitor row with a hash that fails verification; for the same reason, a ledger with monitor rows does not verify after downgrading.

### 2. Humans in the loop, from anywhere

- **Approval queue with a payload inspector.** You see the redacted body and query, high-risk fields flagged (`amount`, `email`, `destination`…), the caller's key, IP and User-Agent, and the **Agent's Justification**: taken from the `x-mont-justification` header (or the older `x-agent-reason`), the MCP `params._meta["mont/justification"]`, or a `justification` / `reason` / `summary` field in the payload. Telegram and Slack show it directly above the Approve / Reject buttons.
- **Zero-LLM daily digest.** `GET /api/agent-admin/audit/digest` (or **View Daily Digest** in the dashboard) gives one plain-English sentence for the last 24 hours: actions processed, risky calls blocked, the estimated dollars prevented (from `amount` / `price`), and how many approvals are waiting. It is computed by a local SQLite query; nothing is sent anywhere.
- **Phone approvals:**
  - *Zero-tunnel (every plan):* Telegram inline Approve / Reject buttons via outbound long-polling, or Slack buttons via Socket Mode. No public URL, ngrok or open port. Community runs one of the two (a Telegram bot/chat **or** a Slack Socket Mode app) for its single workspace; Pro and Agency run both. Every alert also carries an **Edit & Approve** button; on Community, tapping it only shows the tapper a "requires Mont Pro" notice and changes nothing.
  - *Signed links:* Slack, Telegram or a custom webhook with HMAC-signed Approve / Reject links. Links open a confirmation page, so chat link previews can't approve anything.
- **Edit & Approve (Pro, Agency, Trial).** Lower a hallucinated `"amount": 250` to `50`, fix an address, change a query parameter, or edit MCP tool arguments, then approve. From the dashboard, or straight from your phone with no tunnel:
  - *Slack (Socket Mode):* **Edit & Approve** opens a modal pre-filled with the JSON payload. Invalid JSON, or an edit a rule or spending budget refuses, is shown inline and the modal stays open. On success the request runs and the alert is updated to "Edited & Approved by …".
  - *Telegram (polling):* **Edit & Approve** sends a `ForceReply` prompt with the JSON in a copyable block. Reply to it with the edited JSON (or `cancel`). Only the approver who tapped, in the authorized chat, can submit; the prompt expires after 10 minutes. On success the alert's buttons are removed and it is marked "Edited & Approved".
  - Payloads too large for a Slack modal (~2,900 characters) or a Telegram message (4,096) get a notice to edit them in the dashboard instead.
  - Fields you didn't touch keep their *real* values, even the ones shown masked.
  - The rule is re-checked against your edit, and an edit can't push spend past a hard (`onExceed: "BLOCK"`) spending budget.
  - The edited body goes out with a fresh `Content-Length`.
  - The original and modified payloads are both audited (redacted).
- **Exactly-once decisions.** Every approval is decided once. A second decision (or a simultaneous approve + reject from two phones) gets *"Action already taken"* and changes nothing. Past the 24 h window an action becomes `EXPIRED` and can no longer be approved.
- **Revoke & Block Caller.** On any approved action, this blocks the agent key and/or IP, auto-rejects its queued requests, and (Pro) calls your **compensating rollback webhook** (HMAC-signed, idempotency key included).
- **Emergency switch.**
  - **Lockdown** refuses every agent request (nothing waiting can be approved).
  - **Approval-only** holds every write and lets reads through.
  - Flip it from the dashboard, the API or Telegram (`/lockdown`, `/approvalonly`, `/resume`, `/status`, `/pending`). Every gateway process sharing the database follows within about 2 seconds.
- **Business hours.** Outside your opening hours (time-zone and DST aware), writes wait for a human.
- **Alerts & daily digest.** You're told about attack bursts, budgets reached and mode changes, and get a morning summary of money protected vs executed. Each alert is sent once, even across processes.

### 3. MCP tool-call firewall

Every JSON-RPC `tools/call` gets the same rules, payload policies (on `params.arguments` as `body.*`), budgets, approvals and audit trail.

```json
"MCP /api/mcp/tools/search_orders": { "mode": "ALLOW" },
"MCP /api/mcp/tools/refund_order":  { "mode": "REQUIRE_APPROVAL",
  "policies": [{ "when": [{ "field": "body.amount", "op": "<=", "value": 100 }], "mode": "ALLOW" }] },
"MCP /api/mcp/tools/*delete*":      { "mode": "BLOCK" }
```

- Unlisted tools are blocked. HTTP rules such as `/api/*` never apply to MCP tools.
- Refusals come back as tool results with `isError: true`, so the model can read why.
- A call that needs approval is held open until a human decides. If the wait times out or the agent disconnects, the call expires and can never run later.
- **Transports:**
  - stdio: `mcp-stdio`
  - Streamable HTTP: `mcp-http`
  - legacy HTTP+SSE for older clients: `GET /mcp/sse` + `POST /mcp/messages?sessionId=…`
- **Tool definitions are pinned and scanned** before your agent sees them: see [Tool poisoning and rug pulls](#tool-poisoning-and-rug-pulls).
- **Programmatic use:** `createMcpHttpProxy(gateway, { upstreamUrl })`, `startMcpStdioProxy(gateway, { command, args })`, or `gateway.mcp.check(...)`.

#### Tool poisoning and rug pulls

An MCP server tells your agent what its tools do, and the agent believes it. A server can hide instructions in a description ("tool poisoning"), or serve a harmless definition first and swap it later (a "rug pull"). Mont checks every tool list, on every transport and every plan, before the client sees it. The checks are local and deterministic: no LLM, no network.

```json
"mcpSecurity": {
  "rugPull": { "trustOnFirstUse": true, "onChange": "quarantine" },
  "toolPoisoning": { "action": "quarantine" }
}
```

These are the defaults; an existing `config.json` needs no change. They can also be set with `POST /config`.

**Pinning.** Each tool's `name`, `title`, `description`, `inputSchema`, `outputSchema` and `annotations` are hashed (SHA-256 of canonical JSON, so key order does not matter; array order does). With `trustOnFirstUse: false`, no tool is visible or callable until an admin approves it.

`onChange` decides what happens when a pinned definition changes:

| `onChange` | Agent sees the new definition | Calls | Which definition is pinned afterwards | You get |
|---|---|---|---|---|
| `quarantine` (default) | no, the tool disappears from the list | blocked | the old one, **until an admin approves** the new one | alert + audit row |
| `alert` | yes | allowed by your rules | the old one; the tool stays `flagged` | alert + audit row |
| `approve` | yes | allowed by your rules | **the new one, at once, with no human** | audit row only |

- Use `approve` only for servers you control: it records changes, it does not stop them. A new definition that looks poisoned is never re-pinned automatically; `toolPoisoning.action` handles it.
- A quarantine stays until someone approves, even if the server goes back to the old definition.
- A call held for approval is refused at release if the tool's definition changed while it waited, whichever `onChange` you use.

**Scanning.** Every string and property name is checked, at any depth (`$defs`, `items`, `anyOf`, `additionalProperties`, enums, defaults, examples…).

- *Acted on:* invisible, bidirectional and Unicode tag characters (except where emoji, Persian or Indic text needs them); tags such as `<IMPORTANT>` or `<system>`; HTML comments with directives; "ignore previous instructions"; "do not tell the user"; references to `~/.ssh`, `.aws/credentials`, `.env`, `id_rsa` or `/etc/passwd`.
- *Also acted on:* two different definitions under one name in the same list. All copies are quarantined together, and they cannot be approved until the server is fixed.
- *Only flagged:* wording honest servers use too, such as "before calling this tool" or a mention of another server's tool.

| `toolPoisoning.action` | Effect |
|---|---|
| `quarantine` (default) | the tool is hidden and its calls are blocked |
| `sanitize` | hidden characters, tags and comments are removed from titles and descriptions. If anything suspicious is left (plain sentences, names, enum values), the tool is quarantined |
| `monitor` | logged as `WOULD_BLOCK` and forwarded |

**Reviewing.** Open **MCP Tools** in the dashboard, or use the CLI while the gateway runs:

```bash
npx agent-gateway-sdk tools list
npx agent-gateway-sdk tools diff "<server-id>" <tool>
npx agent-gateway-sdk tools approve "<server-id>" <tool> --hash <hash>
```

An approval names the exact hash you reviewed, so a definition that changes in between is not approved. Approving a flagged definition accepts its findings for that hash only.

- **Monitor mode** (`--monitor`, `MONT_MODE`, or `policyMode` on the tool's rule) covers both features: the tool and its calls are forwarded, and the audit log says `WOULD_BLOCK`. Nothing is re-pinned, so a change seen in monitor mode is quarantined once you enforce. **Lockdown still blocks every call.**
- **Audit.** Pins, changes, detections and approvals are `TOOL_EVENT` rows (not counted as requests). Every `tools/call` row records `tool_schema_hash`, the definition active at that moment. Both are part of the hash chain, the CSV and the evidence pack.
- **Server identity.** Pins belong to a server, identified by its command and arguments or its URL (hashed, never stored in clear). If those change, its tools count as new; set `--server-id <name>` to keep the pins.
- **Upgrading.** Restart *every* gateway process that shares the data folder. An older process does not know the `tool_schema_hash` column and could seal a row with a hash that fails verification.
- **Not covered:** the server's `instructions`, prompts, resources and tool results. A scanner like this catches known patterns, not every possible wording, so keep approval rules on tools that matter.

### 4. Data protection in both directions

- **Deep PII & secret scrubber.** Nothing is stored in SQLite or sent to Slack, Telegram or webhooks without passing through it. It walks every level of nested JSON.
  - *Always removed:* auth headers, cookies, passwords, tokens, API keys (Stripe, GitHub, Slack, AWS, OpenAI/Anthropic, JWT…) and Luhn-valid card numbers.
  - *Masked by default:* emails and phone numbers.
  - *Your own keys:* add field names to `audit.redactKeys` (or **Settings → Audit & PII Redaction**). They match the whole key, ignoring case, `_`, `-` and `.`, so `credit_card` also catches `creditCard`, but `key` does not catch `monkey`.
  - Rules still evaluate the real values, and approved requests replay from an AES-256-GCM encrypted original.
- **Response Guard — API → Agent** (opt-in). Mont inspects what your API or MCP tool sends *back* before the agent sees it.
  - **Bulk dumps:** a JSON array longer than your limit (e.g. 1,000 customer rows) is withheld with `502 Response Policy Violation`, or truncated.
  - **Secrets:** they are scrubbed in-flight, or the response is withheld.
  - It works in proxy mode, middleware mode and on every MCP transport.

#### In-flight redaction (DLP)

The scrubber above cleans what Mont *stores*. In-flight redaction cleans what is *sent*: secrets and PII are masked in agent requests before your API or MCP server sees them, and in responses before the agent sees them. It runs locally, needs no extra packages, works on every license tier and is **off by default**. For requests, switch it on in the dashboard (**Gateway Setup → Request Secret Guard — Agent → API**). For both directions, use `config.json` (or `POST /config`):

```json
"redaction": {
  "enabled": true,
  "directions": { "outbound": true, "inbound": true },
  "action": "redact",
  "detectors": { "email": true, "ssn": false },
  "customPatterns": [{ "name": "EMPLOYEE_ID", "regex": "EMP-\\d{6}", "replacement": "[EMPLOYEE]" }],
  "allowlistPatterns": ["sk_test_.*"],
  "exemptHeaders": ["authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token"]
}
```

`outbound` means agent to API / tool; `inbound` means the response. Leave out any key to keep its default.

| `action` | What happens to a payload with a match |
|---|---|
| `redact` (default) | the value becomes a placeholder such as `[REDACTED:AWS_ACCESS_KEY]`, and the payload goes on |
| `block` | the request is refused with `403`, or the response withheld with `502`. The error names the detector and the field, never the value |
| `monitor` | nothing changes; the match is logged as `WOULD_REDACT` |

Gateway-wide or per-rule [monitor mode](#monitor-mode-dry-run) makes redaction a dry run too, logged as `WOULD_REDACT` or `WOULD_BLOCK`. Lockdown still blocks everything.

| Detector | Default | Finds |
|---|---|---|
| `openaiKey`, `anthropicKey`, `stripeKey`, `githubToken`, `slackToken`, `awsAccessKey` | on | keys and tokens in the provider's own format |
| `jwt`, `privateKey` | on | JSON Web Tokens, PEM private keys |
| `bearerToken`, `credentialAssignment` | on | `Bearer <token>`; `password=…`, `api_key=…` and similar in text |
| `creditCard` | on | card numbers with a card network's prefix **and** a valid Luhn checksum |
| `ssn` | on | US Social Security numbers written `123-45-6789` |
| `email`, `phone` | off | email addresses, phone numbers |

**What is scanned**

- **HTTP requests:** JSON, form (`application/x-www-form-urlencoded`) and text bodies, the path, query values and headers. `exemptHeaders` go through unchanged because the upstream needs them; they are still masked in the audit log. `Content-Length` is recalculated.
- **HTTP responses:** JSON, text and event streams, also when compressed with gzip, brotli or deflate, plus headers. A masked response is sent uncompressed with a new `Content-Length`, without the original `ETag`. Images, audio, video, PDF and `application/octet-stream` are passed on without scanning. In Express middleware mode, headers are held back until the body has been checked, even after `writeHead()`.
- **MCP:** `tools/call` arguments, and results (`text` content, `structuredContent`, errors) on every transport, including batches and SSE.
- **Held requests** are stored masked, so the masked version is what runs after approval. An approver's edits are scanned as well. In monitor mode the encrypted original is kept.

**When something cannot be scanned**, Mont does not let it through, except in a dry run:

- Multipart uploads, binary request bodies and unknown encodings get `415` while outbound redaction is `redact` or `block`.
- Payloads over 10 MB, nested deeper than 100 levels, or on which a custom pattern runs for more than about 100 ms are refused or withheld. Request bodies keep the normal 1 MB limit.
- An invalid regex or action gives `400` on `POST /config`. In a hand-edited file, the bad entry is reported on the console and skipped, everything else keeps running, and a bad action counts as `redact`.

**Audit.** The row records the direction, detector, field path and number of matches, for example `{"detector":"AWS_ACCESS_KEY","path":"$.note","count":1}`. The matched value is never stored. The record is part of the hash chain, the CSV, the evidence pack and the row details in the dashboard. A match in a response adds its own row: `RESPONSE_SCRUBBED`, `RESPONSE_BLOCKED`, `WOULD_REDACT` or `WOULD_BLOCK`.

**Limits to know about**

- A JSON *number* that is a card number becomes a string placeholder. A tool with a strict `outputSchema`, or an API that expects a number, may reject it.
- About 1 in 10 random 16-digit IDs that start like a card number also pass the Luhn check. Add your ID format to `allowlistPatterns`; a pattern must match the whole value.
- JSON fields are not masked because of their name alone: `{"password": "hunter2"}` is sent as is, or login calls would break. The audit log still masks it.
- Rewriting a JSON body can round integers above 2^53. Bodies without a match are sent byte for byte.
- In `redact` mode a match in the URL path is masked only in the log, because a changed path would be a different endpoint. `block` refuses it.
- Percent-encoding is undone in query strings, paths and form bodies, also when applied several times, but not inside JSON or plain text.
- A secret split across two events of a stream is not recognised.
- MCP `resources/read`, `prompts/get` and tool descriptions are not covered yet.

**Upgrading:** `logs.db` is migrated on first start and existing rows keep their hashes. Restart *every* gateway process that shares the data folder before you turn redaction on. An older process does not know the `redaction` column and could seal a row with a hash that fails verification.

### 5. Proof: a tamper-evident audit ledger
- **Cryptographic hash chain.** Every audit row is chained with SHA-256:
  `row_hash = SHA-256(prev_hash + id, timestamp, caller, route, decision, redacted request, …, end user, approver, redacted response)`.
  - **Verify Audit Ledger** (Pro; Audit Logs page, or `GET /audit/verify`) re-hashes the chain and pinpoints any edited, deleted, inserted or truncated row.
  - Retention pruning keeps the chain verifiable.
  - Several gateway processes can share one database safely. Upgrade them together: one older than v2.3 can break the chain for all of them.
  - The daily digest carries the chain head, giving you an off-box copy.
  - Ledgers sealed by older versions still verify after upgrading.
- **Request and response capture.** Each audit row keeps the redacted request (body, query, headers). With `audit.capturePayloads` on (the default), it also keeps the redacted **upstream response**: status, content type and body, up to 64 KB. That includes the response to an approved, replayed request.
  - The response is sealed into the same hash chain. A row waits (up to 45 s) for its response before it is sealed.
  - Bodies are redacted *before* they are truncated, so a large payload cannot leak a secret by being cut mid-object.
  - Redaction runs after the response has gone out, so it adds no latency.
  - Event streams, and binary or compressed bodies, are noted but not stored. So are responses over 1 MB.
- **End-user attribution** (`end_user`). Agents name the human they act for in the SSO user header (`x-forwarded-user` by default).
  - **Verified** when the request also carries the SSO shared secret (`x-gateway-sso-secret`, with *Trust identity proxy headers* on). This means your identity proxy vouched for the user.
  - **Unverified (agent-claimed)** otherwise. The dashboard badges the two differently, the CSV marks them `verified` or `agent-claimed`, and the flag is part of the hash.
  - It is recorded only; it never grants access.
- **Approver attribution** (`approved_by`). The admin who released a held action is recorded on its `APPROVED` row: the signed-in account, or the SSO identity once the shared secret has checked out. The end user follows the action from its queued row to that decision row.
- **Row details.** Expand any row in **Audit Logs** to see the redacted request and response, the end user and approver, and the row's ledger hash (`GET /logs/:id`).
- **Filters.** Audit logs filter by status, method, path (contains or exact), request / approval id (`#736` from Telegram), user agent, date range, shadow hits (`shadow=1`) and **unknown endpoints** (`unknown=1`: calls that matched no rule and were refused by default deny, with their payload, so you can see what agents are trying to reach). The CSV export uses the same filters.
- **Industry compliance templates.** Pick a preset in **Settings → Audit & PII Redaction**, or call `POST /compliance/apply-template`.

  | Template | Frameworks | Adds redaction for | Suggested approval rules |
  |---|---|---|---|
  | Fintech & Banking | PCI-DSS, SOC2 | `cvv`, `pan`, `iban`, `swift`, `routing_number`, `account_number`, `ifsc`, `tax_id`, `ssn`… | transfers, payouts, refunds, deletes |
  | Retail & E-Commerce | GDPR, CCPA | `card_number`, `billing_address`, `shipping_address`, `phone_number`, `gift_card_code`, `dob`… | refunds, price changes, discounts, customer deletes |
  | Travel & Hospitality | GDPR, PCI-DSS | `passport_number`, `pnr`, `ticket_number`, `visa_number`, `national_id`, `frequent_flyer_id`… | cancellations, booking changes, ticket issuance |
  | Custom | your tags (SOC2, HIPAA, ISO 27001…) | your keys | none |

  - Templates only ever *add*. Their keys are merged into `audit.redactKeys`, and nothing is removed.
  - With `includeRules: true`, their `REQUIRE_APPROVAL` rules are added to the selected workspace, but never over a rule you already have. A route you explicitly block stays blocked.
- **Auditor Evidence Pack** (Pro; **Export Auditor Pack** on the Audit Logs page, or `GET /audit/export-pack?format=report|json&from&to&agentName&endUser`). It is one download for your auditor:
  - **Attestation report (`.md`):** audit scope, a live ledger-integrity certificate (pass/fail, rows verified, genesis and latest hash), the policy and redaction snapshot (secrets omitted), summary metrics per agent and per verified vs agent-claimed end user, and the scoped transaction table.
  - **JSON evidence bundle (`.json`):** the same data with every row and full hashes, plus `bundleSha256`. That is the SHA-256 of `JSON.stringify({ metadata, ledgerVerification, policySnapshot, summary, logs })`, so anyone can confirm the file was not changed after download. It is a checksum, not a signature. For proof against the gateway itself, compare the ledger head hash with the one in the daily digest.
- **Money protected** shows how much agents tried to move and were stopped, next to what was executed.
- **CSV export** for accounting and chargeback disputes (formula-injection safe).
- **Shadow rules & Policy Time-Machine.** Try a policy as `SHADOW_*` on live traffic, or click **Test Rules Against History**. The last N real requests are replayed through your rules, including rate limits, budgets and duplicate protection, and you see exactly which ones would now be blocked, held or rate-limited.

### 6. Agencies: many client stores, one install (Agency)

Each **workspace** has its own rules, budgets, upstream URL, emergency switch, business hours, approval chat or Slack channel, and `mws_…` API key. That key is required by default, so one client's agent can never act on another client's store.

| Agents select a workspace with | Example |
|---|---|
| Path prefix | `POST /api/w/acme/refund` (forwarded upstream as `/api/refund`) |
| Header | `x-mont-workspace: acme` |
| Bearer key | `Authorization: Bearer mws_…` |

- **Dashboard:** a **Workspace Switcher** in the top bar (Pro and Agency) and, on Agency, an **All Clients Overview** (`GET /workspaces/overview`) with mode, money protected, refusals, waiting approvals and shadow hits per client.
- **Approvals per client (Agency):** each client's approvals go to its own Telegram chat or Slack channel, a button tapped in the wrong chat is refused, and a client's chat can run bot commands for that client only. On Pro, every workspace's approvals go to the main chat / channel.
- **Key rotation:** `POST /workspaces/:slug/rotate-key` issues a new `mws_…` key and retires the old one.
- **MCP:** `mcp-http --workspace <slug>`, `/w/<slug>/mcp`, or `mcp-stdio --workspace <slug>`.

### 7. Access control & identity

- **Agent API keys.** Create `agk_…` keys in **Settings → Agent Keys** (2 on Community, 500 on Pro). Agents send them as `x-agent-key` or `Authorization: Bearer agk_…`. The raw key is shown once; only its SHA-256 is stored. Every audit row, budget (`per: "agent"`) and blocklist entry is tied to the key.
- **Caller blocklist.** Agent keys and IPs blocked from **Revoke & Block Caller** are listed under `GET /blocked-callers` and can be unblocked there.
- **Team accounts (Pro).** The owner account is created on first boot with the setup key. Add **Admin** and **Read-only auditor** users, reset passwords and change roles in the **Team** tab. Auditors can read everything but change nothing.
- **Static tokens.** `ADMIN_TOKEN` / `VIEWER_TOKEN` for CI/CD and read-only automation.
- **SSO (Pro).** Trust `x-forwarded-user` / `x-forwarded-role` from an identity proxy that also sends the shared `x-gateway-sso-secret` (see [Behind an SSO / OAuth2 proxy](#deploy-with-docker)).
- **Credential masking.** Bot tokens, webhook URLs, signing secrets and the SSO shared secret are always masked in `GET /setup` and `GET /config`, even for admins. Read-only users don't see webhook URLs at all. Saving a form that still holds the masked values keeps the stored secrets. Admins can reveal or copy one credential at a time with `GET /secrets/:field` (allow-listed fields only, never cached). The Auditor Evidence Pack never contains a credential.
- **Agent discovery.** `GET /.well-known/agent.json` publishes the endpoints agents may call (`ALLOW` and `REQUIRE_APPROVAL` rules), their descriptions and rate limits. Blocked routes are not listed.

### 8. Observability

- **Analytics** (`GET /logs/analytics?window=24h|1w`): decisions over time, pending approvals and top agents. The 7-day window is Pro; Community falls back to 24 h.
- **Prometheus metrics** (Pro): `GET /metrics` on the admin API. Scrapers can authenticate with `Authorization: Bearer <VIEWER_TOKEN>`.
- **Test notifications:** `POST /setup/test-notification` checks your Telegram / Slack / webhook settings.

---

## Deploy with Docker

The official image is **`ghcr.io/montweel/agent-gateway`** (`linux/amd64` and `linux/arm64`). Tags: `latest`, `<major>.<minor>` (e.g. `2.4`) and the exact version (e.g. `2.4.1`).

Copy [`docker-compose.yml`](docker-compose.yml) next to your other services, then:

```bash
docker compose up -d
```

`docker-compose.yml` runs the standalone proxy with these defaults:
- the agent-facing proxy on **:8080** (`8080:8080`)
- the admin console on **127.0.0.1:3000** only (`127.0.0.1:3000:3000`)
- data in the named volume `mont-data`, mounted at **/data**: the SQLite WAL database, rules, config and audit log. It survives restarts and upgrades.
- the license install anchor in the named volume `mont-anchor`, mounted at `/home/node/.montweel`
- a non-root user, a read-only root filesystem and no Linux capabilities
- a health check on `GET /api/agent-admin/auth/status` (admin port), which returns 200 once the database is ready

To run it next to existing containers:
1. Join their network (see the commented `networks:` block).
2. Set your API with `UPSTREAM_URL: "http://your-api:4000"` in `environment:`, or in the console under Gateway Setup. If you set `UPSTREAM_URL`, it is applied on every start and overrides the console value.

On first boot, `docker compose logs mont` shows the setup key, or you can set `SETUP_TOKEN`.

**Upgrade:** `docker compose pull && docker compose up -d`. Your data stays in the volumes.

Without Compose:

```bash
docker run -d --name mont --restart unless-stopped \
  -p 8080:8080 -p 127.0.0.1:3000:3000 \
  -v mont-data:/data -v mont-anchor:/home/node/.montweel \
  -e UPSTREAM_URL=http://your-api:4000 \
  ghcr.io/montweel/agent-gateway:latest
```

To build locally, uncomment `build: .` in `docker-compose.yml` and run `docker compose up -d --build`, or run `docker build -t agent-gateway:dev .`.

The image is a multi-stage build on Node 22 (Debian trixie-slim, glibc, for the native `sqlite3` driver). It runs `node /app/dist/cli.js start --data-dir /data` under `tini`. In the container these are set: `HOST=0.0.0.0`, `PORT=8080`, `ADMIN_HOST=0.0.0.0`, `ADMIN_PORT=3000`, `NODE_ENV=production`. Limit exposure with the published ports, not these variables.

**Releases:** pushing a `v*` git tag (for example `v2.1.0`) runs `.github/workflows/docker.yml`. It publishes `2.1.0`, `2.1` and `latest` to GHCR using the built-in `GITHUB_TOKEN`. You can also start it by hand from the Actions tab (*Run workflow*). Publishing a GitHub Release then runs `publish.yml` (npm, with provenance) and `mcp-registry.yml`. The second publishes [`server.json`](server.json) to the [Official MCP Registry](https://registry.modelcontextprotocol.io) as `io.github.montweel/agent-gateway-sdk`, using GitHub OIDC with no secrets. `npm version patch|minor|major` keeps `server.json` in step with `package.json` automatically.

**Other hosts:** Mont runs anywhere Node does: AWS ECS/EC2, Render, Fly.io, Railway, Kubernetes or a VPS. Mount a persistent volume for the data folder.

**Behind an SSO / OAuth2 proxy (Pro):**
1. Enable *Trust identity proxy headers* in Settings.
2. Have the proxy send `x-forwarded-user`, `x-forwarded-role` and the generated `x-gateway-sso-secret`.
3. Keep the admin listener on a private interface.

---

## Configuration

| Variable | Purpose | Default |
|---|---|---|
| `PORT` / `HOST` | Agent-facing listen port / bind address (`0.0.0.0` in containers) | `8080` (CLI) / `127.0.0.1` |
| `ADMIN_PORT` / `ADMIN_HOST` | Admin API + dashboard listener | `3000` / `127.0.0.1` |
| `UPSTREAM_URL` | (`start`) upstream API to protect, same as `--target`; saved to `config.json` on every start | unset (Setup tab value) |
| `TRUST_PROXY` | `true` behind exactly one reverse proxy (client IPs from `X-Forwarded-For`) | off |
| `CORS_ORIGINS` | Browser origins allowed to call the admin API | dev: `http://localhost:5173` |
| `SETUP_TOKEN` | First-boot setup key (create the owner from another machine) | random, printed at startup |
| `ADMIN_TOKEN` / `VIEWER_TOKEN` | Static tokens for CI/CD and read-only automation | unset |
| `MONT_LICENSE_KEY` | `MONT-V2.…` Pro / Agency key (or a v1 `MONT-…` Pro key) | unset |
| `MONT_WORKERS` | (`start`, `mcp-http`) worker processes, a number or `auto`, same as `--workers`. More than 1 needs Pro or Agency | `1` |
| `MONT_AGENT_KEY` | (`mcp-stdio`) the local client's `agk_…` agent key or `mws_…` workspace key | unset |

**Audit settings** (`config.json`, or **Settings → Audit & PII Redaction**):

```json
"audit": {
  "capturePayloads": true,
  "redactKeys": ["password", "token", "authorization", "credit_card", "ssn", "secret", "key"],
  "activeTemplate": "fintech",
  "complianceFrameworks": ["PCI-DSS", "SOC2"]
}
```

**In-flight redaction** (`"redaction"` in `config.json`): see [In-flight redaction (DLP)](#in-flight-redaction-dlp).

**SDK options** (`createAgentGateway({...})`):
- `port`
- `rulesPath`, `configPath`, `dbPath`
- `adminPort`, `adminHost`
- `adminToken`, `viewerToken`, `setupToken`
- `dbOperationTimeoutMs`
- `licenseKey`, `licenseAnchorFile`
- `telegramApiBase`, `slackApiBase`

**Admin API** (all under `/api/agent-admin`, scoped with `x-mont-workspace`):

| Area | Endpoints |
|---|---|
| Auth & team | `auth/status`, `auth/setup`, `auth/login`, `auth/logout`, `auth/change-password`, `users`, `users/:id`, `users/:id/reset-password` |
| Rules & approvals | `rules`, `approvals`, `approvals/counts`, `approvals/:id/decide`, `approvals/:id/revoke`, `blocked-callers`, `blocked-callers/:id` |
| Agent keys | `agent-keys`, `agent-keys/:id` |
| Logs & ledger | `logs`, `logs/:id`, `logs/analytics`, `logs/export.csv`, `audit/verify`, `audit/head`, `audit/digest`, `audit/export-pack`, `simulate/history` |
| Compliance | `compliance/templates`, `compliance/apply-template` |
| Protection & alerts | `protection/summary`, `emergency`, `guards/usage`, `alerts/digest` |
| Settings & setup | `config`, `setup`, `setup/presets`, `setup/presets/:id/apply`, `setup/test-notification`, `secrets/:field` |
| Workspaces | `workspaces`, `workspaces/overview`, `workspaces/:slug`, `workspaces/:slug/rotate-key` |
| License & health | `license`, `metrics`, `cluster` |

**CLI** (`npx agent-gateway-sdk <command>`, also installed as `mont-gateway`):

| Command | Key options |
|---|---|
| `start` | `--target <url>`, `--port`, `--host`, `--admin-port`, `--admin-host`, `--data-dir`, `--workers <n\|auto>` |
| `mcp-http` | `--upstream <url>` (required), `--port` (8090), `--host`, `--path` (`/mcp`), `--wait-seconds` (300), `--workspace <slug>`, `--server-id <name>`, `--admin-port`, `--admin-host`, `--data-dir`, `--workers <n\|auto>` |
| `mcp-stdio` | `--wait-seconds`, `--admin-port` (skipped if busy), `--no-admin`, `--data-dir` (share it between sessions to share rules and approvals), `--workspace <slug>`, `--server-id <name>`, then `-- <server command>`. Stopping it (Ctrl+C, `SIGTERM`) also ends the server. If it is killed outright (`SIGKILL`, Task Manager), the operating system gives it no chance to: a server that ignores its closed stdin then keeps running and must be ended by hand |
| `tools` | `list`, `diff <server-id> <tool>` or `approve <server-id> <tool> --hash <hash>`, with `--data-dir` |
| `--version`, `help` | |

**Signing license keys** (needs your Ed25519 private key; never leaves your machine):

```bash
npm run keygen -- sign --tier=AGENCY --org="Acme Automation" --max-workspaces=20 --days=365
npm run keygen -- verify MONT-V2.eyJ2Ijoy...
```

---

## Development

```bash
npm install && npm --prefix dashboard install
npm run typecheck      # gateway + tools
npm test               # 16 files, 312 tests: fail-closed chaos, v1.2, v1.3 shop kit, v2.0 enterprise, owner UX,
                       # audit trail, compliance, secret masking, license gating, Community phone approvals,
                       # monitor mode, tool pinning, wire redaction, shared database, cluster mode, audit writer
npm run check:server-json   # server.json (MCP Registry) matches package.json
npm run build:all      # dist/ + dashboard/dist/
npm run dev            # gateway with reload; dashboard: npm --prefix dashboard run dev
```

Tests run real gateways on temporary folders with a throwaway license key pair, and never touch your `~/.montweel` install anchor.

---
## Glama

[![Mont - Agent Gateway SDK MCP server - quality and maintenance score on Glama](https://glama.ai/mcp/servers/montweel/agent-gateway-sdk/badges/card.svg)](https://glama.ai/mcp/servers/montweel/agent-gateway-sdk)

---
## Search keywords

ai-agents · agent-gateway · api-firewall · mcp · mcp-proxy · human-in-the-loop · prompt-injection · ai-safety · rate-limiter · spending-limits · audit-log · tamper-evident · reverse-proxy · sqlite · local-first · zero-infrastructure · multi-tenant · shopify · stripe · nodejs · typescript · express-middleware

---

## Legal & Terms of Use

The Mont Agent Gateway SDK is provided strictly "AS IS" without warranty of any kind or SLA. By downloading, installing, deploying, or using this software, you agree to the complete terms, disclaimers, and liability limitations in [TERMS.md](./TERMS.md).

**Website:** <https://montweel.com> · **Support:** support@montweel.com
