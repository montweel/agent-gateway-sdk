# Express refund cap: per-route budgets + human approvals for AI agents (no Redis)

A minimal TypeScript Express app where an AI agent may issue refunds, but only inside hard limits.
[`agent-gateway-sdk`](https://www.npmjs.com/package/agent-gateway-sdk) runs as middleware in front of
`/api/*` and keeps every counter, approval and audit row in an embedded SQLite (WAL) file. No Redis,
no Postgres, no cloud account.

The refund handler is a **mock**: it never calls Stripe. Swap in `stripe.refunds.create(...)` when the rules look right.

## Run it

```bash
cp -r examples/express-stripe-refund-cap ~/refund-cap && cd ~/refund-cap
npm install
npm run dev                 # http://127.0.0.1:4242  (prints a generated ADMIN_TOKEN)
npm run smoke               # in a second terminal: plays a misbehaving agent
```

> On npm 11+, if `npm install` warns that `sqlite3` has install scripts "not yet covered by allowScripts",
> run `npm install-scripts approve sqlite3` and `npm rebuild sqlite3`. Mont needs the native SQLite driver.

## What the rules do ([`rules.json`](rules.json))

| Agent request | Result | Why |
|---|---|---|
| `POST /api/refunds {"amount": 30}` | **201**, runs | tier `auto-refund up to $50` → `ALLOW` |
| the same `charge` again | **403** | `dedupe` on `body.charge` for 24 h |
| `{"amount": 120}` | **202** + `approvalId` | no tier matches → rule default `REQUIRE_APPROVAL` |
| `{"amount": 900}` | **403** | tier `never above $500` → `BLOCK` (checked first) |
| `{"amount": "40"}` (text) | **202**, held | numbers are never coerced, so no `ALLOW` tier can match. It fails closed into a human. |
| 4th `$45` refund within the hour | **403** | `budget`: $200/hour of auto-approved refunds, `onExceed: "BLOCK"` |
| `POST /api/transfers` | **403** | explicit `BLOCK` |
| anything not in `rules.json` | **403** | default deny |

This is the output of `npm run smoke` against a fresh data folder:

```text
201  $30 refund (auto-allowed)                  re_bbd23904bbe5
403  same charge again (duplicate)              Refused: this looks like a duplicate of an action already sent...
202  $120 refund (needs a human)                approvalId=1
403  $900 refund (over the $500 ceiling)        This request to /api/refunds is blocked by a gateway payload policy.
202  "amount": "40" as text (fail-closed)       approvalId=2
403  transfer out (blocked route)               Access to /api/transfers is blocked by gateway rules.
403  unknown route (default deny)               Access to /api/customers/delete is blocked by gateway rules.
201  $45 refund #1 (budget: $200/hour)          re_059d3b0ef1a3
201  $45 refund #2 (budget: $200/hour)          re_8b76af14b755
201  $45 refund #3 (budget: $200/hour)          re_32217a523839
403  $45 refund #4 (budget: $200/hour)          Refused: the spending budget for this action has been reached.
```

Tiers are evaluated top to bottom and the first match wins, so the `BLOCK` ceiling sits above the `ALLOW` tier.

## Approve a held refund

```bash
curl -s localhost:4242/api/agent-admin/approvals -H "x-admin-token: $ADMIN_TOKEN"
curl -s -X POST localhost:4242/api/agent-admin/approvals/1/decide \
  -H "x-admin-token: $ADMIN_TOKEN" -H "content-type: application/json" -d '{"decision":"APPROVE"}'
# -> {"status":"APPROVED","replayStatus":201,...}   the original request is replayed into your handler
```

Held requests are stored encrypted (AES-256-GCM) in SQLite and survive restarts. Each one can be decided once,
and it expires after 24 h.

## Approve from your phone (no tunnel)

Mont long-polls Telegram, or uses Slack Socket Mode, so the approval buttons work behind NAT with no public URL:

```bash
curl -s -X POST localhost:4242/api/agent-admin/setup -H "x-admin-token: $ADMIN_TOKEN" \
  -H "content-type: application/json" \
  -d '{"notifications":{"telegram":{"enabled":true,"mode":"polling","botToken":"123456789:AA...","chatId":"123456789"}}}'
curl -s -X POST localhost:4242/api/agent-admin/setup/test-notification -H "x-admin-token: $ADMIN_TOKEN"
```

For Slack, send `{"slack":{"enabled":true,"mode":"socket","botToken":"xoxb-…","appToken":"xapp-…","channelId":"C0…"}}` instead.
The free Community plan runs one of the two channels; Pro runs both and adds **Edit & Approve** (lower `120` to `60`, then approve).

## Audit trail

Every decision, including allowed calls, blocks, approvals and replays, is written to `.mont-data/logs.db` before the
request is forwarded. Each row is chained with SHA-256 to the one before it, and request and response bodies are redacted first:

```bash
curl -s "localhost:4242/api/agent-admin/logs" -H "x-admin-token: $ADMIN_TOKEN"
curl -s "localhost:4242/api/agent-admin/logs/export.csv" -H "x-admin-token: $ADMIN_TOKEN" -o audit.csv
```

## Going to production

- Put the gateway in front of the real handler and keep `ADMIN_TOKEN` in your secret store.
- Change `port` in `createAgentGateway({ port })` to the port your app really listens on. Approved requests are replayed to `http://127.0.0.1:<port>`.
- Tune the amounts in `rules.json`. The file is re-read when it changes, with no restart.
- Give each agent an `agk_…` key and set `"per": "caller"` to budget each agent separately.

Guide: [Per-route spending budgets and human approvals for Express AI agents](https://montweel.com/blog/express-ai-agent-spending-budgets-approvals-no-redis/)
