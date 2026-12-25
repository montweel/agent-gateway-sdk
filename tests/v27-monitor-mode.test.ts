/**
 * v2.3 monitor mode (dry run): global and per-rule, what stays enforced, the budget ledger, the
 * audit trail (decisions, hash chain, v2.2.1 migration), the admin API and the CLI.
 */
import { after, afterEach, describe, test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "child_process";
import crypto from "crypto";
import fs from "fs";
import http from "http";
import path from "path";
import sqlite3 from "sqlite3";
import { makeHarness, listen, postJson, runCleanups, sqliteAll, sqliteGet, sqliteRun, tempDir, waitFor } from "./helpers";
import type { Harness } from "./helpers";
import { computeRowHash, GENESIS_HASH } from "../src/gateway";
import type { Rules } from "../src/gateway";
import { createConfigStore } from "../src/core/config";
import { applyMonitor, createPolicyModeResolver, monitorBanner } from "../src/core/policyMode";
import { createDatabase } from "../src/core/db";
import { normalizeRule } from "../src/core/utils";

interface Row {
  id: number;
  status: string;
  detail: string | null;
  shadow: string | null;
  policy_mode: string | null;
  path: string;
}

const rowsOf = (h: Harness): Promise<Row[]> => sqliteAll<Row>(h.dbPath, "SELECT id, status, detail, shadow, policy_mode, path FROM agent_logs ORDER BY id");
const lastRow = async (h: Harness): Promise<Row> => (await rowsOf(h)).slice(-1)[0];
const pendingCount = async (h: Harness): Promise<number> => (await sqliteGet<{ n: number }>(h.dbPath, "SELECT COUNT(*) AS n FROM pending_actions"))!.n;
const verify = async (h: Harness): Promise<any> => (await h.admin("GET", "/audit/verify")).data;
const allSealed = (h: Harness, n: number): Promise<boolean> =>
  waitFor(async () => (await sqliteGet<{ n: number }>(h.dbPath, "SELECT COUNT(*) AS n FROM agent_logs WHERE row_hash IS NOT NULL"))!.n >= n, 8000, "rows to be sealed");

const monitor = { gatewayOptions: { mode: "monitor" as const } };
const caller = { ip: "10.0.0.9", userAgent: "agent" };

afterEach(() => {
  delete process.env.MONT_MODE;
});
after(runCleanups);

describe("Mode resolution", () => {
  const store = (config: object) => {
    const file = path.join(tempDir(), "config.json");
    fs.writeFileSync(file, JSON.stringify(config));
    return createConfigStore(file, {});
  };

  test("precedence is rule > option > MONT_MODE > config.json > enforce", () => {
    const rule = { mode: "BLOCK" as const, description: "" };
    const none = createPolicyModeResolver(store({}), undefined, undefined);
    assert.deepEqual(none.global(), { mode: "enforce", source: "default" });
    const cfg = store({ mode: "monitor" });
    assert.deepEqual(createPolicyModeResolver(cfg, undefined, undefined).global(), { mode: "monitor", source: "config" });
    assert.deepEqual(createPolicyModeResolver(cfg, undefined, "enforce").global(), { mode: "enforce", source: "env" });
    const opt = createPolicyModeResolver(cfg, "monitor", "enforce");
    assert.deepEqual(opt.global(), { mode: "monitor", source: "option" });
    assert.equal(opt.forRule(undefined), "monitor");
    assert.equal(opt.forRule(rule), "monitor");
    assert.equal(opt.forRule({ ...rule, policyMode: "enforce" }), "enforce");
    assert.equal(none.forRule({ ...rule, policyMode: "monitor" }), "monitor");
  });

  test("invalid values never turn monitor mode on", () => {
    assert.equal(createPolicyModeResolver(store({ mode: "Monitorr" }), "yes", "on").global().mode, "enforce");
  });

  test("an unset policyMode stays undefined when a rule is parsed", () => {
    assert.equal("policyMode" in normalizeRule({ mode: "ALLOW" })!, false);
    assert.equal("policyMode" in normalizeRule({ mode: "ALLOW", policyMode: "nope" })!, false);
    assert.equal("policyMode" in normalizeRule(true)!, false);
    assert.equal(normalizeRule({ mode: "ALLOW", policyMode: "monitor" })!.policyMode, "monitor");
  });

  test("the banner says that default-deny and rule blocks are bypassed", () => {
    const text = monitorBanner({ mode: "monitor", source: "option" }, [], [])!;
    assert.match(text, /MONITOR MODE \(DRY RUN\)/);
    assert.match(text, /Default-deny and rule blocks are BYPASSED/);
    assert.match(monitorBanner({ mode: "enforce", source: "default" }, ["POST /api/x"], [])!, /MONITOR MODE \(DRY RUN\) for 1 rule/);
    assert.equal(monitorBanner({ mode: "enforce", source: "default" }, [], []), null);
  });

  test("applyMonitor: a would-be block is held, not forwarded, while approval-only mode is on", () => {
    const hold = { mode: "REQUIRE_APPROVAL" as const, matched: "approval-only mode" };
    const out = applyMonitor(true, { mode: "BLOCK", matched: "tier:huge" }, hold);
    assert.equal(out.would, null);
    assert.equal(out.decision.mode, "REQUIRE_APPROVAL");
    assert.match(out.note!, /tier:huge/);
  });
});

describe("Global monitor mode over HTTP", () => {
  const rules: Rules = {
    "GET /api/ok": { mode: "ALLOW", description: "" },
    "POST /api/blocked": { mode: "BLOCK", description: "" },
    "POST /api/held": { mode: "REQUIRE_APPROVAL", description: "" },
    "POST /api/tiered": { mode: "ALLOW", description: "", policies: [{ name: "huge", when: [{ field: "body.amount", op: ">", value: 100 }], mode: "BLOCK" }] },
    "POST /api/shadowed": { mode: "SHADOW_BLOCK", description: "" },
    "POST /api/opted-out": { mode: "BLOCK", description: "", policyMode: "enforce" },
    "GET /api/limited": { mode: "ALLOW", description: "", rateLimit: 2 },
  };

  test("forwards everything, records distinct decisions with the rule and reason, queues nothing", async () => {
    const h = await makeHarness({ rules, ...monitor });
    const send = async (p: string, body: unknown = {}): Promise<Row> => {
      const before = h.hits.length;
      const res = await postJson(`${h.base}${p}`, body);
      assert.equal(res.status, 200, p);
      assert.equal(h.hits.length, before + 1, `${p} was forwarded`);
      return lastRow(h);
    };
    let r = await send("/api/blocked");
    assert.deepEqual([r.status, r.shadow, r.policy_mode], ["WOULD_BLOCK", "BLOCK", "monitor"]);
    assert.match(r.detail!, /POST \/api\/blocked/);
    r = await send("/api/held");
    assert.deepEqual([r.status, r.shadow, r.policy_mode], ["WOULD_REQUIRE_APPROVAL", "APPROVAL", "monitor"]);
    r = await send("/api/tiered", { amount: 500 });
    assert.equal(r.status, "WOULD_BLOCK");
    assert.match(r.detail!, /tier:huge/);
    r = await send("/api/tiered", { amount: 5 });
    assert.deepEqual([r.status, r.shadow, r.policy_mode], ["ALLOWED", null, "monitor"]);
    r = await send("/api/never-listed");
    assert.deepEqual([r.status, r.detail], ["WOULD_BLOCK", "default-deny"]);
    r = await send("/api/shadowed");
    assert.deepEqual([r.status, r.shadow], ["ALLOWED", "BLOCK"], "SHADOW_* rules are unchanged");
    assert.equal(await pendingCount(h), 0);

    // A rule that opts out is still enforced.
    assert.equal((await postJson(`${h.base}/api/opted-out`, {})).status, 403);
    r = await lastRow(h);
    assert.deepEqual([r.status, r.policy_mode], ["BLOCKED", null]);
  });

  test("rate limits are counted and logged, not enforced", async () => {
    const h = await makeHarness({ rules, ...monitor });
    for (let i = 0; i < 4; i++) assert.equal((await fetch(`${h.base}/api/limited`)).status, 200);
    const rows = await rowsOf(h);
    assert.deepEqual(rows.map((r) => r.status), ["ALLOWED", "ALLOWED", "WOULD_BLOCK", "WOULD_BLOCK"]);
    assert.match(rows[3].detail!, /rate-limit: over 2 requests per minute/);
  });

  test("agent keys, malformed JSON and non-JSON bodies on policy routes are still refused", async () => {
    const h = await makeHarness({ rules, ...monitor });
    const raw = (type: string, body: string) => fetch(`${h.base}/api/tiered`, { method: "POST", headers: { "content-type": type }, body });
    assert.equal((await raw("application/json", "{nope")).status, 400);
    assert.equal((await raw("text/plain", "amount=500")).status, 415);
    await h.admin("POST", "/config", { requireAgentApiKey: true });
    assert.equal((await fetch(`${h.base}/api/ok`)).status, 401);
    assert.equal(h.hits.length, 0);
  });

  test("MONT_MODE and config.json also switch it on; saving settings never persists an override", async () => {
    process.env.MONT_MODE = "monitor";
    const h = await makeHarness({ rules });
    assert.equal((await postJson(`${h.base}/api/blocked`, {})).status, 200);
    assert.equal((await h.admin("GET", "/config")).data.effectiveMode, "monitor");
    await h.admin("POST", "/config", { rateLimitPerMinute: 500 });
    const file = path.join(h.dir, "config.json");
    assert.equal("mode" in JSON.parse(fs.readFileSync(file, "utf8")), false);

    delete process.env.MONT_MODE;
    const dir = tempDir();
    fs.writeFileSync(path.join(dir, "config.json"), JSON.stringify({ targetUrl: "", mode: "monitor" }));
    const c = await makeHarness({ rules, dir });
    assert.equal((await postJson(`${c.base}/api/blocked`, {})).status, 200);
    await c.admin("POST", "/config", { rateLimitPerMinute: 500 });
    assert.equal(JSON.parse(fs.readFileSync(path.join(dir, "config.json"), "utf8")).mode, "monitor", "a hand-written mode survives a save");
  });

  test("business hours are simulated", async () => {
    const h = await makeHarness({ rules: { "POST /api/w": { mode: "ALLOW", description: "" } }, ...monitor });
    // Open only on a weekday that is neither today nor adjacent to it in any time zone.
    const day = (new Date().getUTCDay() + 3) % 7;
    const saved = await h.admin("POST", "/setup", { timezone: "UTC", schedule: { enabled: true, days: [day], start: "09:00", end: "17:00" } });
    assert.equal(saved.status, 200, JSON.stringify(saved.data));
    assert.equal((await postJson(`${h.base}/api/w`, {})).status, 200);
    const r = await lastRow(h);
    assert.equal(r.status, "WOULD_REQUIRE_APPROVAL");
    assert.match(r.detail!, /outside business hours/);
  });
});

describe("Per-rule monitor under global enforce", () => {
  const rules: Rules = {
    "POST /api/new": { mode: "BLOCK", description: "", policyMode: "monitor" },
    "POST /api/old": { mode: "BLOCK", description: "" },
  };

  test("only the monitored rule is a dry run; default deny still holds", async () => {
    const h = await makeHarness({ rules });
    assert.equal((await postJson(`${h.base}/api/new`, {})).status, 200);
    assert.equal((await postJson(`${h.base}/api/old`, {})).status, 403);
    assert.equal((await postJson(`${h.base}/api/unlisted`, {})).status, 403);
    assert.deepEqual((await rowsOf(h)).map((r) => [r.status, r.policy_mode]), [["WOULD_BLOCK", "monitor"], ["BLOCKED", null], ["BLOCKED", null]]);
  });

  test("rule edits keep policyMode, and never invent one", async () => {
    const h = await makeHarness({ rules });
    const save = async (key: string, value: unknown) => (await h.admin("POST", "/rules", { [key]: value })) as { status: number; data: any };
    let r = await save("POST /api/new", { mode: "REQUIRE_APPROVAL", description: "edited" });
    assert.equal(r.data.rules["POST /api/new"].policyMode, "monitor");
    r = await save("POST /api/new", true);
    assert.equal(r.data.rules["POST /api/new"].policyMode, "monitor");
    r = await save("POST /api/old", { mode: "BLOCK", description: "edited" });
    assert.equal("policyMode" in r.data.rules["POST /api/old"], false);
    const onDisk = JSON.parse(fs.readFileSync(path.join(h.dir, "rules.json"), "utf8"));
    assert.equal("policyMode" in onDisk["POST /api/old"], false);
    assert.equal((await save("POST /api/old", { mode: "BLOCK", policyMode: "maybe" })).status, 400);
    r = await save("POST /api/new", { mode: "BLOCK", policyMode: null });
    assert.equal("policyMode" in r.data.rules["POST /api/new"], false);
  });
});

describe("What monitor mode never bypasses", () => {
  const rules: Rules = {
    "GET /api/read": { mode: "ALLOW", description: "" },
    "GET /api/secret": { mode: "BLOCK", description: "" },
    "POST /api/write": { mode: "ALLOW", description: "" },
    "POST /api/blocked": { mode: "BLOCK", description: "" },
    "MCP /api/mcp/tools/pay": { mode: "ALLOW", description: "" },
    "POST /api/monitored": { mode: "ALLOW", description: "", policyMode: "monitor" },
  };

  test("lockdown hard-blocks HTTP and MCP, and flows again afterwards", async () => {
    const h = await makeHarness({ rules, ...monitor });
    await h.admin("POST", "/emergency", { mode: "lockdown", reason: "test" });
    for (const p of ["/api/write", "/api/blocked", "/api/unlisted", "/api/monitored"]) assert.equal((await postJson(`${h.base}${p}`, {})).status, 403, p);
    assert.equal((await fetch(`${h.base}/api/read`)).status, 403);
    for (const toolName of ["pay", "unlisted"]) {
      const r = await h.gateway.mcp.check({ toolName, arguments: {}, caller });
      assert.equal(r.decision, "BLOCK");
      assert.match((r as { reason: string }).reason, /lockdown/);
    }
    assert.equal(h.hits.length, 0);
    assert.ok((await rowsOf(h)).every((r) => r.status === "BLOCKED" && r.policy_mode === null));
    await h.admin("POST", "/emergency", { mode: "normal" });
    assert.equal((await postJson(`${h.base}/api/blocked`, {})).status, 200);
  });

  test("a client workspace's own lockdown hard-blocks that client only", async () => {
    const h = await makeHarness({ rules, ...monitor });
    const made = await h.admin("POST", "/workspaces", { name: "Acme", slug: "acme", requireKey: false });
    assert.ok(made.status < 300, JSON.stringify(made.data));
    const key = { authorization: `Bearer ${made.data.apiKey}` };
    assert.equal((await postJson(`${h.base}/api/w/acme/write`, {}, key)).status, 200, "unlisted there, so WOULD_BLOCK");
    await h.admin("POST", "/emergency", { mode: "lockdown" }, { "x-mont-workspace": "acme" });
    assert.equal((await postJson(`${h.base}/api/w/acme/write`, {}, key)).status, 403);
    assert.equal((await postJson(`${h.base}/api/write`, {})).status, 200);
  });

  test("approval-only mode still holds every write, including would-be blocks, and a human can release them", async () => {
    const h = await makeHarness({ rules, ...monitor });
    await h.admin("POST", "/emergency", { mode: "approval_only" });
    const ids: number[] = [];
    for (const p of ["/api/write", "/api/blocked", "/api/unlisted"]) {
      const res = await postJson(`${h.base}${p}`, { n: 1 });
      assert.equal(res.status, 202, p);
      ids.push(((await res.json()) as { approvalId: number }).approvalId);
    }
    assert.equal(h.hits.length, 0);
    const queued = await rowsOf(h);
    assert.ok(queued.every((r) => r.status === "QUEUED" && r.detail!.startsWith("approval-only mode")));
    assert.match(queued[1].detail!, /would have blocked/);

    const mcp = await h.gateway.mcp.check({ toolName: "pay", arguments: {}, caller });
    assert.equal(mcp.decision, "PENDING");

    // Reads pass, still as a dry run.
    assert.equal((await fetch(`${h.base}/api/read`)).status, 200);
    assert.equal((await fetch(`${h.base}/api/secret`)).status, 200);
    assert.equal((await lastRow(h)).status, "WOULD_BLOCK");

    const before = h.hits.length;
    for (const id of ids) {
      const d = await h.admin("POST", `/approvals/${id}/decide`, { decision: "APPROVE" });
      assert.equal(d.status, 200, JSON.stringify(d.data));
    }
    assert.equal(h.hits.length, before + 3);
  });

  test("approval-only mode also covers a rule monitored on its own", async () => {
    const h = await makeHarness({ rules });
    await h.admin("POST", "/emergency", { mode: "approval_only" });
    assert.equal((await postJson(`${h.base}/api/monitored`, {})).status, 202);
  });

  test("blocked callers are refused, even over the rate limit", async () => {
    const h = await makeHarness({ rules, rateLimitPerMinute: 3, ...monitor });
    // Block this caller through the real flow: approve a held action, then revoke it.
    await h.admin("POST", "/emergency", { mode: "approval_only" });
    const { approvalId } = (await (await postJson(`${h.base}/api/write`, {})).json()) as { approvalId: number };
    await h.admin("POST", `/approvals/${approvalId}/decide`, { decision: "APPROVE" });
    const revoked = await h.admin("POST", `/approvals/${approvalId}/revoke`, { blockIp: true, blockAgentKey: false });
    assert.equal(revoked.status, 200, JSON.stringify(revoked.data));
    await h.admin("POST", "/emergency", { mode: "normal" });
    const hits = h.hits.length;
    const statuses: number[] = [];
    for (let i = 0; i < 5; i++) statuses.push((await postJson(`${h.base}/api/write`, {})).status);
    assert.deepEqual([...new Set(statuses)].sort(), [403, 429]);
    assert.equal(h.hits.length, hits);
  });
});

describe("An ENFORCED BLOCK rule can never be approved or released", () => {
  const P = "/api/pay";
  const KEY = `POST ${P}`;
  const approvalOnly = (h: Harness) => h.admin("POST", "/emergency", { mode: "approval_only" });
  const approve = (h: Harness, id: number, decision = "APPROVE") => h.admin("POST", `/approvals/${id}/decide`, { decision });
  const hold = async (h: Harness, p = P): Promise<number> => {
    const res = await postJson(`${h.base}${p}`, { amount: 5 });
    assert.equal(res.status, 202);
    return ((await res.json()) as { approvalId: number }).approvalId;
  };
  const setRule = async (h: Harness, key: string, rule: object): Promise<void> => {
    const r = await h.admin("POST", "/rules", { [key]: rule });
    assert.equal(r.status, 200, JSON.stringify(r.data));
  };
  const refused = async (h: Harness, id: number, decision?: string): Promise<void> => {
    const d = await approve(h, id, decision);
    assert.equal(d.status, 409, JSON.stringify(d.data));
    assert.equal(d.data.blockedBy, "rule");
  };

  test("approval-only mode refuses it outright: nothing is queued, so nothing can be approved", async () => {
    const plain = await makeHarness({ rules: { [KEY]: { mode: "BLOCK", description: "" } } });
    const optedOut = await makeHarness({ rules: { [KEY]: { mode: "BLOCK", description: "", policyMode: "enforce" } }, ...monitor });
    for (const h of [plain, optedOut]) {
      await approvalOnly(h);
      assert.equal((await postJson(`${h.base}${P}`, {})).status, 403);
      assert.equal(await pendingCount(h), 0);
      assert.equal(h.hits.length, 0);
    }
  });

  test("a write held under enforce is not freed by a restart with --monitor or by a monitoring process", async () => {
    const dir = tempDir();
    const e = await makeHarness({ rules: { [KEY]: { mode: "ALLOW", description: "" } }, dir });
    await approvalOnly(e);
    const id = await hold(e);
    await setRule(e, KEY, { mode: "BLOCK" });
    await refused(e, id);
    // Same data folder, --monitor: the rule is a dry run here, but the write was held under enforce.
    const m = await makeHarness({ dir, ...monitor });
    await refused(m, id);
    // RETRY of a failed action goes through the same check.
    await sqliteRun(e.dbPath, "UPDATE pending_actions SET status = 'FAILED' WHERE id = ?", [id]);
    await refused(m, id, "RETRY");
    assert.equal(e.hits.length + m.hits.length, 0);
  });

  test("a write held under monitor is refused once its rule is an enforced BLOCK", async () => {
    const h = await makeHarness({ rules: { [KEY]: { mode: "BLOCK", description: "" } }, ...monitor });
    await approvalOnly(h);
    const id = await hold(h);
    await setRule(h, KEY, { mode: "BLOCK", policyMode: "enforce" });
    await refused(h, id);
    assert.equal(h.hits.length, 0);
  });

  test("...even when redaction changed the stored path, so the rule cannot be found by it", async () => {
    const p = "/api/notify/bob@example.com";
    const h = await makeHarness({ rules: {}, ...monitor });
    await approvalOnly(h);
    const id = await hold(h, p);
    const row = await sqliteGet<{ path: string }>(h.dbPath, "SELECT path FROM pending_actions WHERE id = ?", [id]);
    assert.notEqual(row!.path, p, "the test needs a path that redaction changes");
    await setRule(h, `POST ${p}`, { mode: "BLOCK", policyMode: "enforce" });
    await refused(h, id);
    assert.equal(h.hits.length, 0);
  });
});

describe("Global monitor mode over MCP", () => {
  test("unlisted, blocked, held and rate-limited tools run and are logged", async () => {
    const h = await makeHarness({
      rules: {
        "MCP /api/mcp/tools/drop": { mode: "BLOCK", description: "" },
        "MCP /api/mcp/tools/mail": { mode: "REQUIRE_APPROVAL", description: "" },
        "MCP /api/mcp/tools/fast": { mode: "ALLOW", description: "", rateLimit: 1 },
        "MCP /api/mcp/tools/strict": { mode: "BLOCK", description: "", policyMode: "enforce" },
      },
      ...monitor,
    });
    const check = (toolName: string) => h.gateway.mcp.check({ toolName, arguments: {}, caller });
    for (const t of ["unlisted", "drop", "mail", "fast", "fast"]) assert.equal((await check(t)).decision, "ALLOW", t);
    assert.equal((await check("strict")).decision, "BLOCK");
    assert.equal((await check("../etc")).decision, "BLOCK");
    const rows = await rowsOf(h);
    assert.deepEqual(rows.slice(0, 5).map((r) => r.status), ["WOULD_BLOCK", "WOULD_BLOCK", "WOULD_REQUIRE_APPROVAL", "ALLOWED", "WOULD_BLOCK"]);
    assert.equal(rows[0].detail, "mcp default-deny");
    assert.match(rows[4].detail!, /rate-limit: over 1 calls per minute/);
    assert.equal(await pendingCount(h), 0);
  });
});

describe("Budgets and duplicates", () => {
  const rules = (onExceed: "BLOCK" | "REQUIRE_APPROVAL"): Rules => ({
    "POST /api/refund": {
      mode: "ALLOW",
      description: "",
      budget: { field: "body.amount", max: 100, windowMinutes: 60, per: "global", onExceed },
      dedupe: { fields: ["body.id"], windowMinutes: 60, onDuplicate: "BLOCK" },
    },
  });
  // fits (60) / over (60) / duplicate / fits (30) / amount is text / over (20)
  const traffic = [{ id: 1, amount: 60 }, { id: 2, amount: 60 }, { id: 1, amount: 5 }, { id: 3, amount: 30 }, { id: 4, amount: "7" }, { id: 5, amount: 20 }];
  const ledger = (h: Harness) => sqliteAll(h.dbPath, "SELECT rule_key, kind, caller, fingerprint, amount FROM guard_ledger ORDER BY id");

  test("the ledger is identical to enforce mode; over-budget spend is reported separately", async () => {
    const e = await makeHarness({ rules: rules("BLOCK") });
    const m = await makeHarness({ rules: rules("BLOCK"), ...monitor });
    const enforced: number[] = [];
    for (const body of traffic) {
      enforced.push((await postJson(`${e.base}/api/refund`, body)).status);
      assert.equal((await postJson(`${m.base}/api/refund`, body)).status, 200);
    }
    assert.deepEqual(enforced, [200, 403, 403, 200, 403, 403]);
    assert.deepEqual(await ledger(m), await ledger(e));
    assert.deepEqual(
      (await rowsOf(m)).map((r) => (r.status === "ALLOWED" ? 200 : 403)),
      enforced,
      "WOULD_BLOCK exactly where enforce mode blocks"
    );
    const s = (await m.admin("GET", "/protection/summary")).data;
    assert.equal(s.budgets[0].spent, 90);
    assert.equal(s.moneyMonitored, 85); // 60 + 5 + 20
    assert.equal(s.moneyExecuted, 175);
    assert.equal(s.moneyProtected, 0);
  });

  test("an onExceed REQUIRE_APPROVAL budget is logged as would-hold and concurrent bursts stay consistent", async () => {
    const h = await makeHarness({ rules: rules("REQUIRE_APPROVAL"), ...monitor });
    const res = await Promise.all(Array.from({ length: 20 }, (_, i) => postJson(`${h.base}/api/refund`, { id: 100 + i, amount: 10 })));
    assert.ok(res.every((r) => r.status === 200));
    const rows = await rowsOf(h);
    assert.equal(rows.filter((r) => r.status === "ALLOWED").length, 10);
    assert.equal(rows.filter((r) => r.status === "WOULD_REQUIRE_APPROVAL").length, 10);
    assert.equal(await pendingCount(h), 0);
  });
});

describe("Audit trail", () => {
  const rules: Rules = {
    "GET /api/ok": { mode: "ALLOW", description: "" },
    "POST /api/enforced": { mode: "BLOCK", description: "", policyMode: "enforce" },
    "POST /api/blocked": { mode: "BLOCK", description: "" },
    "POST /api/held": { mode: "REQUIRE_APPROVAL", description: "" },
  };

  async function mixed(): Promise<Harness> {
    const h = await makeHarness({ rules, ...monitor });
    await fetch(`${h.base}/api/ok`, { headers: { "x-forwarded-user": "alice@example.com" } });
    await postJson(`${h.base}/api/enforced`, {});
    await postJson(`${h.base}/api/blocked`, { amount: 40 });
    await postJson(`${h.base}/api/held`, {});
    await postJson(`${h.base}/api/enforced`, {});
    await allSealed(h, 5);
    return h;
  }

  test("a chain of mixed enforce / monitor rows verifies", async () => {
    const h = await mixed();
    const v = await verify(h);
    assert.equal(v.ok, true, v.reason);
    assert.equal(v.checked, 5);
  });

  test("changing policy_mode or status on a sealed row breaks the chain", async () => {
    for (const sql of [
      "UPDATE agent_logs SET policy_mode = NULL WHERE id = 3",
      "UPDATE agent_logs SET policy_mode = 'monitor' WHERE id = 2",
      "UPDATE agent_logs SET status = 'BLOCKED' WHERE id = 3",
    ]) {
      const h = await mixed();
      await sqliteRun(h.dbPath, sql);
      const v = await verify(h);
      assert.equal(v.ok, false, sql);
      assert.equal(v.brokenAt, Number(sql.slice(-1)), sql);
    }
  });

  test("filters, CSV, digest, analytics and the evidence pack count forwarded requests as forwarded", async () => {
    const h = await mixed();
    const ids = async (q: string): Promise<number[]> => (await h.admin("GET", `/logs?${q}`)).data.map((r: Row) => r.id);
    assert.deepEqual(await ids("status=WOULD_BLOCK"), [3]);
    assert.deepEqual(await ids("status=WOULD_REQUIRE_APPROVAL"), [4]);
    assert.deepEqual(await ids("shadow=1"), [4, 3]);
    await postJson(`${h.base}/api/unlisted`, {});
    assert.deepEqual(await ids("unknown=1"), [6]);

    const csv = await (await fetch(`${h.base}/api/agent-admin/logs/export.csv?status=WOULD_BLOCK`, { headers: { "x-admin-token": "v12-suite-admin-token-0123456789abcdef" } })).text();
    assert.match(csv.split("\n")[0], /,policy_mode,tool_schema_hash,redaction$/);
    assert.match(csv.split("\n")[1], /,monitor,,$/);

    const digest = (await h.admin("GET", "/audit/digest")).data;
    assert.deepEqual([digest.totalRequests, digest.blocked, digest.monitored, digest.moneyPrevented], [6, 2, 3, 0]);
    assert.match(digest.summary, /Monitor mode \(dry run\) let 3 actions through/);

    const a = (await h.admin("GET", "/logs/analytics?window=1h")).data;
    const total = Object.fromEntries(a.statusTotals.map((t: { status: string; count: number }) => [t.status, t.count]));
    assert.deepEqual([total.WOULD_BLOCK, total.WOULD_REQUIRE_APPROVAL], [2, 1]);

    const pack = (await h.admin("GET", "/audit/export-pack?format=json")).data;
    assert.equal(pack.policySnapshot.policyMode, "monitor");
    assert.deepEqual([pack.summary.allowed, pack.summary.blocked, pack.summary.forwardedInMonitorMode], [4, 2, 3]);

    const s = (await h.admin("GET", "/protection/summary")).data;
    assert.deepEqual(s.policyMode, { mode: "monitor", source: "option", monitoredRules: 0, enforcedRules: 1 });
  });

  // The v2.2.1 table and hash, written out literally so later code changes cannot move the goalposts.
  const V221_SQL = `CREATE TABLE agent_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL, method TEXT NOT NULL, path TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('ALLOWED', 'BLOCKED', 'QUEUED', 'RATE_LIMITED', 'APPROVED', 'REJECTED', 'RESPONSE_BLOCKED', 'RESPONSE_SCRUBBED')),
    user_agent TEXT, agent_key TEXT, action_id INTEGER, caller_ip TEXT, detail TEXT, amount REAL, workspace_id INTEGER, shadow TEXT,
    request_snapshot TEXT, original_payload TEXT, modified_payload TEXT, prev_hash TEXT, row_hash TEXT, end_user TEXT, approved_by TEXT,
    response_payload TEXT, response_pending INTEGER, end_user_verified INTEGER)`;

  async function v221Database(dir: string): Promise<string> {
    const dbPath = path.join(dir, "logs.db");
    await new Promise<void>((resolve, reject) => new sqlite3.Database(dbPath, function (this: sqlite3.Database, err) { if (err) reject(err); else this.close(() => resolve()); }));
    await sqliteRun(dbPath, "PRAGMA journal_mode = WAL"); // persistent; every released version sets it
    await sqliteRun(dbPath, V221_SQL);
    await sqliteRun(dbPath, "CREATE TABLE system_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)");
    let prev = GENESIS_HASH;
    const ts = new Date(Date.now() - 3600_000).toISOString();
    for (let id = 1; id <= 40; id++) {
      const status = id % 3 === 0 ? "BLOCKED" : "ALLOWED";
      const user = id % 5 === 0 ? "bob@example.com" : null;
      const fields: unknown[] = [id, ts, "|10.0.0.1", "POST /api/old", status, ["rule", null], id, 1, null, "ua", null, null, null];
      if (user) fields.push([user, null, null]);
      const hash = crypto.createHash("sha256").update(`${prev}\n${JSON.stringify(fields)}`, "utf8").digest("hex");
      await sqliteRun(dbPath, "INSERT INTO agent_logs (id, timestamp, method, path, status, user_agent, caller_ip, detail, amount, workspace_id, end_user, end_user_verified, prev_hash, row_hash) VALUES (?, ?, 'POST', '/api/old', ?, 'ua', '10.0.0.1', 'rule', ?, 1, ?, ?, ?, ?)", [
        id, ts, status, id, user, user ? 0 : null, prev, hash,
      ]);
      prev = hash;
    }
    await sqliteRun(dbPath, "INSERT INTO system_settings VALUES ('audit_chain_head', ?)", [JSON.stringify({ id: 40, hash: prev })]);
    return dbPath;
  }

  test("a v2.2.1 logs.db migrates without changing a row, twice, and the chain continues across it", async () => {
    const dir = tempDir();
    const dbPath = await v221Database(dir);
    const old = "SELECT id, timestamp, status, detail, amount, end_user, prev_hash, row_hash FROM agent_logs WHERE id <= 40 ORDER BY id";
    const before = await sqliteAll(dbPath, old);

    // Two processes starting at once: the second must notice that the first already migrated.
    const [a, b] = [createDatabase(dbPath), createDatabase(dbPath)];
    await Promise.all([a.init(), b.init()]);
    await a.close();
    await b.close();
    assert.deepEqual(await sqliteAll(dbPath, old), before);
    const schema = () => sqliteGet<{ sql: string }>(dbPath, "SELECT sql FROM sqlite_master WHERE name = 'agent_logs'");
    const migrated = await schema();
    assert.match(migrated!.sql, /'WOULD_REQUIRE_APPROVAL'/);
    assert.equal((await sqliteAll(dbPath, "SELECT name FROM sqlite_master WHERE name = 'agent_logs_old'")).length, 0);

    const h = await makeHarness({ rules, dir, ...monitor });
    assert.deepEqual(await schema(), migrated, "re-opening changes nothing");
    await postJson(`${h.base}/api/blocked`, {});
    await postJson(`${h.base}/api/enforced`, {});
    await allSealed(h, 42);
    const v = await verify(h);
    assert.equal(v.ok, true, v.reason);
    assert.equal(v.checked, 42);
    assert.deepEqual((await rowsOf(h)).slice(-2).map((r) => [r.id, r.status]), [[41, "WOULD_BLOCK"], [42, "BLOCKED"]]);
  });

  test("a row without policy_mode hashes as in v2.2.1", () => {
    const row = { id: 1, timestamp: "t", method: "GET", path: "/api/x", status: "ALLOWED", user_agent: null, agent_key: null, action_id: null, caller_ip: null, detail: null, amount: null, workspace_id: 1, shadow: null, request_snapshot: null, original_payload: null, modified_payload: null };
    const legacy = crypto.createHash("sha256").update(`${GENESIS_HASH}\n${JSON.stringify([1, "t", "|", "GET /api/x", "ALLOWED", [null, null], null, 1, null, null, null, null, null])}`).digest("hex");
    assert.equal(computeRowHash(GENESIS_HASH, row), legacy);
    assert.equal(computeRowHash(GENESIS_HASH, { ...row, policy_mode: null }), legacy);
    assert.notEqual(computeRowHash(GENESIS_HASH, { ...row, policy_mode: "monitor" }), legacy);
  });
});

describe("CLI", () => {
  async function freePort(): Promise<number> {
    const s = http.createServer();
    const p = await listen(s);
    await new Promise<void>((r) => s.close(() => r()));
    return p;
  }

  async function start(args: string[], env: NodeJS.ProcessEnv = {}): Promise<{ out: () => string; port: number; stop: () => Promise<void> }> {
    const [port, adminPort] = [await freePort(), await freePort()];
    const child = spawn(process.execPath, ["--import", "tsx", "src/cli.ts", "start", "--port", String(port), "--admin-port", String(adminPort), "--data-dir", tempDir(), ...args], {
      cwd: path.resolve(__dirname, ".."),
      env: { ...process.env, ...env },
    });
    let text = "";
    child.stdout.on("data", (d) => (text += d));
    child.stderr.on("data", (d) => (text += d));
    await waitFor(() => text.includes("Admin console:"), 30_000, `the CLI to start: ${text}`);
    return {
      out: () => text,
      port,
      stop: () => new Promise((r) => { child.once("exit", () => r()); child.kill(); }),
    };
  }

  test("--monitor prints the warning and wins over MONT_MODE; without either there is no banner", async () => {
    const on = await start(["--monitor"], { MONT_MODE: "enforce" });
    try {
      assert.match(on.out(), /MONITOR MODE \(DRY RUN\)/);
      assert.match(on.out(), /Default-deny and rule blocks are BYPASSED/);
      // Forwarded past the firewall: 503 "no upstream", not 403.
      assert.equal((await fetch(`http://127.0.0.1:${on.port}/api/anything`)).status, 503);
    } finally {
      await on.stop();
    }
    const off = await start([]);
    try {
      assert.doesNotMatch(off.out(), /MONITOR MODE/);
      assert.equal((await fetch(`http://127.0.0.1:${off.port}/api/anything`)).status, 403);
    } finally {
      await off.stop();
    }
  });
});
