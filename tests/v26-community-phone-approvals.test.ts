/**
 * v2.6 entitlement split for phone approvals:
 *
 *   Basic Phone Approvals  (Community, Trial, Pro, Agency)  zero-tunnel Telegram polling / Slack Socket Mode
 *                          alerts with binary Approve & Reject. Community: ONE channel, single workspace.
 *   Edit & Approve         (Trial, Pro, Agency)             payload patching. Community -> 403 (API) or an
 *                          ephemeral "requires Pro" reply (chat), the pending approval is never changed.
 *
 * Everything else stays gated: 2nd workspace, 3rd agent key, per-client routing, Auditor Evidence Pack,
 * hash-chain verification, rollback webhooks.
 *
 * Run: npm test
 */
import http from "http";
import { after, describe, test } from "node:test";
import assert from "node:assert/strict";
import express from "express";
import type { Request, Response } from "express";
import { testLicense } from "./testLicense";
import {
  ADMIN_TOKEN,
  attachWebSocketServer,
  closeServer,
  fakeSlack,
  fakeTelegram,
  listen,
  sqliteGet,
  makeHarness,
  onCleanup,
  pendingStatus,
  postJson,
  runCleanups,
  sleep,
  waitFor,
} from "./helpers";
import type { WsConnection } from "./helpers";

after(runCleanups);

/** Nothing listens here: bridges that are not under test fail fast and never reach the real APIs. */
const DEAD_API = "http://127.0.0.1:9";
const TG_TOKEN = "123456789:AAH_test_token_abcdefghijklmnopqrstuv";
const TG_CHAT = "-100555";
const SLACK = { botToken: "xoxb-1234-5678-abcdefgh", appToken: "xapp-1-A0123-4567-abcdef", channelId: "C0123ABCD", approverIds: "U0777OWNER" };

type HarnessOpts = Parameters<typeof makeHarness>[0];

/** Free Community tier: no key, the 7-day instant trial already over. */
async function communityHarness(opts: HarnessOpts = {}) {
  const h = await makeHarness({ ...opts, license: null });
  const st = await h.admin("POST", "/license/simulate-trial-expiry?state=expired");
  assert.equal(st.data.tier, "COMMUNITY");
  assert.equal(st.data.features.interactiveApprovals, true, "basic phone approvals are Community");
  assert.equal(st.data.features.maxPhoneApprovalChannels, 1);
  assert.equal(st.data.features.payloadPatching, false, "Edit & Approve is not Community");
  return h;
}

async function queue(base: string, path: string, body: unknown): Promise<number> {
  const res = await postJson(`${base}${path}`, body);
  assert.equal(res.status, 202, `${path} should be held for approval`);
  return ((await res.json()) as { approvalId: number }).approvalId;
}

async function rawGet(base: string, p: string): Promise<number> {
  const res = await fetch(`${base}/api/agent-admin${p}`, { headers: { "x-admin-token": ADMIN_TOKEN } });
  await res.body?.cancel().catch(() => undefined);
  return res.status;
}

/** Minimal rollback receiver. */
async function rollbackReceiver(): Promise<{ url: string; hits: unknown[] }> {
  const hits: unknown[] = [];
  const app = express();
  app.use(express.json());
  app.post("/undo", (req: Request, res: Response) => {
    hits.push(req.body);
    res.json({ ok: true });
  });
  const server = http.createServer(app);
  const port = await listen(server);
  onCleanup(() => closeServer(server));
  return { url: `http://127.0.0.1:${port}/undo`, hits };
}

const RULES = {
  "POST /api/refund": { mode: "REQUIRE_APPROVAL" as const, description: "" },
  "POST /api/payout": { mode: "REQUIRE_APPROVAL" as const, description: "" },
};

describe("Community: Telegram Approve & Reject work end-to-end without a key", () => {
  test("configure 1 Telegram bot/chat, approve + reject by button, edit callback and API edit are refused without touching the approval", async () => {
    const tg = await fakeTelegram(TG_TOKEN);
    const h = await communityHarness({ rules: RULES, gatewayOptions: { telegramApiBase: tg.base, telegramPollTimeoutSec: 1, slackApiBase: DEAD_API } });

    const saved = await h.admin("POST", "/setup", { notifications: { telegram: { enabled: true, mode: "polling", botToken: TG_TOKEN, chatId: TG_CHAT, approverIds: "777" } } });
    assert.equal(saved.status, 200, "Community can configure Telegram polling");
    assert.ok(!saved.data.warnings.some((w: string) => /Pro or Agency/.test(w)), "no 'needs Pro' warning for basic buttons");
    assert.deepEqual(saved.data.phoneApprovals, { tier: "COMMUNITY", maxChannels: 1, editAndApprove: false });
    await waitFor(async () => (await h.admin("GET", "/setup")).data.bridges.telegram.state === "connected", 8000, "telegram bridge connected on Community");

    // A second zero-tunnel channel is over the Community limit, and nothing is saved.
    const both = await h.admin("POST", "/setup", { notifications: { slack: { enabled: true, mode: "socket", ...SLACK } } });
    assert.equal(both.status, 402);
    assert.equal(both.data.proRequired, true);
    assert.equal(both.data.feature, "maxPhoneApprovalChannels");
    assert.equal((await h.admin("GET", "/setup")).data.settings.notifications.slack.enabled, false, "refused change was not saved");

    const tap = (data: string, chatId = Number(TG_CHAT), userId = 777) =>
      tg.push({ callback_query: { id: `cq${Math.random()}`, data, from: { id: userId, username: `u${userId}` }, message: { message_id: 1, chat: { id: chatId } } } });

    // ---- Approve ----
    const id1 = await queue(h.base, "/api/refund", { orderId: "#1", amount: 250 });
    const msg1 = await waitFor(() => tg.sent.find((m) => String(m.text).includes(`#${id1}`)), 5000, "approval alert");
    const [approve1] = msg1.reply_markup.inline_keyboard[0];
    assert.match(approve1.callback_data, /^mont:A:\d+:/, "real callback buttons on Community, not links or a 'needs Pro' footer");
    assert.ok(!String(msg1.text).includes("Mont Pro"), "no Pro footer");
    tap(approve1.callback_data);
    await waitFor(async () => (await pendingStatus(h.dbPath, id1)) === "APPROVED", 6000, "approved from Telegram");
    assert.equal(h.hits.length, 1);
    assert.deepEqual(h.hits[0].body, { orderId: "#1", amount: 250 }, "executed exactly as requested");

    // ---- Edit attempts on Community: chat callback, API patch, explicit EDIT_APPROVE ----
    const id2 = await queue(h.base, "/api/refund", { orderId: "#2", amount: 900 });
    const msg2 = await waitFor(() => tg.sent.find((m) => String(m.text).includes(`#${id2}`)), 5000, "second alert");
    const [, reject2] = msg2.reply_markup.inline_keyboard[0];
    const [edit2] = msg2.reply_markup.inline_keyboard[1];
    assert.equal(edit2.text, "✏️ Edit & Approve", "the Edit & Approve button is shown on Community too");
    assert.match(edit2.callback_data, /^mont:E:\d+:[A-Za-z0-9_-]{22}$/, "signed like Approve / Reject");

    const answersBefore = tg.calls.filter((c) => c.method === "answerCallbackQuery").length;
    const keyboardEditsBefore = tg.calls.filter((c) => c.method === "editMessageReplyMarkup").length;
    const sentBefore = tg.sent.length;
    tap(edit2.callback_data);
    const editAnswer = await waitFor(
      () => tg.calls.filter((c) => c.method === "answerCallbackQuery").slice(answersBefore).find((c) => /requires Mont Pro/.test(String(c.body.text))),
      5000,
      "ephemeral 'requires Pro' answer"
    );
    assert.equal(editAnswer.body.text, "Edit & Approve requires Mont Pro — start the free 7-day trial in the dashboard");
    assert.equal(editAnswer.body.show_alert, true, "shown only to the tapper as a pop-up");
    await sleep(200);
    assert.equal(await pendingStatus(h.dbPath, id2), "PENDING", "the edit tap changed nothing");
    assert.equal(tg.calls.filter((c) => c.method === "editMessageReplyMarkup").length, keyboardEditsBefore, "buttons were not removed");
    assert.ok(!tg.sent.slice(sentBefore).some((m) => m.reply_markup?.force_reply), "no ForceReply prompt on Community");

    const apiEdit = await h.admin("POST", `/approvals/${id2}/decide`, { decision: "APPROVE", modifiedBody: { amount: 50 } });
    assert.equal(apiEdit.status, 403);
    assert.equal(apiEdit.data.error, "Forbidden");
    assert.equal(apiEdit.data.feature, "payloadPatching");
    assert.match(apiEdit.data.message, /Edit & Approve requires a Mont Pro license \(or the built-in 7-day instant trial\)/);
    const explicit = await h.admin("POST", `/approvals/${id2}/decide`, { decision: "EDIT_APPROVE", modifiedQuery: { force: "1" } });
    assert.equal(explicit.status, 403);
    assert.equal((await h.admin("POST", `/approvals/${id2}/decide`, { decision: "Edit & Approve" })).status, 403, "spelled-out edit decision is refused too");
    assert.equal(await pendingStatus(h.dbPath, id2), "PENDING", "403 edits leave the approval pending");
    assert.equal(h.hits.length, 1, "nothing executed by a refused edit");

    // ---- Reject the same request from Telegram ----
    tap(reject2.callback_data);
    await waitFor(async () => (await pendingStatus(h.dbPath, id2)) === "REJECTED", 6000, "rejected from Telegram");
    await waitFor(() => tg.sent.some((m) => new RegExp(`Rejected #${id2} by telegram:@u777`).test(String(m.text))), 3000, "reject outcome");
    assert.equal(h.hits.length, 1, "a rejected request never runs");
  });
});

describe("Community: Slack Socket Mode Approve & Reject work end-to-end without a key", () => {
  test("configure 1 Slack Socket Mode app, approve + reject by button, mont_edit gets an ephemeral Pro reply", async () => {
    const posted: Array<Record<string, any>> = [];
    const updated: Array<Record<string, any>> = [];
    const ephemeral: Array<Record<string, any>> = [];
    let conn: WsConnection | null = null;
    const app = express();
    app.use(express.json());
    const server = http.createServer(app);
    const port = await listen(server);
    onCleanup(() => closeServer(server));
    app.post("/apps.connections.open", (_req: Request, res: Response) => res.json({ ok: true, url: `ws://127.0.0.1:${port}/socket` }));
    app.post("/chat.postMessage", (req: Request, res: Response) => {
      posted.push(req.body);
      res.json({ ok: true, ts: `1700000000.00${posted.length}`, channel: req.body.channel });
    });
    app.post("/chat.update", (req: Request, res: Response) => {
      updated.push(req.body);
      res.json({ ok: true });
    });
    app.post("/chat.postEphemeral", (req: Request, res: Response) => {
      ephemeral.push(req.body);
      res.json({ ok: true });
    });
    attachWebSocketServer(server, "/socket", (c) => {
      conn = c;
      c.send(JSON.stringify({ type: "hello" }));
    });

    const h = await communityHarness({ rules: RULES, gatewayOptions: { slackApiBase: `http://127.0.0.1:${port}`, telegramApiBase: DEAD_API } });
    const ok = await h.admin("POST", "/setup", { notifications: { slack: { enabled: true, mode: "socket", ...SLACK } } });
    assert.equal(ok.status, 200, "Community can configure Slack Socket Mode");
    await waitFor(() => conn !== null, 8000, "socket mode connection on Community");
    await waitFor(async () => (await h.admin("GET", "/setup")).data.bridges.slack.state === "connected", 5000, "slack bridge connected");

    // The other channel is the one over the limit now.
    const both = await h.admin("POST", "/setup", { notifications: { telegram: { enabled: true, mode: "polling", botToken: TG_TOKEN, chatId: TG_CHAT } } });
    assert.equal(both.status, 402);
    assert.equal(both.data.feature, "maxPhoneApprovalChannels");

    let env = 0;
    const click = (m: Record<string, any>, actionId: string, value: string) =>
      conn!.send(
        JSON.stringify({
          envelope_id: `env-${++env}`,
          type: "interactive",
          payload: {
            type: "block_actions",
            user: { id: "U0777OWNER", username: "owner" },
            channel: { id: SLACK.channelId },
            message: { ts: m.ts ?? "1700000000.001", blocks: m.blocks },
            actions: [{ action_id: actionId, value }],
          },
        })
      );
    const buttonsOf = (m: Record<string, any>) => {
      const actions = m.blocks.find((b: { type: string }) => b.type === "actions");
      assert.ok(actions, "Approve / Reject buttons are rendered on Community");
      const find = (id: string) => actions.elements.find((b: { action_id: string }) => b.action_id === id).value as string;
      return { approve: find("mont_approve"), reject: find("mont_reject"), edit: find("mont_edit") };
    };

    // ---- Approve ----
    const id1 = await queue(h.base, "/api/payout", { amount: 120, destination: "acct_ok" });
    const msg1 = await waitFor(() => posted.find((m) => String(m.text).includes(`#${id1}`)), 5000, "slack alert");
    click(msg1, "mont_approve", buttonsOf(msg1).approve);
    await waitFor(async () => (await pendingStatus(h.dbPath, id1)) === "APPROVED", 5000, "approved from Slack");
    assert.equal(h.hits.length, 1);

    // ---- mont_edit on Community: ephemeral reply, nothing else ----
    const id2 = await queue(h.base, "/api/payout", { amount: 5000, destination: "acct_attacker" });
    const msg2 = await waitFor(() => posted.find((m) => String(m.text).includes(`#${id2}`)), 5000, "second slack alert");
    const updatesBefore = updated.length;
    click(msg2, "mont_edit", buttonsOf(msg2).edit);
    const reply = await waitFor(() => ephemeral.find((e) => /requires Mont Pro/.test(String(e.text))), 5000, "ephemeral Pro reply");
    assert.equal(reply.text, "Edit & Approve requires Mont Pro — start the free 7-day trial in the dashboard");
    assert.equal(reply.user, "U0777OWNER", "ephemeral: only the clicker sees it");
    assert.equal(reply.channel, SLACK.channelId);
    await sleep(200);
    assert.equal(await pendingStatus(h.dbPath, id2), "PENDING", "the edit click changed nothing");
    assert.equal(updated.length, updatesBefore, "the message and its buttons were not touched");

    // ---- Reject ----
    click(msg2, "mont_reject", buttonsOf(msg2).reject);
    await waitFor(async () => (await pendingStatus(h.dbPath, id2)) === "REJECTED", 5000, "rejected from Slack");
    await waitFor(() => updated.some((u) => new RegExp(`Rejected #${id2} by slack:owner`).test(String(u.text))), 3000, "reject outcome");
    assert.equal(h.hits.length, 1);
  });
});

describe("Community: Pro / Agency gates stay enforced server-side", () => {
  test("2nd workspace, 3rd agent key, per-client routing, evidence pack, hash-chain verification and rollback webhooks are all refused", async () => {
    const rb = await rollbackReceiver();
    const h = await communityHarness({ rules: RULES, gatewayOptions: { telegramApiBase: DEAD_API, slackApiBase: DEAD_API } });

    // Workspaces: capped at the 1 default workspace.
    const ws = await h.admin("POST", "/workspaces", { name: "Second Store" });
    assert.equal(ws.status, 402);
    assert.equal(ws.data.feature, "multiWorkspace");
    const wsList = (await h.admin("GET", "/workspaces")).data;
    assert.equal(wsList.workspaces.length, 1);
    assert.equal(wsList.license.maxWorkspaces, 1);

    // Per-client / multi-workspace routing via the API: Agency only, even on the default workspace.
    const routed = await h.admin("PATCH", "/workspaces/default", { telegramChatId: "-100999" });
    assert.equal(routed.status, 402);
    assert.equal(routed.data.agencyRequired, true);
    assert.equal(routed.data.feature, "perClientRouting");
    assert.equal((await h.admin("PATCH", "/workspaces/default", { slackChannel: "C0999OTHER" })).status, 402);
    assert.equal((await h.admin("POST", "/workspaces", { name: "Routed", slackChannel: "C0999OTHER" })).status, 402);
    assert.equal((await h.admin("GET", "/workspaces/overview")).status, 402);

    // Agent keys: 2 free, the 3rd needs Pro.
    assert.equal((await h.admin("POST", "/agent-keys", { name: "bot-1" })).status, 201);
    assert.equal((await h.admin("POST", "/agent-keys", { name: "bot-2" })).status, 201);
    const third = await h.admin("POST", "/agent-keys", { name: "bot-3" });
    assert.equal(third.status, 402);
    assert.equal(third.data.proRequired, true);

    // Compliance: Auditor Evidence Pack (report + JSON bundle), hash-chain verification, metrics, team accounts.
    assert.equal(await rawGet(h.base, "/audit/export-pack?format=report"), 402);
    assert.equal(await rawGet(h.base, "/audit/export-pack?format=json"), 402);
    assert.equal(await rawGet(h.base, "/audit/verify"), 402);
    assert.equal(await rawGet(h.base, "/metrics"), 402);
    assert.equal((await h.admin("POST", "/users", { username: "auditor", role: "viewer" })).status, 402);

    // Rollback webhooks: saved with a warning, never called on Community.
    const setRb = await h.admin("POST", "/setup", { rollback: { url: rb.url } });
    assert.equal(setRb.status, 200);
    assert.ok(setRb.data.warnings.some((w: string) => /rollback webhooks are a Mont Pro feature/i.test(w)));
    const id = await queue(h.base, "/api/refund", { amount: 10 });
    assert.equal((await h.admin("POST", `/approvals/${id}/decide`, { decision: "APPROVE" })).status, 200);
    const revoked = await h.admin("POST", `/approvals/${id}/revoke`, { blockIp: true, blockAgentKey: false, fireRollback: true });
    assert.equal(revoked.status, 200);
    assert.match(String(revoked.data.rollbackStatus), /^SKIPPED/);
    await sleep(200);
    assert.equal(rb.hits.length, 0, "the rollback webhook was not called");
  });
});

describe("Pro, active Trial and Agency keep Edit & Approve, multi-workspace routing and compliance features", () => {
  test("Pro key: Edit & Approve, both phone channels, 3 workspaces, evidence pack, verification, rollback", async () => {
    const rb = await rollbackReceiver();
    const h = await communityHarness({ rules: RULES, gatewayOptions: { telegramApiBase: DEAD_API, slackApiBase: DEAD_API } });
    const act = await h.admin("POST", "/license", { licenseKey: testLicense("PRO") });
    assert.equal(act.data.tier, "PRO");
    assert.equal(act.data.features.payloadPatching, true);
    assert.equal(act.data.features.maxPhoneApprovalChannels, 2);

    const both = await h.admin("POST", "/setup", {
      notifications: { telegram: { enabled: true, mode: "polling", botToken: TG_TOKEN, chatId: TG_CHAT }, slack: { enabled: true, mode: "socket", ...SLACK } },
      rollback: { url: rb.url },
    });
    assert.equal(both.status, 200, "Pro runs Telegram and Slack together");
    assert.deepEqual(both.data.phoneApprovals, { tier: "PRO", maxChannels: 2, editAndApprove: true });

    const id = await queue(h.base, "/api/refund", { orderId: "#9", amount: 250 });
    const edited = await h.admin("POST", `/approvals/${id}/decide`, { decision: "EDIT_APPROVE", modifiedBody: { amount: 50 } });
    assert.equal(edited.status, 200, JSON.stringify(edited.data));
    assert.equal(edited.data.edited, true);
    assert.deepEqual(h.hits[h.hits.length - 1]?.body, { amount: 50 }, "the edited payload ran");

    assert.equal((await h.admin("POST", "/workspaces", { name: "Acme" })).status, 201);
    assert.equal((await h.admin("POST", "/workspaces", { name: "Beta" })).status, 201);
    assert.equal((await h.admin("POST", "/workspaces", { name: "Gamma" })).status, 402, "Pro covers 3 workspaces");
    assert.equal((await h.admin("PATCH", "/workspaces/acme", { telegramChatId: "-100777" })).status, 402, "per-client routing stays Agency");

    assert.equal(await rawGet(h.base, "/audit/export-pack?format=report"), 200);
    assert.equal(await rawGet(h.base, "/audit/export-pack?format=json"), 200);
    assert.equal(await rawGet(h.base, "/audit/verify"), 200);
    assert.equal(await rawGet(h.base, "/metrics"), 200);

    const revoked = await h.admin("POST", `/approvals/${id}/revoke`, { blockIp: true, blockAgentKey: false, fireRollback: true });
    assert.equal(revoked.status, 200);
    assert.match(String(revoked.data.rollbackStatus), /^SENT 200/);
    assert.equal(rb.hits.length, 1);
  });

  test("active 7-day instant trial: Edit & Approve and Pro features work", async () => {
    const h = await makeHarness({ rules: RULES, license: null, gatewayOptions: { telegramApiBase: DEAD_API, slackApiBase: DEAD_API } });
    const st = (await h.admin("GET", "/license")).data;
    assert.equal(st.isTrial, true);
    assert.equal(st.tier, "PRO");
    assert.equal(st.features.payloadPatching, true);
    assert.equal(st.features.maxPhoneApprovalChannels, 2);

    const id = await queue(h.base, "/api/refund", { amount: 300 });
    const edited = await h.admin("POST", `/approvals/${id}/decide`, { decision: "APPROVE", modifiedBody: { amount: 30 } });
    assert.equal(edited.status, 200, JSON.stringify(edited.data));
    assert.deepEqual(h.hits[h.hits.length - 1]?.body, { amount: 30 });
    assert.equal((await h.admin("POST", "/workspaces", { name: "Trial Client" })).status, 201);
    assert.equal(await rawGet(h.base, "/audit/verify"), 200);
    assert.equal(await rawGet(h.base, "/audit/export-pack?format=json"), 200);
  });

  test("Agency key: Edit & Approve, per-client Telegram / Slack routing and the All-Clients Overview", async () => {
    const h = await makeHarness({ rules: RULES, license: testLicense("AGENCY"), gatewayOptions: { telegramApiBase: DEAD_API, slackApiBase: DEAD_API } });
    const st = (await h.admin("GET", "/license")).data;
    assert.equal(st.tier, "AGENCY");
    assert.equal(st.features.perClientRouting, true);

    const id = await queue(h.base, "/api/refund", { amount: 700 });
    assert.equal((await h.admin("POST", `/approvals/${id}/decide`, { decision: "APPROVE", modifiedBody: { amount: 70 } })).status, 200);
    assert.deepEqual(h.hits[h.hits.length - 1]?.body, { amount: 70 });

    const created = await h.admin("POST", "/workspaces", { name: "Client A", telegramChatId: "-100111", slackChannel: "C0111AAAA" });
    assert.equal(created.status, 201, JSON.stringify(created.data));
    assert.equal((await h.admin("PATCH", "/workspaces/client-a", { slackChannel: "C0222BBBB" })).status, 200);
    assert.equal((await h.admin("GET", "/workspaces/overview")).status, 200);
    assert.equal(await rawGet(h.base, "/audit/export-pack?format=report"), 200);
    assert.equal(await rawGet(h.base, "/audit/verify"), 200);
    assert.equal((await h.admin("POST", "/users", { username: "auditor", role: "viewer" })).status, 201);
  });
});

// ---------------------------------------------------------------------------
// In-chat Edit & Approve (Pro / Agency / Trial): Slack modal, Telegram ForceReply
// ---------------------------------------------------------------------------

/** Held for approval; edits re-checked against a hard rule tier (> 1000 BLOCK) and a hard budget (300 / h). */
const EDIT_RULES = {
  "POST /api/refund": {
    mode: "REQUIRE_APPROVAL" as const,
    description: "",
    policies: [{ name: "huge", when: [{ field: "body.amount", op: ">" as const, value: 1000 }], mode: "BLOCK" as const }],
    budget: { field: "body.amount", max: 300, windowMinutes: 60, per: "global" as const, onExceed: "BLOCK" as const },
  },
};

/** Approve log row for an action, once the hash-chained ledger has sealed it. */
async function sealedApproval(dbPath: string, id: number) {
  return waitFor(
    () =>
      sqliteGet<{ approved_by: string; original_payload: string; modified_payload: string; detail: string; row_hash: string | null }>(
        dbPath,
        "SELECT approved_by, original_payload, modified_payload, detail, row_hash FROM agent_logs WHERE action_id = ? AND status = 'APPROVED' AND row_hash IS NOT NULL",
        [id]
      ),
    8000,
    `sealed APPROVED audit row for #${id}`
  );
}

describe("Pro: Slack Socket Mode Edit & Approve modal", () => {
  test("button opens views.open -> invalid JSON / rule / budget errors keep the modal open -> valid edit replays, updates the message and is audited", async () => {
    const slack = await fakeSlack();
    const h = await makeHarness({ rules: EDIT_RULES, license: testLicense("PRO"), gatewayOptions: { slackApiBase: slack.base, telegramApiBase: DEAD_API } });
    assert.equal((await h.admin("POST", "/setup", { notifications: { slack: { enabled: true, mode: "socket", ...SLACK } } })).status, 200);
    await waitFor(async () => (await h.admin("GET", "/setup")).data.bridges.slack.state === "connected", 8000, "slack bridge connected");

    const id = await queue(h.base, "/api/refund", { orderId: "#7", amount: 250 });
    const msg = await waitFor(() => slack.posted.find((m) => String(m.text).includes(`#${id}`)), 5000, "slack alert");
    const actions = msg.blocks.find((b: { type: string }) => b.type === "actions");
    const edit = actions.elements.find((b: { action_id: string }) => b.action_id === "mont_edit");
    assert.equal(edit.text.text, "Edit & Approve");
    assert.match(edit.value, /^mont:E:\d+:/);

    // ---- Click: modal opened with the pretty JSON ----
    const clickEnv = slack.send("interactive", {
      type: "block_actions",
      trigger_id: "trig-1",
      user: { id: "U0777OWNER", username: "owner" },
      channel: { id: SLACK.channelId },
      message: { ts: msg.ts ?? "1700000000.001", blocks: msg.blocks },
      actions: [{ action_id: "mont_edit", value: edit.value }],
    });
    const opened = await waitFor(() => slack.views[0], 5000, "views.open");
    assert.ok(slack.ack(clickEnv), "the click envelope is acked");
    assert.equal(opened.trigger_id, "trig-1");
    assert.equal(opened.view.type, "modal");
    assert.equal(opened.view.callback_id, "mont_edit_approve");
    const meta = JSON.parse(opened.view.private_metadata);
    assert.equal(meta.approvalId, id);
    assert.equal(meta.workspaceId, 1);
    assert.equal(meta.channel, SLACK.channelId);
    assert.equal(meta.messageTs, msg.ts ?? "1700000000.001");
    const input = opened.view.blocks.find((b: { type: string }) => b.type === "input");
    assert.equal(input.element.type, "plain_text_input");
    assert.equal(input.element.multiline, true);
    assert.deepEqual(JSON.parse(input.element.initial_value), { orderId: "#7", amount: 250 });
    assert.match(input.element.initial_value, /\n {2}"amount": 250/, "pretty-printed");

    const submit = (value: string, user = { id: "U0777OWNER", username: "owner" }) =>
      slack.send("interactive", {
        type: "view_submission",
        user,
        view: {
          callback_id: opened.view.callback_id,
          private_metadata: opened.view.private_metadata,
          state: { values: { [input.block_id]: { [input.element.action_id]: { value } } } },
        },
      });
    const ackOf = (env: string) => waitFor(() => slack.ack(env), 5000, `ack for ${env}`);

    // ---- Invalid JSON ----
    const bad = await ackOf(submit("{ amount: 50"));
    assert.equal(bad.payload.response_action, "errors");
    assert.match(bad.payload.errors[input.block_id], /^Invalid JSON/);
    // ---- Wrong shape ----
    assert.match((await ackOf(submit("[1, 2]"))).payload.errors[input.block_id], /expected a JSON object/);
    // ---- Rule violation (> 1000 is a hard BLOCK tier) ----
    const ruled = await ackOf(submit(JSON.stringify({ orderId: "#7", amount: 2000 })));
    assert.equal(ruled.payload.response_action, "errors");
    assert.match(ruled.payload.errors[input.block_id], /BLOCKED by the rule/);
    // ---- Budget violation (500 > the 300 / h hard budget) ----
    const budget = await ackOf(submit(JSON.stringify({ orderId: "#7", amount: 500 })));
    assert.equal(budget.payload.response_action, "errors");
    assert.match(budget.payload.errors[input.block_id], /spending budget/);
    // ---- Not an approver ----
    const stranger = await ackOf(submit(JSON.stringify({ orderId: "#7", amount: 120 }), { id: "U0999STRANGER", username: "x" }));
    assert.match(stranger.payload.errors[input.block_id], /not on the approver list/);
    assert.equal(await pendingStatus(h.dbPath, id), "PENDING", "refused submissions change nothing");
    assert.equal(h.hits.length, 0, "nothing executed");

    // ---- Valid edit: modal closes, patched payload replays, message updated ----
    const good = await ackOf(submit(JSON.stringify({ orderId: "#7", amount: 120 })));
    assert.equal(good.payload, undefined, "a plain ack closes the modal");
    await waitFor(async () => (await pendingStatus(h.dbPath, id)) === "APPROVED", 6000, "approved with edits");
    assert.equal(h.hits.length, 1);
    assert.deepEqual(h.hits[0].body, { orderId: "#7", amount: 120 }, "the edited payload ran");
    const upd = await waitFor(() => slack.updated.find((u) => new RegExp(`Edited & Approved #${id} by slack:owner`).test(String(u.text))), 4000, "chat.update");
    assert.equal(upd.ts, msg.ts ?? "1700000000.001");
    assert.ok(!upd.blocks.some((b: { type: string }) => b.type === "actions"), "action buttons removed");
    assert.match(upd.blocks[0].text.text, new RegExp(`#${id}$`), "request details kept");

    const log = await sealedApproval(h.dbPath, id);
    assert.equal(log.approved_by, "Admin (Slack owner)");
    assert.match(log.original_payload, /"amount":250/);
    assert.match(log.modified_payload, /"amount":120/);
    assert.match(log.detail, /edited by approver/);
    assert.equal((await h.admin("GET", "/audit/verify")).data.ok, true, "hash chain intact");

    // ---- A second click on the now-decided request: ephemeral notice, no modal ----
    const viewsBefore = slack.views.length;
    slack.send("interactive", {
      type: "block_actions",
      trigger_id: "trig-2",
      user: { id: "U0777OWNER", username: "owner" },
      channel: { id: SLACK.channelId },
      message: { ts: msg.ts ?? "1700000000.001", blocks: msg.blocks },
      actions: [{ action_id: "mont_edit", value: edit.value }],
    });
    await waitFor(() => slack.ephemeral.find((e) => new RegExp(`#${id} is already approved`).test(String(e.text))), 4000, "already-handled notice");
    assert.equal(slack.views.length, viewsBefore);
  });

  test("an oversized payload gets an ephemeral dashboard notice instead of a modal", async () => {
    const slack = await fakeSlack();
    const h = await makeHarness({ rules: RULES, license: testLicense("PRO"), gatewayOptions: { slackApiBase: slack.base, telegramApiBase: DEAD_API } });
    assert.equal((await h.admin("POST", "/setup", { notifications: { slack: { enabled: true, mode: "socket", ...SLACK } } })).status, 200);
    await waitFor(async () => (await h.admin("GET", "/setup")).data.bridges.slack.state === "connected", 8000, "slack bridge connected");

    const id = await queue(h.base, "/api/refund", { amount: 10, note: "x".repeat(4200) });
    const msg = await waitFor(() => slack.posted.find((m) => String(m.text).includes(`#${id}`)), 5000, "slack alert");
    const edit = msg.blocks.find((b: { type: string }) => b.type === "actions").elements.find((b: { action_id: string }) => b.action_id === "mont_edit");
    slack.send("interactive", {
      type: "block_actions",
      trigger_id: "trig-big",
      user: { id: "U0777OWNER", username: "owner" },
      channel: { id: SLACK.channelId },
      message: { ts: msg.ts, blocks: msg.blocks },
      actions: [{ action_id: "mont_edit", value: edit.value }],
    });
    const notice = await waitFor(() => slack.ephemeral.find((e) => /too large to edit in Slack/.test(String(e.text))), 4000, "too-large notice");
    assert.match(notice.text, /Mont dashboard/);
    assert.equal(notice.user, "U0777OWNER");
    assert.equal(slack.views.length, 0, "no modal opened");
    assert.equal(await pendingStatus(h.dbPath, id), "PENDING");
  });
});

describe("Trial: Telegram long-polling Edit & Approve (ForceReply)", () => {
  test("button sends a ForceReply prompt -> cancel -> invalid JSON -> unauthorized replies -> rule block -> valid edit replays, updates the alert and is audited", async () => {
    const tg = await fakeTelegram(TG_TOKEN);
    const h = await makeHarness({ rules: EDIT_RULES, license: null, gatewayOptions: { telegramApiBase: tg.base, telegramPollTimeoutSec: 1, slackApiBase: DEAD_API } });
    const st = (await h.admin("GET", "/license")).data;
    assert.equal(st.isTrial, true, "the built-in 7-day instant trial");
    assert.equal(st.features.payloadPatching, true);
    assert.equal(
      (await h.admin("POST", "/setup", { notifications: { telegram: { enabled: true, mode: "polling", botToken: TG_TOKEN, chatId: TG_CHAT, approverIds: "777, 778" } } })).status,
      200
    );
    await waitFor(async () => (await h.admin("GET", "/setup")).data.bridges.telegram.state === "connected", 8000, "telegram bridge connected");

    const id = await queue(h.base, "/api/refund", { orderId: "#8", amount: 250 });
    const alertIndex = await waitFor(() => {
      const i = tg.sent.findIndex((m) => String(m.text).includes(`#${id}`));
      return i >= 0 ? i + 1 : null; // the fake numbers messages 1, 2, 3...
    }, 5000, "approval alert");
    const alert = tg.sent[alertIndex - 1];
    const alertMessageId = alertIndex;
    const editBtn = alert.reply_markup.inline_keyboard[1][0];
    assert.equal(editBtn.text, "✏️ Edit & Approve");

    let mid = 5000;
    const tapEdit = () =>
      tg.push({ callback_query: { id: `cq${Math.random()}`, data: editBtn.callback_data, from: { id: 777, username: "u777" }, message: { message_id: alertMessageId, chat: { id: Number(TG_CHAT) } } } });
    const replyTo = (promptId: number, text: string, opts: { chatId?: number; userId?: number } = {}) =>
      tg.push({
        message: {
          message_id: ++mid,
          text,
          from: { id: opts.userId ?? 777, username: `u${opts.userId ?? 777}` },
          chat: { id: opts.chatId ?? Number(TG_CHAT) },
          reply_to_message: { message_id: promptId },
        },
      });
    const nextPrompt = async (from: number): Promise<{ promptId: number; prompt: Record<string, any> }> => {
      const i = await waitFor(() => {
        const k = tg.sent.findIndex((m, j) => j >= from && m.reply_markup?.force_reply === true);
        return k >= 0 ? k + 1 : null;
      }, 5000, "ForceReply prompt");
      return { promptId: i, prompt: tg.sent[i - 1] };
    };
    const sentAfter = (from: number, re: RegExp) => waitFor(() => tg.sent.slice(from).find((m) => re.test(String(m.text))), 5000, `reply ${re}`);

    // ---- Tap: ForceReply prompt with the JSON in <pre> ----
    let from = tg.sent.length;
    tapEdit();
    let { promptId, prompt } = await nextPrompt(from);
    assert.deepEqual(prompt.reply_markup.force_reply, true);
    assert.equal(prompt.reply_markup.selective, true);
    assert.equal(prompt.parse_mode, "HTML");
    assert.equal(String(prompt.chat_id), TG_CHAT);
    assert.match(prompt.text, new RegExp(`Edit &amp; Approve #${id}`));
    assert.match(prompt.text, /<pre>\{\n {2}&quot;orderId&quot;: &quot;#8&quot;,\n {2}&quot;amount&quot;: 250\n\}<\/pre>/, "pretty JSON in a copyable <pre> block");
    assert.match(prompt.text, /cancel/);
    assert.ok(tg.calls.some((c) => c.method === "answerCallbackQuery"), "the tap is answered");

    // ---- cancel ----
    from = tg.sent.length;
    replyTo(promptId, "CANCEL");
    await sentAfter(from, new RegExp(`Edit cancelled\\. #${id} was not changed`));
    assert.equal(await pendingStatus(h.dbPath, id), "PENDING");
    from = tg.sent.length;
    replyTo(promptId, JSON.stringify({ orderId: "#8", amount: 1 }));
    await sleep(1500);
    assert.equal(await pendingStatus(h.dbPath, id), "PENDING", "a cancelled session no longer accepts edits");
    assert.ok(!tg.sent.slice(from).some((m) => /Edited & Approved/.test(String(m.text))));

    // ---- New session: invalid JSON keeps it open ----
    from = tg.sent.length;
    tapEdit();
    ({ promptId, prompt } = await nextPrompt(from));
    from = tg.sent.length;
    replyTo(promptId, "{ amount: 5");
    await sentAfter(from, /^Invalid JSON/);
    assert.equal(await pendingStatus(h.dbPath, id), "PENDING");

    // ---- Unauthorized: another chat (ignored), a non-approver, another approver than the tapper ----
    from = tg.sent.length;
    replyTo(promptId, JSON.stringify({ orderId: "#8", amount: 100 }), { chatId: -100999 });
    replyTo(promptId, JSON.stringify({ orderId: "#8", amount: 100 }), { userId: 555 });
    replyTo(promptId, JSON.stringify({ orderId: "#8", amount: 100 }), { userId: 778 });
    await sentAfter(from, /not on the approver list/);
    await sentAfter(from, /Only the approver who tapped Edit & Approve/);
    await sleep(300);
    assert.ok(!tg.sent.slice(from).some((m) => String(m.chat_id) === "-100999"), "nothing is sent to the unauthorized chat");
    assert.equal(await pendingStatus(h.dbPath, id), "PENDING");
    assert.equal(h.hits.length, 0);

    // ---- Rule violation: exact reason, nothing runs, session stays open ----
    from = tg.sent.length;
    replyTo(promptId, JSON.stringify({ orderId: "#8", amount: 5000 }));
    await sentAfter(from, /BLOCKED by the rule for POST \/api\/refund/);
    // ---- Budget violation ----
    from = tg.sent.length;
    replyTo(promptId, JSON.stringify({ orderId: "#8", amount: 400 }));
    await sentAfter(from, /exceeds the spending budget/);
    assert.equal(await pendingStatus(h.dbPath, id), "PENDING");
    assert.equal(h.hits.length, 0);

    // ---- Valid edit ----
    from = tg.sent.length;
    replyTo(promptId, JSON.stringify({ orderId: "#8", amount: 120 }));
    await waitFor(async () => (await pendingStatus(h.dbPath, id)) === "APPROVED", 6000, "approved with edits");
    assert.deepEqual(h.hits[0].body, { orderId: "#8", amount: 120 }, "the edited payload ran");
    await sentAfter(from, new RegExp(`Edited & Approved #${id} by telegram:@u777`));
    const edited = await waitFor(() => tg.calls.find((c) => c.method === "editMessageText"), 4000, "editMessageText");
    assert.equal(edited.body.message_id, alertMessageId, "the original alert is updated");
    assert.deepEqual(edited.body.reply_markup, { inline_keyboard: [] }, "inline keyboard removed");
    assert.match(edited.body.text, /Edited &amp; Approved/);

    const log = await sealedApproval(h.dbPath, id);
    assert.equal(log.approved_by, "Admin (Telegram @u777)");
    assert.match(log.original_payload, /"amount":250/);
    assert.match(log.modified_payload, /"amount":120/);
    const row = await sqliteGet<{ decided_by: string; modified_body: string }>(h.dbPath, "SELECT decided_by, modified_body FROM pending_actions WHERE id = ?", [id]);
    assert.equal(row?.decided_by, "telegram:@u777");
    assert.match(String(row?.modified_body), /"amount":120/);

    // The session is gone: a late reply does nothing.
    from = tg.sent.length;
    replyTo(promptId, JSON.stringify({ orderId: "#8", amount: 1 }));
    await sleep(1500);
    assert.equal(h.hits.length, 1, "executed exactly once");
  });

  test("an oversized payload gets a dashboard notice instead of a ForceReply prompt", async () => {
    const tg = await fakeTelegram(TG_TOKEN);
    const h = await makeHarness({ rules: RULES, license: testLicense("PRO"), gatewayOptions: { telegramApiBase: tg.base, telegramPollTimeoutSec: 1, slackApiBase: DEAD_API } });
    assert.equal((await h.admin("POST", "/setup", { notifications: { telegram: { enabled: true, mode: "polling", botToken: TG_TOKEN, chatId: TG_CHAT } } })).status, 200);
    await waitFor(async () => (await h.admin("GET", "/setup")).data.bridges.telegram.state === "connected", 8000, "telegram bridge connected");

    const id = await queue(h.base, "/api/refund", { amount: 10, note: "x".repeat(4200) });
    const i = await waitFor(() => {
      const k = tg.sent.findIndex((m) => String(m.text).includes(`#${id}`));
      return k >= 0 ? k + 1 : null;
    }, 5000, "alert");
    const editBtn = tg.sent[i - 1].reply_markup.inline_keyboard[1][0];
    const from = tg.sent.length;
    tg.push({ callback_query: { id: "cq-big", data: editBtn.callback_data, from: { id: 777, username: "u777" }, message: { message_id: i, chat: { id: Number(TG_CHAT) } } } });
    const notice = await waitFor(() => tg.sent.slice(from).find((m) => /too large to edit in Telegram/.test(String(m.text))), 5000, "too-large notice");
    assert.match(notice.text, /Mont dashboard/);
    assert.ok(!tg.sent.slice(from).some((m) => m.reply_markup?.force_reply), "no ForceReply prompt");
    assert.equal(await pendingStatus(h.dbPath, id), "PENDING");
  });
});
