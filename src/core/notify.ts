import crypto from "crypto";
import type { GatewaySettings, PendingRow } from "./types";
import type { SettingsStore } from "./settingsStore";
import type { Redactor } from "./redactor";
import type { GatewayContext } from "./context";
import { DEFAULT_WORKSPACE_ID, MAX_NOTIFY_JUSTIFICATION_CHARS, MAX_NOTIFY_PAYLOAD_CHARS, NOTIFY_TIMEOUT_MS, PENDING_TTL_MS, REDACTED } from "./constants";
import { buildApprovalLink, parseButtonToken, signButtonToken, verifyButtonToken } from "./approvalSigning";
import type { CallbackDecision } from "./approvalSigning";
import { findHighRiskFields } from "./utils";
import { buildSummary, modeLabel, summaryLines } from "./protection";
import type { LicenseFeatures } from "./license";
import type { ButtonDecision } from "./approvalSigning";
import type { ServiceResult } from "./approvals";
import {
  CHAT_EDIT_REQUIRES_PRO,
  EditSessionStore,
  SLACK_EDIT_BLOCK_ID,
  SLACK_EDIT_CALLBACK_ID,
  SLACK_EDIT_INPUT_ACTION_ID,
  SLACK_EDIT_MAX_CHARS,
  TELEGRAM_MAX_MESSAGE_CHARS,
  TOO_LARGE_FOR_CHAT,
  editablePayload,
  parseChatEdit,
} from "./chatEdit";
import type { Workspace } from "./workspaces";

/**
 * Mobile approval bridge. Zero dependencies: native fetch and the built-in WebSocket client.
 *
 * Channels and how a decision gets back to the gateway:
 *   Telegram, mode "polling"  inline buttons with signed callback_data; this process long-polls
 *                             getUpdates OUTBOUND. No public URL, no tunnel, no open port.
 *   Telegram, mode "links"    URL buttons -> signed confirmation page (needs a Public URL).
 *   Slack, mode "socket"      bot message with buttons; taps arrive over an OUTBOUND Socket Mode
 *                             WebSocket. No public URL, no tunnel, no open port.
 *   Slack, mode "webhook"     incoming webhook with URL buttons -> confirmation page (needs a Public URL).
 *   Custom webhook            signed JSON with approveUrl / rejectUrl (when a Public URL is set).
 *
 * Every button is bound to one queued row with an HMAC (approvalSigning.ts). Taps are accepted only
 * from the configured chat / channel and, if configured, only from listed approver ids. Everything
 * sent out is scrubbed by the redactor first.
 */

export interface PendingNotice {
  id: number;
  /** pending_actions.timestamp, bound into the link / button signature. */
  queuedAt: string;
  expiresAt: number;
  method: string;
  path: string;
  /** Redacted JSON body text (or null). */
  body: string | null;
  query: Record<string, unknown>;
  callerIp: string | null;
  callerUa: string | null;
  agentKey: string | null;
  agentKeyPrefix: string | null;
  agentReason: string | null;
  matchedPolicy: string | null;
  /** Client workspace (v2): labels the message and routes it to the workspace's own chat / channel. */
  workspace?: NoticeWorkspace | null;
}

export interface NoticeWorkspace {
  id: number;
  name: string;
  slug: string;
  isDefault: boolean;
  telegramChatId: string | null;
  slackChannel: string | null;
}

export function workspaceNotice(ws: Workspace | undefined | null): NoticeWorkspace | null {
  if (!ws) return null;
  return { id: ws.id, name: ws.name, slug: ws.slug, isDefault: ws.isDefault, telegramChatId: ws.telegramChatId, slackChannel: ws.slackChannel };
}

/** "[Acme Outfitters] " for client workspaces, "" for the default one. */
function wsLabel(n: PendingNotice): string {
  return n.workspace && !n.workspace.isDefault ? `[${n.workspace.name}] ` : "";
}

export interface ChannelResult {
  channel: "slack" | "telegram" | "webhook";
  ok: boolean;
  status?: number;
  error?: string;
}

export interface Notifier {
  /** Fire-and-forget safe: never throws, never rejects. */
  notifyPending(notice: PendingNotice): Promise<ChannelResult[]>;
  /** Sends a sample notice to every enabled channel (used by the Setup tab). */
  sendTest(): Promise<ChannelResult[]>;
  /** Plain alert (security alerts, digest, emergency mode) to every enabled channel. Never rejects. */
  sendAlert(title: string, lines: string[]): Promise<ChannelResult[]>;
}

export interface BridgeEndpoints {
  telegramApiBase: string;
  slackApiBase: string;
  /** Long-poll timeout for getUpdates, seconds (0 = short polling). */
  telegramPollTimeoutSec: number;
}

export const TEST_BUTTON_TOKEN = "mont:test";

/** Telegram callback_data prefix / Slack action_id of the signed in-chat "Edit & Approve" button (see chatEdit.ts). */
export const EDIT_BUTTON_PREFIX = "mont:E:";
export const SLACK_EDIT_ACTION_ID = "mont_edit";

/**
 * Which zero-tunnel button channels (Telegram polling, Slack Socket Mode) may run, given the license.
 * Community gets one: Telegram when both are configured (deterministic), Slack otherwise. Paid tiers get both.
 */
export function phoneButtonChannels(features: LicenseFeatures, n: GatewaySettings["notifications"]): { telegram: boolean; slack: boolean } {
  if (!features.interactiveApprovals) return { telegram: false, slack: false };
  let budget = features.maxPhoneApprovalChannels;
  const telegram = n.telegram.enabled && n.telegram.mode === "polling" && budget-- > 0;
  const slack = n.slack.enabled && n.slack.mode === "socket" && budget-- > 0;
  return { telegram, slack };
}

/** Number of zero-tunnel button channels a notifications config turns on. */
export function zeroTunnelChannelCount(n: GatewaySettings["notifications"]): number {
  return (n.telegram.enabled && n.telegram.mode === "polling" ? 1 : 0) + (n.slack.enabled && n.slack.mode === "socket" ? 1 : 0);
}

// ---------------------------------------------------------------------------
// Formatting
// ---------------------------------------------------------------------------
function prettyBody(body: string | null): string {
  if (!body) return "(no body)";
  let text: string;
  try {
    text = JSON.stringify(JSON.parse(body), null, 2);
  } catch {
    text = body;
  }
  return text.length > MAX_NOTIFY_PAYLOAD_CHARS ? `${text.slice(0, MAX_NOTIFY_PAYLOAD_CHARS)}\n… [truncated]` : text;
}

function riskLines(body: string | null): string[] {
  if (!body) return [];
  try {
    return findHighRiskFields(JSON.parse(body)).map((f) => `${f.path} = ${JSON.stringify(f.value)}`);
  } catch {
    return [];
  }
}

function callerLine(n: PendingNotice): string {
  const parts: string[] = [];
  if (n.agentKey) parts.push(`key "${n.agentKey}"${n.agentKeyPrefix ? ` (${n.agentKeyPrefix}…)` : ""}`);
  if (n.callerIp) parts.push(`IP ${n.callerIp}`);
  if (n.callerUa) parts.push(`UA ${n.callerUa.slice(0, 80)}`);
  return parts.join(" · ") || "unknown caller";
}

function links(settings: GatewaySettings, secret: string, n: PendingNotice): { approve: string; reject: string } | null {
  if (!settings.publicBaseUrl) return null;
  const exp = Math.min(n.expiresAt, Date.now() + PENDING_TTL_MS);
  return {
    approve: buildApprovalLink(settings.publicBaseUrl, secret, { id: n.id, decision: "APPROVE", exp, queuedAt: n.queuedAt }),
    reject: buildApprovalLink(settings.publicBaseUrl, secret, { id: n.id, decision: "REJECT", exp, queuedAt: n.queuedAt }),
  };
}

function buttonTokens(secret: string, n: PendingNotice): { approve: string; reject: string; edit: string } {
  if (n.id === 0) return { approve: TEST_BUTTON_TOKEN, reject: TEST_BUTTON_TOKEN, edit: TEST_BUTTON_TOKEN };
  return {
    approve: signButtonToken(secret, n.id, "APPROVE", n.queuedAt),
    reject: signButtonToken(secret, n.id, "REJECT", n.queuedAt),
    edit: signButtonToken(secret, n.id, "EDIT", n.queuedAt),
  };
}

/** Telegram inline keyboard: Approve / Reject, then Edit & Approve (shown on every tier; Community gets a Pro notice). */
function telegramKeyboard(t: { approve: string; reject: string; edit: string }): unknown {
  return {
    inline_keyboard: [
      [
        { text: "✅ Approve", callback_data: t.approve },
        { text: "⛔ Reject", callback_data: t.reject },
      ],
      [{ text: "✏️ Edit & Approve", callback_data: t.edit }],
    ],
  };
}

const escSlack = (s: string): string => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
const escHtml = (s: string): string => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

/** Body signature for receivers: hex HMAC-SHA256 over "<timestamp>.<raw body>". */
export function signWebhookBody(secret: string, timestamp: string, body: string): string {
  return crypto.createHmac("sha256", secret).update(`${timestamp}.${body}`, "utf8").digest("hex");
}

async function postJson(url: string, body: unknown, headers: Record<string, string> = {}): Promise<{ status: number; json: unknown; text: string }> {
  const res = await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json; charset=utf-8", ...headers },
    body: typeof body === "string" ? body : JSON.stringify(body),
    redirect: "error",
    signal: AbortSignal.timeout(NOTIFY_TIMEOUT_MS),
  });
  const text = (await res.text().catch(() => "")).slice(0, 2000);
  let json: unknown = null;
  try {
    json = JSON.parse(text);
  } catch {
    json = null;
  }
  return { status: res.status, json, text };
}

function slackOk(r: { status: number; json: unknown; text: string }): ChannelResult {
  const ok = r.status >= 200 && r.status < 300 && (r.json === null || (r.json as { ok?: unknown }).ok !== false);
  const err = (r.json as { error?: unknown } | null)?.error;
  return { channel: "slack", ok, status: r.status, ...(ok ? {} : { error: typeof err === "string" ? err : r.text.slice(0, 300) }) };
}

function slackText(n: PendingNotice): string {
  const risks = riskLines(n.body);
  return (
    `*${escSlack(n.method)}* \`${escSlack(n.path)}\`\n` +
    `*Caller:* ${escSlack(callerLine(n))}\n` +
    (n.matchedPolicy ? `*Matched:* ${escSlack(n.matchedPolicy)}\n` : "") +
    (risks.length ? `:warning: *High-risk fields:* ${escSlack(risks.join(", "))}` : "")
  );
}

/** The agent's justification, capped for chat. Shown last, right above Approve / Reject. */
function justificationText(n: PendingNotice): string | null {
  if (!n.agentReason) return null;
  return n.agentReason.length > MAX_NOTIFY_JUSTIFICATION_CHARS ? `${n.agentReason.slice(0, MAX_NOTIFY_JUSTIFICATION_CHARS)}…` : n.agentReason;
}

/** Slack block quote: every line prefixed with "> " so a multi-line reason stays inside the quote. */
const slackQuote = (s: string): string => s.split("\n").map((l) => `>${escSlack(l)}`).join("\n");

function slackJustificationBlock(n: PendingNotice): unknown {
  const j = justificationText(n);
  return {
    type: "section",
    text: {
      type: "mrkdwn",
      text: j ? `:speech_balloon: *Agent's Justification*\n${slackQuote(j)}` : ":grey_question: *Agent's Justification:* _none given. The agent did not say why it wants to do this._",
    },
  };
}

function slackBlocks(n: PendingNotice, actions: unknown | null, footer: string | null): unknown[] {
  const blocks: unknown[] = [
    { type: "header", text: { type: "plain_text", text: n.id === 0 ? "Test notification" : `${wsLabel(n)}Approval needed: #${n.id}`.slice(0, 150), emoji: false } },
    { type: "section", text: { type: "mrkdwn", text: slackText(n) } },
    { type: "section", text: { type: "mrkdwn", text: "```" + escSlack(prettyBody(n.body)).replace(/```/g, "'''") + "```" } },
    // Directly above the buttons: the human reads WHY before deciding.
    slackJustificationBlock(n),
  ];
  if (actions) blocks.push(actions);
  if (footer) blocks.push({ type: "context", elements: [{ type: "mrkdwn", text: footer }] });
  return blocks;
}

function telegramText(n: PendingNotice, footer: string | null): string {
  const risks = riskLines(n.body);
  const j = justificationText(n);
  return (
    `<b>${n.id === 0 ? "Test notification" : `${escHtml(wsLabel(n))}Approval needed: #${n.id}`}</b>\n` +
    `<b>${escHtml(n.method)}</b> <code>${escHtml(n.path)}</code>\n` +
    `<b>Caller:</b> ${escHtml(callerLine(n))}\n` +
    (n.matchedPolicy ? `<b>Matched:</b> ${escHtml(n.matchedPolicy)}\n` : "") +
    (risks.length ? `⚠️ <b>High-risk fields:</b> ${escHtml(risks.join(", "))}\n` : "") +
    `<pre>${escHtml(prettyBody(n.body))}</pre>\n` +
    // Last line of the message = directly above the inline Approve / Reject buttons.
    (j
      ? `\n💬 <b>Agent's Justification</b>\n<blockquote>${escHtml(j)}</blockquote>`
      : `\n❔ <b>Agent's Justification:</b> <i>none given. The agent did not say why it wants to do this.</i>`) +
    (footer ? `\n\n${escHtml(footer)}` : "")
  );
}

// ---------------------------------------------------------------------------
// Senders
// ---------------------------------------------------------------------------
async function sendSlackWebhook(webhookUrl: string, n: PendingNotice, l: ReturnType<typeof links>): Promise<ChannelResult> {
  const actions = l
    ? {
        type: "actions",
        elements: [
          { type: "button", text: { type: "plain_text", text: "Approve" }, style: "primary", url: l.approve },
          { type: "button", text: { type: "plain_text", text: "Reject" }, style: "danger", url: l.reject },
        ],
      }
    : null;
  const footer = l ? null : "Set a Public URL in Gateway Setup, or switch Slack to Socket Mode, to get one-tap Approve / Reject buttons.";
  const r = await postJson(webhookUrl, { text: `Approval needed: ${n.method} ${n.path} (#${n.id})`, blocks: slackBlocks(n, actions, footer) });
  return slackOk(r);
}

const PRO_BUTTONS_FOOTER =
  "Community includes one zero-tunnel button channel (Telegram polling OR Slack Socket Mode), and it is in use by the other channel. Approve this request in the dashboard, or activate Pro / the 7-day trial to use both.";

async function sendSlackBot(
  base: string,
  s: GatewaySettings["notifications"]["slack"],
  secret: string,
  n: PendingNotice,
  interactive: boolean
): Promise<ChannelResult> {
  const t = buttonTokens(secret, n);
  const actions = interactive
    ? {
        type: "actions",
        block_id: `mont_${n.id}`,
        elements: [
          { type: "button", action_id: "mont_approve", text: { type: "plain_text", text: "Approve" }, style: "primary", value: t.approve },
          { type: "button", action_id: "mont_reject", text: { type: "plain_text", text: "Reject" }, style: "danger", value: t.reject },
          { type: "button", action_id: SLACK_EDIT_ACTION_ID, text: { type: "plain_text", text: "Edit & Approve" }, value: t.edit },
        ],
      }
    : null;
  const r = await postJson(
    `${base}/chat.postMessage`,
    {
      channel: n.workspace?.slackChannel || s.channelId,
      text: `${wsLabel(n)}Approval needed: ${n.method} ${n.path} (#${n.id})`,
      blocks: slackBlocks(n, actions, interactive ? null : PRO_BUTTONS_FOOTER),
      unfurl_links: false,
    },
    { authorization: `Bearer ${s.botToken}` }
  );
  return slackOk(r);
}

async function sendTelegram(
  base: string,
  s: GatewaySettings["notifications"]["telegram"],
  secret: string,
  n: PendingNotice,
  l: ReturnType<typeof links>,
  interactive = true
): Promise<ChannelResult> {
  const payload: Record<string, unknown> = { chat_id: n.workspace?.telegramChatId || s.chatId, parse_mode: "HTML", disable_web_page_preview: true };
  if (s.mode === "polling" && !interactive) {
    // Community: the message still arrives; buttons fall back to signed links when a Public URL exists.
    payload.text = telegramText(n, l ? null : PRO_BUTTONS_FOOTER);
    if (l) payload.reply_markup = { inline_keyboard: [[{ text: "✅ Approve", url: l.approve }, { text: "⛔ Reject", url: l.reject }]] };
  } else if (s.mode === "polling") {
    const t = buttonTokens(secret, n);
    payload.text = telegramText(n, null);
    payload.reply_markup = telegramKeyboard(t);
  } else if (l) {
    payload.text = telegramText(n, null);
    payload.reply_markup = { inline_keyboard: [[{ text: "✅ Approve", url: l.approve }, { text: "⛔ Reject", url: l.reject }]] };
  } else {
    payload.text = telegramText(n, "Set a Public URL in Gateway Setup, or switch Telegram to polling mode, to get one-tap buttons.");
  }
  const r = await postJson(`${base}/bot${encodeURIComponent(s.botToken)}/sendMessage`, payload);
  const ok = r.status >= 200 && r.status < 300;
  // Never echo the bot token in an error.
  return { channel: "telegram", ok, status: r.status, ...(ok ? {} : { error: r.text.split(s.botToken).join("[token]").slice(0, 300) }) };
}

async function sendWebhook(url: string, secret: string, n: PendingNotice, l: ReturnType<typeof links>): Promise<ChannelResult> {
  let parsedBody: unknown = null;
  try {
    parsedBody = n.body ? JSON.parse(n.body) : null;
  } catch {
    parsedBody = n.body;
  }
  const body = JSON.stringify({
    event: "approval.pending",
    // The #id shown in Telegram / Slack and searched in the dashboard (also action.id).
    requestId: n.id,
    action: {
      id: n.id,
      queuedAt: n.queuedAt,
      expiresAt: new Date(n.expiresAt).toISOString(),
      method: n.method,
      path: n.path,
      body: parsedBody,
      query: n.query,
      caller: { ip: n.callerIp, userAgent: n.callerUa, agentKey: n.agentKey, agentKeyPrefix: n.agentKeyPrefix },
      agentReason: n.agentReason,
      justification: n.agentReason,
      matchedPolicy: n.matchedPolicy,
      highRiskFields: riskLines(n.body),
    },
    approveUrl: l?.approve ?? null,
    rejectUrl: l?.reject ?? null,
  });
  const ts = String(Math.floor(Date.now() / 1000));
  const headers: Record<string, string> = {
    "x-mont-event": "approval.pending",
    "x-mont-timestamp": ts,
    "x-mont-request-id": String(n.id),
    // Lets a receiver drop a redelivery of the same notification (same scheme as the rollback webhook).
    "idempotency-key": `mont-pending-${n.id}`,
  };
  if (secret) headers["x-mont-signature"] = `sha256=${signWebhookBody(secret, ts, body)}`;
  const r = await postJson(url, body, headers);
  const ok = r.status >= 200 && r.status < 300;
  return { channel: "webhook", ok, status: r.status, ...(ok ? {} : { error: r.text.slice(0, 300) }) };
}

// ---------------------------------------------------------------------------
// Notifier
// ---------------------------------------------------------------------------
export function createNotifier(
  settingsStore: SettingsStore,
  redactor: Redactor,
  endpoints: BridgeEndpoints,
  /** Current license features (button channel count, per-client routing). */
  features: () => LicenseFeatures
): Notifier {
  async function dispatch(raw: PendingNotice): Promise<ChannelResult[]> {
    let settings: GatewaySettings;
    let secret: string;
    try {
      settings = settingsStore.get();
      secret = settingsStore.approvalSigningSecret();
    } catch (err) {
      console.error("Notifications skipped:", err);
      return [];
    }
    // Per-client chat / channel routing is Agency-only; otherwise every workspace uses the main chat.
    const routed = features().perClientRouting;
    // Defence in depth: callers pass already-redacted data, but nothing leaves unscrubbed.
    const n: PendingNotice = {
      ...raw,
      workspace: raw.workspace && !routed ? { ...raw.workspace, telegramChatId: null, slackChannel: null } : raw.workspace,
      path: redactor.text(raw.path),
      body: redactor.jsonText(raw.body),
      query: redactor.json(raw.query) as Record<string, unknown>,
      callerUa: raw.callerUa ? redactor.text(raw.callerUa) : null,
      agentReason: raw.agentReason ? redactor.text(raw.agentReason) : null,
      matchedPolicy: raw.matchedPolicy ? redactor.text(raw.matchedPolicy) : raw.matchedPolicy,
    };
    const l = links(settings, secret, n);
    const { slack, telegram, webhook } = settings.notifications;
    // Basic Approve / Reject buttons are on every tier; Community runs one zero-tunnel channel.
    const buttons = phoneButtonChannels(features(), settings.notifications);
    const jobs: Array<Promise<ChannelResult>> = [];
    const guard = (channel: ChannelResult["channel"], p: Promise<ChannelResult>): Promise<ChannelResult> =>
      p.catch((err: unknown) => ({ channel, ok: false, error: err instanceof Error ? err.message : String(err) }));

    if (slack.enabled) {
      const channel = n.workspace?.slackChannel || slack.channelId;
      if (slack.mode === "socket" && slack.botToken && channel) jobs.push(guard("slack", sendSlackBot(endpoints.slackApiBase, slack, secret, n, buttons.slack)));
      else if (slack.mode === "webhook" && slack.webhookUrl) jobs.push(guard("slack", sendSlackWebhook(slack.webhookUrl, n, l)));
    }
    if (telegram.enabled && telegram.botToken && (n.workspace?.telegramChatId || telegram.chatId)) {
      jobs.push(guard("telegram", sendTelegram(endpoints.telegramApiBase, telegram, secret, n, l, buttons.telegram)));
    }
    if (webhook.enabled && webhook.url) jobs.push(guard("webhook", sendWebhook(webhook.url, webhook.secret, n, l)));

    const results = await Promise.all(jobs);
    for (const r of results) {
      if (!r.ok) console.error(`[agent-gateway] ${r.channel} notification failed:`, r.status ?? "", r.error ?? "");
    }
    return results;
  }

  async function alert(rawTitle: string, rawLines: string[]): Promise<ChannelResult[]> {
    let settings: GatewaySettings;
    try {
      settings = settingsStore.get();
    } catch {
      return [];
    }
    const title = redactor.text(rawTitle);
    const lines = rawLines.map((l) => redactor.text(l));
    const { slack, telegram, webhook } = settings.notifications;
    const jobs: Array<Promise<ChannelResult>> = [];
    const guard = (channel: ChannelResult["channel"], p: Promise<ChannelResult>): Promise<ChannelResult> =>
      p.catch((err: unknown) => ({ channel, ok: false, error: err instanceof Error ? err.message : String(err) }));

    if (slack.enabled) {
      const text = `*${escSlack(title)}*\n${lines.map((l) => `• ${escSlack(l)}`).join("\n")}`;
      if (slack.mode === "socket" && slack.botToken && slack.channelId) {
        jobs.push(guard("slack", postJson(`${endpoints.slackApiBase}/chat.postMessage`, { channel: slack.channelId, text }, { authorization: `Bearer ${slack.botToken}` }).then(slackOk)));
      } else if (slack.mode === "webhook" && slack.webhookUrl) {
        jobs.push(guard("slack", postJson(slack.webhookUrl, { text }).then(slackOk)));
      }
    }
    if (telegram.enabled && telegram.botToken && telegram.chatId) {
      const text = `<b>${escHtml(title)}</b>\n${lines.map((l) => `• ${escHtml(l)}`).join("\n")}`;
      jobs.push(
        guard(
          "telegram",
          postJson(`${endpoints.telegramApiBase}/bot${encodeURIComponent(telegram.botToken)}/sendMessage`, { chat_id: telegram.chatId, text, parse_mode: "HTML" }).then((r) => ({
            channel: "telegram" as const,
            ok: r.status >= 200 && r.status < 300,
            status: r.status,
          }))
        )
      );
    }
    if (webhook.enabled && webhook.url) {
      const body = JSON.stringify({ event: "alert", title, lines, at: new Date().toISOString() });
      const ts = String(Math.floor(Date.now() / 1000));
      const headers: Record<string, string> = { "x-mont-event": "alert", "x-mont-timestamp": ts };
      if (webhook.secret) headers["x-mont-signature"] = `sha256=${signWebhookBody(webhook.secret, ts, body)}`;
      jobs.push(guard("webhook", postJson(webhook.url, body, headers).then((r) => ({ channel: "webhook" as const, ok: r.status >= 200 && r.status < 300, status: r.status }))));
    }
    return Promise.all(jobs);
  }

  return {
    sendAlert: (title, lines) => alert(title, lines).catch(() => []),
    notifyPending: (n) => dispatch(n).catch(() => []),
    sendTest: () =>
      dispatch({
        id: 0,
        queuedAt: new Date().toISOString(),
        expiresAt: Date.now() + 10 * 60_000,
        method: "POST",
        path: "/api/test-notification",
        body: JSON.stringify({ amount: 250, currency: "USD", note: "This is a test from Mont Gateway setup." }),
        query: {},
        callerIp: "127.0.0.1",
        callerUa: "mont-setup-test",
        agentKey: null,
        agentKeyPrefix: null,
        agentReason: "Customer reported a double charge on order #1001; refunding the duplicate payment. (Sample: this is a test from Mont setup.)",
        matchedPolicy: "test",
      }),
  };
}

// ---------------------------------------------------------------------------
// Outbound approval workers (Telegram long-polling, Slack Socket Mode)
// ---------------------------------------------------------------------------
export type BridgeState = "disabled" | "connecting" | "connected" | "standby" | "error";

export interface BridgeStatus {
  state: BridgeState;
  detail: string | null;
  lastEventAt: string | null;
}

export interface ApprovalBridges {
  start(): void;
  stop(): Promise<void>;
  /** Re-read settings now (called after every settings save). */
  kick(): void;
  status(): { telegram: BridgeStatus; slack: BridgeStatus };
}

const LEASE_TTL_MS = 60_000;

/** One poller per channel across every gateway process sharing this database. */
async function holdLease(ctx: GatewayContext, channel: string): Promise<boolean> {
  const key = `bridge_lease:${channel}`;
  const now = Date.now();
  const value = JSON.stringify({ owner: ctx.instanceId, expiresAt: now + LEASE_TTL_MS });
  const r = await ctx.db.run(
    `INSERT INTO system_settings (key, value) VALUES (?, ?)
     ON CONFLICT(key) DO UPDATE SET value = excluded.value
     WHERE json_extract(system_settings.value, '$.owner') = ? OR json_extract(system_settings.value, '$.expiresAt') < ?`,
    [key, value, ctx.instanceId, now]
  );
  return r.changes > 0;
}

async function releaseLease(ctx: GatewayContext, channel: string): Promise<void> {
  await ctx.db
    .run("DELETE FROM system_settings WHERE key = ? AND json_extract(value, '$.owner') = ?", [`bridge_lease:${channel}`, ctx.instanceId])
    .catch(() => undefined);
}

function approverList(raw: string): string[] {
  return raw
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

interface TgCallbackQuery {
  id: string;
  data?: string;
  from: { id: number; username?: string; first_name?: string };
  message?: { message_id: number; chat: { id: number; username?: string } };
}

interface TgMessage {
  message_id: number;
  text?: string;
  from?: { id: number; username?: string };
  chat: { id: number; username?: string };
  /** Set when the user replied to a message (the Edit & Approve ForceReply prompt). */
  reply_to_message?: { message_id: number };
}

/** Rebuilds a notification from a stored (already redacted) approval row. */
export function noticeFromRow(row: PendingRow, workspace?: Workspace): PendingNotice {
  let query: Record<string, unknown> = {};
  try {
    query = row.query_json ? (JSON.parse(row.query_json) as Record<string, unknown>) : {};
  } catch {
    query = {};
  }
  return {
    id: row.id,
    queuedAt: row.timestamp,
    expiresAt: row.expires_at ?? Date.now() + PENDING_TTL_MS,
    method: row.method,
    path: row.path,
    body: row.body,
    query,
    callerIp: row.caller_ip,
    callerUa: row.caller_ua,
    agentKey: row.agent_key,
    agentKeyPrefix: row.agent_key_prefix,
    agentReason: row.agent_reason,
    matchedPolicy: row.matched_policy,
    workspace: workspaceNotice(workspace),
  };
}

/** Socket Mode "interactive" payloads we handle: block_actions (button clicks) and view_submission (modals). */
interface SlackInteractive {
  type: string;
  user?: { id: string; username?: string; name?: string };
  channel?: { id: string };
  /** Slack sends the clicked message's blocks back with every button click. */
  message?: { ts: string; blocks?: unknown[] };
  actions?: Array<{ action_id?: string; value?: string }>;
  /** Short-lived id that lets a button click open a modal (views.open). */
  trigger_id?: string;
  view?: {
    callback_id?: string;
    private_metadata?: string;
    state?: { values?: Record<string, Record<string, { value?: string | null }>> };
  };
}
type SlackBlockActions = SlackInteractive;

/** What the Edit & Approve modal carries in private_metadata (set by us; the token is re-verified on submit). */
interface SlackEditMeta {
  approvalId: number;
  workspaceId: number;
  channel: string;
  messageTs: string | null;
  /** The signed EDIT button token. */
  token: string;
}

/** Answer a modal submission's ack before Slack's 3-second limit. */
const SLACK_ACK_DEADLINE_MS = 2_500;

/**
 * The message after a decision: the original request details stay (like Telegram, which only
 * drops the keyboard), the buttons go, and the outcome is appended. Falls back to the outcome
 * alone when Slack did not send the original blocks.
 */
export function settledSlackBlocks(original: unknown[] | undefined, outcome: string): unknown[] {
  const outcomeBlock = { type: "context", elements: [{ type: "mrkdwn", text: escSlack(outcome) }] };
  const kept = (original ?? []).filter((b) => {
    const type = (b as { type?: unknown } | null)?.type;
    return typeof type === "string" && type !== "actions";
  });
  // Slack allows 50 blocks per message; ours has 4-6, but never fail an update on a long one.
  return kept.length > 0 ? [...kept.slice(0, 49), outcomeBlock] : [{ type: "section", text: { type: "mrkdwn", text: escSlack(outcome) } }];
}

/** Where a button tap came from. A client's approvals can only be decided from that client's chat / channel. */
type TapOrigin = { channel: "telegram"; chatMatches: (configured: string) => boolean } | { channel: "slack"; channelId: string };

/** Agency-only: whether workspaces' own Telegram chats / Slack channels are honoured. */
function clientRouting(ctx: GatewayContext): boolean {
  return ctx.license.current().features.perClientRouting;
}

const canEditInChat = (ctx: GatewayContext): boolean => ctx.license.current().features.payloadPatching;

/** Which chat / channel may decide a workspace's approvals (the workspace's own one on Agency). */
function decidingChannel(ctx: GatewayContext, workspaceId: number | null): { telegramChatId: string; slackChannel: string } {
  const ws = clientRouting(ctx) ? ctx.workspaces.get(workspaceId ?? DEFAULT_WORKSPACE_ID) : undefined;
  const n = ctx.settings.get().notifications;
  return { telegramChatId: ws?.telegramChatId || n.telegram.chatId, slackChannel: ws?.slackChannel || n.slack.channelId };
}

/**
 * Verifies a button token against its queued row and that the tap came from the chat / channel
 * that may decide that row's workspace. Returns the full row on success.
 */
async function resolveButton(
  ctx: GatewayContext,
  token: string,
  origin: TapOrigin
): Promise<{ ok: true; decision: ButtonDecision; row: PendingRow } | { ok: false; text: string }> {
  const parsed = parseButtonToken(token);
  if (!parsed) return { ok: false, text: "This button is not valid." };
  const row = await ctx.db.get<PendingRow>("SELECT * FROM pending_actions WHERE id = ?", [parsed.id]);
  if (!row || !verifyButtonToken(ctx.settings.approvalSigningSecret(), parsed, row.timestamp)) {
    return { ok: false, text: "This button is not valid for that request." };
  }
  const allowedIn = decidingChannel(ctx, row.workspace_id);
  const allowed = origin.channel === "telegram" ? origin.chatMatches(allowedIn.telegramChatId) : origin.channelId === allowedIn.slackChannel;
  if (!allowed) {
    console.error(`[agent-gateway] Refused a ${origin.channel} button for action #${parsed.id} from a chat that does not belong to its workspace.`);
    return { ok: false, text: `#${parsed.id} belongs to another client workspace; it can only be decided from that workspace's chat or the dashboard.` };
  }
  return { ok: true, decision: parsed.decision, row };
}

/** Chat wording for a decide() result. `settled` = the message's buttons can no longer do anything. */
function describeOutcome(result: ServiceResult, id: number, actor: string, edited = false): { ok: boolean; settled: boolean; text: string } {
  const body = result.body as { status?: string; message?: string; replayStatus?: number; alreadyTaken?: boolean; decided_by?: string | null };
  if (result.status >= 200 && result.status < 300) {
    const verb =
      body.status === "REJECTED"
        ? "⛔ Rejected"
        : edited
          ? body.status === "EXECUTING"
            ? "✏️ Edited & Approved (executing)"
            : "✏️ Edited & Approved"
          : body.status === "EXECUTING"
            ? "✅ Approved (executing)"
            : "✅ Approved and executed";
    return { ok: true, settled: true, text: `${verb} #${id} by ${actor}${body.replayStatus !== undefined ? ` · target replied HTTP ${body.replayStatus}` : ""}` };
  }
  if (body.alreadyTaken) {
    // Second tap, or decided elsewhere (dashboard / another approver / phone link) first.
    const state =
      body.status === "EXPIRED" ? "it expired before anyone decided it" : `it is already ${String(body.status ?? "decided").toLowerCase()}${body.decided_by ? ` by ${body.decided_by}` : ""}`;
    return { ok: false, settled: true, text: `ℹ️ Already handled: #${id} was not changed, ${state}.` };
  }
  return { ok: false, settled: false, text: `#${id} not changed: ${body.message ?? "it could not be decided."}` };
}

function telegramChatMatcher(chat: { id: number; username?: string }): (configured: string) => boolean {
  return (configured) => {
    const c = configured.trim();
    return c !== "" && (String(chat.id) === c || (c.startsWith("@") && chat.username?.toLowerCase() === c.slice(1).toLowerCase()));
  };
}

/**
 * Verifies a button token against its queued row and applies the decision.
 * `settled` is true when the message's buttons can no longer do anything (decided now, or
 * already decided / expired before this tap), so the bridge removes them.
 */
async function decideFromButton(ctx: GatewayContext, token: string, actor: string, origin: TapOrigin): Promise<{ ok: boolean; settled: boolean; text: string }> {
  const resolved = await resolveButton(ctx, token, origin);
  if (!resolved.ok) return { ok: false, settled: false, text: resolved.text };
  // An EDIT token never decides on its own (the bridges route it to the edit flow before this).
  if (resolved.decision === "EDIT") return { ok: false, settled: false, text: "This button is not valid." };
  const result = await ctx.approvals.decide(resolved.row.id, resolved.decision as CallbackDecision, actor);
  return describeOutcome(result, resolved.row.id, actor);
}

/** "Not PENDING any more" wording for an Edit & Approve tap on a decided / expired row. */
function notPendingText(row: PendingRow): string {
  return row.status === "EXPIRED" || (row.expires_at !== null && row.expires_at <= Date.now())
    ? `ℹ️ #${row.id} expired before anyone decided it; nothing to edit.`
    : `ℹ️ Already handled: #${row.id} is already ${row.status.toLowerCase()}${row.decided_by ? ` by ${row.decided_by}` : ""}; nothing to edit.`;
}

export function createApprovalBridges(ctx: GatewayContext, endpoints: BridgeEndpoints): ApprovalBridges {
  let stopped = true;
  const statuses: { telegram: BridgeStatus; slack: BridgeStatus } = {
    telegram: { state: "disabled", detail: null, lastEventAt: null },
    slack: { state: "disabled", detail: null, lastEventAt: null },
  };
  let wake = new AbortController();
  const loops: Promise<void>[] = [];
  let currentSocket: WebSocket | null = null;

  const set = (ch: "telegram" | "slack", state: BridgeState, detail: string | null = null): void => {
    statuses[ch].state = state;
    statuses[ch].detail = detail;
  };

  /** Sleeps, but wakes early on kick() / stop(). */
  const nap = (ms: number): Promise<void> =>
    new Promise((resolve) => {
      const signal = wake.signal;
      // Already woken (stop()/kick() ran while we were busy): an abort listener would never fire.
      if (stopped || signal.aborted) {
        resolve();
        return;
      }
      const t = setTimeout(done, ms);
      t.unref();
      function done(): void {
        clearTimeout(t);
        signal.removeEventListener("abort", done);
        resolve();
      }
      signal.addEventListener("abort", done, { once: true });
    });

  // ---------------- Telegram ----------------
  async function tg(method: string, token: string, body: unknown): Promise<unknown> {
    const r = await postJson(`${endpoints.telegramApiBase}/bot${encodeURIComponent(token)}/${method}`, body);
    return r.json;
  }

  async function handleTelegramCallback(token: string, s: GatewaySettings["notifications"]["telegram"], cq: TgCallbackQuery): Promise<void> {
    const answer = (text: string, alert = false): Promise<unknown> =>
      tg("answerCallbackQuery", token, { callback_query_id: cq.id, text: text.slice(0, 190), show_alert: alert }).catch(() => undefined);

    const chat = cq.message?.chat;
    const matcher = chat ? telegramChatMatcher(chat) : null;
    // The global chat, or a client workspace's own chat.
    const chatMatches =
      matcher !== null &&
      (matcher(s.chatId) || (clientRouting(ctx) && ctx.workspaces.list().some((w) => w.telegramChatId !== null && matcher(w.telegramChatId))));
    if (!chatMatches || !matcher) {
      console.error(`[agent-gateway] Ignored a Telegram button from an unexpected chat (${chat?.id ?? "none"}).`);
      await answer("This chat is not allowed to decide gateway approvals.", true);
      return;
    }
    const approvers = approverList(s.approverIds);
    if (approvers.length > 0 && !approvers.includes(String(cq.from.id))) {
      console.error(`[agent-gateway] Telegram user ${cq.from.id} tapped an approval button but is not an approver.`);
      await answer("You are not on the approver list for this gateway.", true);
      return;
    }
    if (cq.data === TEST_BUTTON_TOKEN) {
      await answer("Test button works. Real buttons approve or reject the request.");
      return;
    }
    if (cq.data?.startsWith(EDIT_BUTTON_PREFIX)) {
      await startTelegramEdit(token, cq, matcher, answer);
      statuses.telegram.lastEventAt = new Date().toISOString();
      return;
    }
    await answer("Working on it…");
    const actor = `telegram:${cq.from.username ? `@${cq.from.username}` : cq.from.id}`;
    const outcome = await decideFromButton(ctx, cq.data ?? "", actor, { channel: "telegram", chatMatches: matcher });
    if (cq.message) {
      if (outcome.settled) {
        await tg("editMessageReplyMarkup", token, { chat_id: cq.message.chat.id, message_id: cq.message.message_id, reply_markup: { inline_keyboard: [] } }).catch(() => undefined);
      }
      await tg("sendMessage", token, { chat_id: cq.message.chat.id, text: outcome.text, reply_to_message_id: cq.message.message_id }).catch(() => undefined);
    }
    statuses.telegram.lastEventAt = new Date().toISOString();
  }

  // ---- Telegram Edit & Approve (ForceReply, 100% outbound long-polling) ----
  const editSessions = new EditSessionStore();

  /**
   * Edit & Approve tap. Community: tapper-only pop-up, nothing changes. Pro / Agency / Trial: after
   * the same token + chat checks as Approve / Reject, send a ForceReply prompt holding the current
   * JSON and remember it for 10 minutes; the approver answers by replying to that prompt.
   */
  async function startTelegramEdit(
    token: string,
    cq: TgCallbackQuery,
    matcher: (configured: string) => boolean,
    answer: (text: string, alert?: boolean) => Promise<unknown>
  ): Promise<void> {
    if (!canEditInChat(ctx)) {
      await answer(CHAT_EDIT_REQUIRES_PRO, true);
      return;
    }
    const resolved = await resolveButton(ctx, cq.data ?? "", { channel: "telegram", chatMatches: matcher });
    if (!resolved.ok || resolved.decision !== "EDIT" || !cq.message) {
      await answer(resolved.ok ? "This button is not valid." : resolved.text, true);
      return;
    }
    await ctx.approvals.expireStale();
    const row = (await ctx.db.get<PendingRow>("SELECT * FROM pending_actions WHERE id = ?", [resolved.row.id])) ?? resolved.row;
    if (row.status !== "PENDING") {
      await answer(notPendingText(row), true);
      return;
    }
    const chatId = cq.message.chat.id;
    const say = (text: string): Promise<unknown> =>
      tg("sendMessage", token, { chat_id: chatId, text, reply_to_message_id: cq.message?.message_id }).catch(() => undefined);
    const payload = editablePayload(row.body);
    if (!payload) {
      await answer("This request has no JSON payload to edit in chat.", true);
      await say(`#${row.id} has no JSON payload that can be edited in chat. Use the Mont dashboard, or Approve / Reject it as is.`);
      return;
    }
    const who = cq.from.username ? `@${cq.from.username} ` : "";
    const prompt =
      `✏️ <b>Edit &amp; Approve #${row.id}</b> · ${escHtml(row.method)} <code>${escHtml(row.path)}</code>\n` +
      `${escHtml(who)}Reply to <b>this message</b> with the edited JSON, or <code>cancel</code>. ` +
      `Values shown as ${escHtml(REDACTED)} keep their real value if left unchanged. The rule and spending budget are re-checked against your edit. Expires in 10 minutes.\n` +
      `<pre>${escHtml(payload.pretty)}</pre>`;
    if (prompt.length > TELEGRAM_MAX_MESSAGE_CHARS) {
      await answer("Too large to edit in Telegram: use the dashboard.", true);
      await say(TOO_LARGE_FOR_CHAT(row.id, "Telegram"));
      return;
    }
    await answer("Reply to the next message with the edited JSON.");
    const sent = (await tg("sendMessage", token, {
      chat_id: chatId,
      text: prompt,
      parse_mode: "HTML",
      reply_to_message_id: cq.message.message_id,
      reply_markup: { force_reply: true, selective: true, input_field_placeholder: "Edited JSON, or cancel" },
    }).catch(() => null)) as { ok?: boolean; result?: { message_id?: number } } | null;
    const promptId = sent?.result?.message_id;
    if (!sent?.ok || typeof promptId !== "number") {
      console.error(`[agent-gateway] Could not send the Telegram Edit & Approve prompt for #${row.id}.`);
      return;
    }
    editSessions.add(promptId, {
      approvalId: row.id,
      workspaceId: row.workspace_id ?? DEFAULT_WORKSPACE_ID,
      chatId: String(chatId),
      originalMessageId: cq.message.message_id,
      userId: cq.from.id,
    });
  }

  /**
   * A reply to an Edit & Approve prompt. Returns false when the message is not a reply to a live
   * prompt in this chat (it is then handled as an ordinary message / command).
   */
  async function handleTelegramEditReply(token: string, s: GatewaySettings["notifications"]["telegram"], m: TgMessage): Promise<boolean> {
    const promptId = m.reply_to_message?.message_id;
    if (typeof promptId !== "number") return false;
    const session = editSessions.get(m.chat.id, promptId);
    if (!session) return false;
    const reply = (t: string): Promise<unknown> =>
      tg("sendMessage", token, { chat_id: m.chat.id, text: t, reply_to_message_id: m.message_id, disable_web_page_preview: true }).catch(() => undefined);

    // Strict authorization: the session's chat, still the chat allowed for that workspace, an
    // approver, and the same person who started the edit.
    const allowedChat = decidingChannel(ctx, session.workspaceId).telegramChatId;
    if (String(m.chat.id) !== session.chatId || !telegramChatMatcher(m.chat)(allowedChat)) {
      console.error(`[agent-gateway] Ignored an Edit & Approve reply for #${session.approvalId} from an unexpected chat (${m.chat.id}).`);
      return true;
    }
    const approvers = approverList(s.approverIds);
    if (approvers.length > 0 && (!m.from || !approvers.includes(String(m.from.id)))) {
      await reply("You are not on the approver list for this gateway; nothing was changed.");
      return true;
    }
    if (!m.from || m.from.id !== session.userId) {
      await reply("Only the approver who tapped Edit & Approve can submit this edit; nothing was changed.");
      return true;
    }
    statuses.telegram.lastEventAt = new Date().toISOString();
    if (!canEditInChat(ctx)) {
      editSessions.delete(m.chat.id, promptId);
      await reply(CHAT_EDIT_REQUIRES_PRO);
      return true;
    }
    const id = session.approvalId;
    const text = (m.text ?? "").trim();
    if (/^cancel$/i.test(text)) {
      editSessions.delete(m.chat.id, promptId);
      await reply(`Edit cancelled. #${id} was not changed and is still waiting: Approve, Reject or Edit it again.`);
      return true;
    }
    await ctx.approvals.expireStale();
    const row = await ctx.db.get<PendingRow>("SELECT * FROM pending_actions WHERE id = ?", [id]);
    if (!row || row.status !== "PENDING") {
      editSessions.forApproval(id);
      await reply(row ? notPendingText(row) : `#${id} no longer exists; nothing was changed.`);
      return true;
    }
    const parsed = parseChatEdit(text, editablePayload(row.body)?.value);
    if (!parsed.ok) {
      // The session stays open: reply to the prompt again.
      await reply(`${parsed.message}\n#${id} was not changed. Reply to the Edit & Approve prompt again with valid JSON, or "cancel".`);
      return true;
    }
    const actor = `telegram:${m.from.username ? `@${m.from.username}` : m.from.id}`;
    const result = await ctx.approvals.decide(id, "APPROVE", actor, { body: parsed.value });
    const outcome = describeOutcome(result, id, actor, true);
    if (!outcome.settled) {
      // Rule / budget / validation refusal: nothing ran; the session stays open for another try.
      await reply(`${outcome.text}\nReply to the Edit & Approve prompt again with a different edit, or "cancel".`);
      return true;
    }
    editSessions.forApproval(id);
    await reply(outcome.text);
    const ws = ctx.workspaces.get(row.workspace_id ?? DEFAULT_WORKSPACE_ID);
    await tg("editMessageText", token, {
      chat_id: m.chat.id,
      message_id: session.originalMessageId,
      text: `${telegramText(noticeFromRow(row, ws), null)}\n\n<b>${escHtml(outcome.text)}</b>`.slice(0, TELEGRAM_MAX_MESSAGE_CHARS),
      parse_mode: "HTML",
      disable_web_page_preview: true,
      reply_markup: { inline_keyboard: [] },
    }).catch(() => undefined);
    return true;
  }

  /**
   * Bot commands from the owner's phone. Same trust rules as buttons: only the configured chat,
   * and only listed approvers when an approver list is set.
   *   /status  /pending  /lockdown [reason]  /approvalonly [reason]  /resume  /help
   */
  async function handleTelegramMessage(token: string, s: GatewaySettings["notifications"]["telegram"], m: TgMessage): Promise<void> {
    if (await handleTelegramEditReply(token, s, m)) return;
    const text = (m.text ?? "").trim();
    if (!text.startsWith("/")) return;
    const reply = (t: string): Promise<unknown> =>
      tg("sendMessage", token, { chat_id: m.chat.id, text: t, reply_to_message_id: m.message_id, disable_web_page_preview: true }).catch(() => undefined);
    const matcher = telegramChatMatcher(m.chat);
    // A client workspace's own chat controls that workspace; the global chat controls the default
    // workspace and the global switch.
    const scoped = clientRouting(ctx)
      ? ctx.workspaces.list().find((w) => !w.isDefault && w.telegramChatId !== null && matcher(w.telegramChatId))
      : undefined;
    if (!scoped && !matcher(s.chatId)) {
      console.error(`[agent-gateway] Ignored a Telegram command from an unexpected chat (${m.chat.id}).`);
      return;
    }
    const approvers = approverList(s.approverIds);
    if (approvers.length > 0 && (!m.from || !approvers.includes(String(m.from.id)))) {
      await reply("You are not on the approver list for this gateway.");
      return;
    }
    const [rawCommand, ...rest] = text.split(/\s+/);
    const command = rawCommand.toLowerCase().replace(/@.*$/, "");
    const reason = rest.join(" ").trim() || null;
    const actor = `telegram:${m.from?.username ? `@${m.from.username}` : (m.from?.id ?? "unknown")}`;
    statuses.telegram.lastEventAt = new Date().toISOString();

    const title = scoped ? `Mont gateway status · ${scoped.name}` : "Mont gateway status";
    switch (command) {
      case "/status": {
        const summary = await buildSummary(ctx, 24, scoped?.id ?? null);
        await reply([title, ...summaryLines(summary)].join("\n"));
        return;
      }
      case "/pending": {
        // Workspace chats see only their own client's queue; the global chat sees the default workspace's.
        const wsId = scoped?.id ?? DEFAULT_WORKSPACE_ID;
        const rows = await ctx.db.all<PendingRow>(
          "SELECT * FROM pending_actions WHERE status = 'PENDING' AND COALESCE(workspace_id, 1) = ? ORDER BY id ASC LIMIT 5",
          [wsId]
        );
        if (rows.length === 0) {
          await reply("Nothing is waiting for approval.");
          return;
        }
        const secret = ctx.settings.approvalSigningSecret();
        for (const row of rows) {
          await sendTelegram(endpoints.telegramApiBase, { ...s, mode: "polling" }, secret, noticeFromRow(row, ctx.workspaces.get(wsId)), null).catch(() => undefined);
        }
        return;
      }
      case "/lockdown":
      case "/approvalonly":
      case "/resume": {
        const mode = command === "/lockdown" ? "lockdown" : command === "/approvalonly" ? "approval_only" : "normal";
        if (scoped) {
          const ws = await ctx.workspaces.setMode(scoped.id, mode, reason, actor);
          await reply(`Done. ${ws.name}: ${modeLabel(ws.mode)}${ws.modeReason ? ` · ${ws.modeReason}` : ""}`);
          return;
        }
        const state = await ctx.emergency.set(mode, reason, actor);
        await reply(`Done. ${modeLabel(state.mode)}${state.reason ? ` · ${state.reason}` : ""}`);
        return;
      }
      case "/start":
      case "/help":
        await reply(
          [
            "Mont gateway commands:",
            "/status: mode, last 24h, money protected, budgets",
            "/pending: requests waiting for you, with Approve / Reject buttons",
            "/lockdown [reason]: refuse every agent request now",
            "/approvalonly [reason]: every write needs your approval",
            "/resume: back to normal",
          ].join("\n")
        );
        return;
      default:
        await reply("Unknown command. Send /help for the list.");
    }
  }

  async function telegramLoop(): Promise<void> {
    let offset = 0;
    let lastToken = "";
    while (!stopped) {
      const s = ctx.settings.get().notifications.telegram;
      if (!s.enabled || s.mode !== "polling" || !s.botToken || !s.chatId) {
        set("telegram", "disabled");
        await releaseLease(ctx, "telegram");
        await nap(5_000);
        continue;
      }
      if (!phoneButtonChannels(ctx.license.current().features, ctx.settings.get().notifications).telegram) {
        set("telegram", "disabled", "Telegram polling is not available on this license.");
        await releaseLease(ctx, "telegram");
        await nap(5_000);
        continue;
      }
      if (s.botToken !== lastToken) {
        offset = 0;
        lastToken = s.botToken;
      }
      const wokenBy = wake.signal;
      try {
        if (!(await holdLease(ctx, "telegram"))) {
          set("telegram", "standby", "Another gateway process sharing this database is polling Telegram.");
          await nap(10_000);
          continue;
        }
        if (statuses.telegram.state !== "connected") set("telegram", "connecting");
        const params = new URLSearchParams({
          timeout: String(endpoints.telegramPollTimeoutSec),
          offset: String(offset),
          allowed_updates: JSON.stringify(["callback_query", "message"]),
        });
        const res = await fetch(`${endpoints.telegramApiBase}/bot${encodeURIComponent(s.botToken)}/getUpdates?${params.toString()}`, {
          signal: AbortSignal.any([wokenBy, AbortSignal.timeout((endpoints.telegramPollTimeoutSec + 15) * 1000)]),
        });
        if (res.status === 409) {
          set("telegram", "error", "Telegram says another program is reading this bot's updates, or a webhook is set on it. Stop the other poller or call deleteWebhook.");
          await res.body?.cancel().catch(() => undefined);
          await nap(15_000);
          continue;
        }
        if (res.status === 401 || res.status === 404) {
          set("telegram", "error", "Telegram rejected the bot token.");
          await res.body?.cancel().catch(() => undefined);
          await nap(30_000);
          continue;
        }
        const data = (await res.json()) as {
          ok?: boolean;
          result?: Array<{ update_id: number; callback_query?: TgCallbackQuery; message?: TgMessage }>;
          description?: string;
        };
        if (!data.ok || !Array.isArray(data.result)) {
          set("telegram", "error", data.description ?? `getUpdates failed (HTTP ${res.status}).`);
          await nap(5_000);
          continue;
        }
        set("telegram", "connected");
        for (const u of data.result) {
          offset = Math.max(offset, u.update_id + 1);
          if (u.callback_query) {
            await handleTelegramCallback(s.botToken, s, u.callback_query).catch((err: unknown) => console.error("Telegram button handling failed:", err));
          }
          if (u.message) {
            await handleTelegramMessage(s.botToken, s, u.message).catch((err: unknown) => console.error("Telegram command handling failed:", err));
          }
        }
        if (endpoints.telegramPollTimeoutSec === 0) await nap(1_000); // short-polling: do not spin
      } catch (err) {
        if (stopped) break;
        if (wokenBy.aborted) continue; // kick(): settings changed, loop around immediately
        set("telegram", "error", err instanceof Error ? err.message : String(err));
        await nap(5_000);
      }
    }
    await releaseLease(ctx, "telegram");
  }

  // ---------------- Slack Socket Mode ----------------
  async function slackApi(method: string, token: string, body: unknown): Promise<{ ok?: boolean; error?: string; url?: string }> {
    const r = await postJson(`${endpoints.slackApiBase}/${method}`, body, { authorization: `Bearer ${token}` });
    return (r.json ?? {}) as { ok?: boolean; error?: string; url?: string };
  }

  async function handleSlackAction(s: GatewaySettings["notifications"]["slack"], p: SlackBlockActions): Promise<void> {
    const action = p.actions?.[0];
    if (!action || (action.action_id !== "mont_approve" && action.action_id !== "mont_reject" && action.action_id !== SLACK_EDIT_ACTION_ID)) return;
    // A socket opened before a license / settings change: refuse taps once Slack lost its button entitlement.
    if (!phoneButtonChannels(ctx.license.current().features, ctx.settings.get().notifications).slack) return;
    const channelId = p.channel?.id ?? "";
    // The global channel, or a client workspace's own channel.
    if (!channelId || (channelId !== s.channelId && !(clientRouting(ctx) && ctx.workspaces.list().some((w) => w.slackChannel === channelId)))) {
      console.error(`[agent-gateway] Ignored a Slack button from an unexpected channel (${p.channel?.id ?? "none"}).`);
      return;
    }
    const userId = p.user?.id ?? "";
    const approvers = approverList(s.approverIds);
    const reply = (text: string): Promise<unknown> =>
      p.message ? slackApi("chat.postMessage", s.botToken, { channel: channelId, thread_ts: p.message.ts, text }).catch(() => undefined) : Promise.resolve();
    if (approvers.length > 0 && !approvers.includes(userId)) {
      await reply(`<@${userId}> is not on the approver list for this gateway; nothing was changed.`);
      return;
    }
    if (action.value === TEST_BUTTON_TOKEN) {
      await reply("Test button works. Real buttons approve or reject the request.");
      return;
    }
    if (action.action_id === SLACK_EDIT_ACTION_ID) {
      await openSlackEditModal(s, p, action.value ?? "", channelId, userId);
      statuses.slack.lastEventAt = new Date().toISOString();
      return;
    }
    const actor = `slack:${p.user?.username ?? p.user?.name ?? userId}`;
    const outcome = await decideFromButton(ctx, action.value ?? "", actor, { channel: "slack", channelId });
    if (outcome.settled && p.message) {
      // Decided now, or already handled elsewhere (dashboard, Telegram, phone link, another
      // approver): keep the request details, remove the buttons, show the outcome.
      await slackApi("chat.update", s.botToken, {
        channel: channelId,
        ts: p.message.ts,
        text: outcome.text,
        blocks: settledSlackBlocks(p.message.blocks, outcome.text),
      }).catch(() => undefined);
    } else {
      await reply(outcome.text);
    }
    statuses.slack.lastEventAt = new Date().toISOString();
  }

  // ---- Slack Edit & Approve (views.open modal over Socket Mode) ----
  const ephemeral = (s: GatewaySettings["notifications"]["slack"], channel: string, user: string, text: string): Promise<unknown> =>
    slackApi("chat.postEphemeral", s.botToken, { channel, user, text }).catch(() => undefined);

  /**
   * Edit & Approve click (the envelope is already acked). Community: ephemeral Pro notice, nothing
   * changes. Pro / Agency / Trial: same token + channel checks as Approve / Reject, then a modal
   * pre-filled with the current JSON. The signed token travels in private_metadata and is verified
   * again on submit.
   */
  async function openSlackEditModal(s: GatewaySettings["notifications"]["slack"], p: SlackInteractive, token: string, channelId: string, userId: string): Promise<void> {
    if (!canEditInChat(ctx)) {
      await ephemeral(s, channelId, userId, CHAT_EDIT_REQUIRES_PRO);
      return;
    }
    const resolved = await resolveButton(ctx, token, { channel: "slack", channelId });
    if (!resolved.ok || resolved.decision !== "EDIT") {
      await ephemeral(s, channelId, userId, resolved.ok ? "This button is not valid." : resolved.text);
      return;
    }
    await ctx.approvals.expireStale();
    const row = (await ctx.db.get<PendingRow>("SELECT * FROM pending_actions WHERE id = ?", [resolved.row.id])) ?? resolved.row;
    if (row.status !== "PENDING") {
      await ephemeral(s, channelId, userId, notPendingText(row));
      return;
    }
    const payload = editablePayload(row.body);
    if (!payload) {
      await ephemeral(s, channelId, userId, `#${row.id} has no JSON payload that can be edited in Slack. Use the Mont dashboard, or Approve / Reject it as is.`);
      return;
    }
    if (payload.pretty.length > SLACK_EDIT_MAX_CHARS) {
      await ephemeral(s, channelId, userId, TOO_LARGE_FOR_CHAT(row.id, "Slack"));
      return;
    }
    if (!p.trigger_id) {
      await ephemeral(s, channelId, userId, `Slack did not send a trigger for #${row.id}, so the edit form could not open. Try again, or use the dashboard.`);
      return;
    }
    const meta: SlackEditMeta = {
      approvalId: row.id,
      workspaceId: row.workspace_id ?? DEFAULT_WORKSPACE_ID,
      channel: channelId,
      messageTs: p.message?.ts ?? null,
      token,
    };
    const opened = await slackApi("views.open", s.botToken, {
      trigger_id: p.trigger_id,
      view: {
        type: "modal",
        callback_id: SLACK_EDIT_CALLBACK_ID,
        private_metadata: JSON.stringify(meta),
        title: { type: "plain_text", text: `Edit & Approve #${row.id}`.slice(0, 24) },
        submit: { type: "plain_text", text: "Approve with edits" },
        close: { type: "plain_text", text: "Cancel" },
        blocks: [
          {
            type: "section",
            text: {
              type: "mrkdwn",
              text:
                `*${escSlack(row.method)}* \`${escSlack(row.path)}\`\n` +
                `Change any value, then submit. Values shown as ${escSlack(REDACTED)} keep their real value if left unchanged. ` +
                "The rule and spending budget are re-checked against your edit.",
            },
          },
          {
            type: "input",
            block_id: SLACK_EDIT_BLOCK_ID,
            label: { type: "plain_text", text: "Payload (JSON)" },
            element: { type: "plain_text_input", action_id: SLACK_EDIT_INPUT_ACTION_ID, multiline: true, initial_value: payload.pretty },
          },
        ],
      },
    }).catch((e: unknown) => ({ ok: false, error: e instanceof Error ? e.message : String(e) }));
    if (!opened.ok) await ephemeral(s, channelId, userId, `The edit form for #${row.id} could not open (${opened.error ?? "unknown error"}). Use the dashboard, or try again.`);
  }

  /**
   * Modal submission. Validation and refusals are answered IN the Socket Mode ack
   * ({ response_action: "errors" }) so the modal stays open with an inline error. Only once the
   * dry run (previewEdit: same rule + budget checks as decide) passes is the modal closed and
   * decide() run; its result updates the original message.
   *
   * `ack(payload)` sends the envelope ack once and returns false if it was already sent (deadline).
   */
  async function handleSlackViewSubmission(s: GatewaySettings["notifications"]["slack"], p: SlackInteractive, ack: (payload: unknown) => boolean): Promise<void> {
    const errors = (message: string): void => {
      ack({ response_action: "errors", errors: { [SLACK_EDIT_BLOCK_ID]: message.slice(0, 1900) } });
    };
    let meta: SlackEditMeta;
    try {
      meta = JSON.parse(p.view?.private_metadata ?? "") as SlackEditMeta;
      if (!Number.isInteger(meta.approvalId) || typeof meta.channel !== "string" || typeof meta.token !== "string") throw new Error("bad metadata");
    } catch {
      errors("This edit form is no longer valid. Close it and tap Edit & Approve again.");
      return;
    }
    const userId = p.user?.id ?? "";
    const approvers = approverList(s.approverIds);
    if (approvers.length > 0 && !approvers.includes(userId)) {
      errors("You are not on the approver list for this gateway; nothing was changed.");
      return;
    }
    // Re-verified server-side: the plan may have changed while the modal was open.
    if (!canEditInChat(ctx)) {
      errors(CHAT_EDIT_REQUIRES_PRO);
      return;
    }
    const resolved = await resolveButton(ctx, meta.token, { channel: "slack", channelId: meta.channel });
    if (!resolved.ok || resolved.decision !== "EDIT" || resolved.row.id !== meta.approvalId) {
      errors(resolved.ok ? "This edit form is no longer valid." : resolved.text);
      return;
    }
    const id = meta.approvalId;
    const text = p.view?.state?.values?.[SLACK_EDIT_BLOCK_ID]?.[SLACK_EDIT_INPUT_ACTION_ID]?.value ?? "";
    const parsed = parseChatEdit(text, editablePayload(resolved.row.body)?.value);
    if (!parsed.ok) {
      errors(parsed.message);
      return;
    }
    const edits = { body: parsed.value };
    const refused = await ctx.approvals.previewEdit(id, edits);
    if (refused) {
      errors(String((refused.body as { message?: unknown }).message ?? "This edit cannot be approved."));
      return;
    }
    // Close the modal. If the ack deadline already passed, Slack showed an error: do not execute.
    if (!ack(null)) return;
    const actor = `slack:${p.user?.username ?? p.user?.name ?? userId}`;
    const result = await ctx.approvals.decide(id, "APPROVE", actor, edits);
    const outcome = describeOutcome(result, id, actor, true);
    if (outcome.settled && meta.messageTs) {
      const ws = ctx.workspaces.get(resolved.row.workspace_id ?? DEFAULT_WORKSPACE_ID);
      await slackApi("chat.update", s.botToken, {
        channel: meta.channel,
        ts: meta.messageTs,
        text: outcome.text,
        blocks: settledSlackBlocks(slackBlocks(noticeFromRow(resolved.row, ws), null, null), outcome.text),
      }).catch(() => undefined);
    }
    // Refused between the dry run and the claim (e.g. decided elsewhere a moment earlier): tell the approver.
    if (!outcome.ok) await ephemeral(s, meta.channel, userId, outcome.text);
    statuses.slack.lastEventAt = new Date().toISOString();
  }

  async function slackLoop(): Promise<void> {
    while (!stopped) {
      const s = ctx.settings.get().notifications.slack;
      if (!s.enabled || s.mode !== "socket" || !s.appToken || !s.botToken || !s.channelId) {
        set("slack", "disabled");
        await releaseLease(ctx, "slack");
        await nap(5_000);
        continue;
      }
      if (!phoneButtonChannels(ctx.license.current().features, ctx.settings.get().notifications).slack) {
        set(
          "slack",
          "disabled",
          "Community includes one zero-tunnel approval channel and Telegram polling is using it. Turn Telegram polling off, or activate Pro / the 7-day trial to run both."
        );
        await releaseLease(ctx, "slack");
        await nap(5_000);
        continue;
      }
      try {
        if (!(await holdLease(ctx, "slack"))) {
          set("slack", "standby", "Another gateway process sharing this database holds the Slack connection.");
          await nap(10_000);
          continue;
        }
        set("slack", "connecting");
        const open = await slackApi("apps.connections.open", s.appToken, {});
        if (!open.ok || !open.url) {
          set("slack", "error", `apps.connections.open failed: ${open.error ?? "no url"} (check the xapp- token has connections:write).`);
          await nap(15_000);
          continue;
        }
        await new Promise<void>((resolve) => {
          const ws = new WebSocket(open.url as string);
          currentSocket = ws;
          const renew = setInterval(() => {
            holdLease(ctx, "slack")
              .then((held) => {
                if (!held) ws.close();
              })
              .catch(() => ws.close());
          }, 20_000);
          renew.unref();
          const done = (): void => {
            clearInterval(renew);
            if (currentSocket === ws) currentSocket = null;
            resolve();
          };
          ws.addEventListener("open", () => set("slack", "connected"));
          ws.addEventListener("close", done);
          ws.addEventListener("error", () => {
            set("slack", "error", "Socket Mode connection error.");
            try {
              ws.close();
            } catch {
              done();
            }
          });
          ws.addEventListener("message", (ev: MessageEvent) => {
            let msg: { type?: string; envelope_id?: string; payload?: unknown };
            try {
              msg = JSON.parse(typeof ev.data === "string" ? ev.data : Buffer.from(ev.data as ArrayBuffer).toString("utf8")) as typeof msg;
            } catch {
              return;
            }
            const payload = msg.payload as SlackInteractive | undefined;
            const envelopeId = msg.envelope_id;
            // A modal submission is answered IN its ack (errors keep the modal open), so its ack
            // waits for the checks: at most SLACK_ACK_DEADLINE_MS, inside Slack's 3-second window.
            if (msg.type === "interactive" && payload?.type === "view_submission" && payload.view?.callback_id === SLACK_EDIT_CALLBACK_ID && envelopeId) {
              let acked = false;
              const ack = (response: unknown): boolean => {
                if (acked) return false;
                acked = true;
                clearTimeout(deadline);
                ws.send(JSON.stringify(response ? { envelope_id: envelopeId, payload: response } : { envelope_id: envelopeId }));
                return true;
              };
              const deadline = setTimeout(
                () => ack({ response_action: "errors", errors: { [SLACK_EDIT_BLOCK_ID]: "Mont took too long to check this edit; nothing was changed. Submit again." } }),
                SLACK_ACK_DEADLINE_MS
              );
              void handleSlackViewSubmission(ctx.settings.get().notifications.slack, payload, ack)
                .catch((err: unknown) => console.error("Slack Edit & Approve handling failed:", err))
                .finally(() => ack({ response_action: "errors", errors: { [SLACK_EDIT_BLOCK_ID]: "This edit could not be processed; nothing was changed." } }));
              return;
            }
            // Everything else: acknowledge first. Slack retries anything not acked within 3 seconds.
            if (envelopeId) ws.send(JSON.stringify({ envelope_id: envelopeId }));
            if (msg.type === "disconnect") {
              ws.close();
              return;
            }
            if (msg.type === "interactive" && payload?.type === "block_actions") {
              void handleSlackAction(ctx.settings.get().notifications.slack, payload).catch((err: unknown) => console.error("Slack button handling failed:", err));
            }
          });
        });
        if (!stopped) await nap(1_000); // reconnect after a short pause
      } catch (err) {
        if (stopped) break;
        set("slack", "error", err instanceof Error ? err.message : String(err));
        await nap(5_000);
      }
    }
    await releaseLease(ctx, "slack");
  }

  return {
    start() {
      if (!stopped) return;
      stopped = false;
      wake = new AbortController();
      loops.push(telegramLoop(), slackLoop());
    },
    async stop() {
      stopped = true;
      wake.abort();
      currentSocket?.close();
      await Promise.allSettled(loops.splice(0));
    },
    kick() {
      const old = wake;
      wake = new AbortController();
      old.abort();
      currentSocket?.close();
    },
    status: () => structuredClone(statuses),
  };
}
