import type { GatewayContext } from "./context";
import type { EmergencyState, LogStatus } from "./types";
import { LOG_STATUSES } from "./types";
import type { BudgetUsage } from "./guards";
import { DEFAULT_WORKSPACE_ID } from "./constants";
import { rulesWithMode } from "./policyMode";
import type { GlobalPolicyMode } from "./policyMode";
import { INBOUND_FINDING_SQL } from "./wireDlp";

/** What the gateway did for the shop over a time window: the numbers an owner cares about. */
export interface ProtectionSummary {
  windowHours: number;
  since: string;
  /** null = every workspace. */
  workspaceId: number | null;
  counts: Record<LogStatus, number>;
  /** WOULD_* rows that report a finding in a response. Their requests have rows of their own. */
  monitoredResponses: number;
  /** Sum of request amounts that were blocked or rejected (money an agent tried to move and could not). */
  moneyProtected: number;
  /** Sum of request amounts that went through (auto-allowed, approved, or forwarded in monitor mode). */
  moneyExecuted: number;
  /** The part of moneyExecuted that enforced policies would have stopped (WOULD_* rows). */
  moneyMonitored: number;
  /** Gateway-wide mode, plus how many rules in scope set their own. */
  policyMode: GlobalPolicyMode & { monitoredRules: number; enforcedRules: number };
  pending: number;
  /** Effective mode (the stricter of the global switch and the workspace's own). */
  emergency: EmergencyState;
  /** The global switch, for context when a workspace is selected. */
  globalEmergency: EmergencyState;
  /** SHADOW_* rules and monitor mode: requests that were let through but would have been blocked / held. */
  shadow: { wouldBlock: number; wouldHold: number };
  budgets: BudgetUsage[];
  topBlocked: Array<{ method: string; path: string; count: number }>;
  topCallers: Array<{ caller: string; blocked: number }>;
}

/** SQL filter for one workspace (rows from before v2 have NULL = the default workspace). */
export function workspaceFilter(workspaceId: number | null | undefined, column = "workspace_id"): { sql: string; params: unknown[] } {
  if (workspaceId === null || workspaceId === undefined) return { sql: "", params: [] };
  if (workspaceId === DEFAULT_WORKSPACE_ID) return { sql: ` AND COALESCE(${column}, 1) = 1`, params: [] };
  return { sql: ` AND ${column} = ?`, params: [workspaceId] };
}

export async function buildSummary(ctx: GatewayContext, hours: number, workspaceId: number | null = null): Promise<ProtectionSummary> {
  const sinceMs = Date.now() - hours * 3600_000;
  const since = new Date(sinceMs).toISOString();
  const wf = workspaceFilter(workspaceId);
  const counts = Object.fromEntries(LOG_STATUSES.map((s) => [s, 0])) as Record<LogStatus, number>;
  const rows = await ctx.db.all<{ status: LogStatus; n: number }>(`SELECT status, COUNT(*) AS n FROM agent_logs WHERE timestamp >= ?${wf.sql} GROUP BY status`, [since, ...wf.params]);
  for (const r of rows) if (LOG_STATUSES.includes(r.status)) counts[r.status] = r.n;

  const money = await ctx.db.get<{ protected: number | null; executed: number | null; monitored: number | null }>(
    `SELECT SUM(CASE WHEN status IN ('BLOCKED', 'REJECTED') THEN amount END) AS protected,
            SUM(CASE WHEN status IN ('ALLOWED', 'APPROVED', 'WOULD_BLOCK', 'WOULD_REQUIRE_APPROVAL', 'WOULD_REDACT') THEN amount END) AS executed,
            SUM(CASE WHEN status IN ('WOULD_BLOCK', 'WOULD_REQUIRE_APPROVAL') THEN amount END) AS monitored
     FROM agent_logs WHERE timestamp >= ? AND amount IS NOT NULL${wf.sql}`,
    [since, ...wf.params]
  );
  const shadow = await ctx.db.get<{ block: number | null; hold: number | null }>(
    `SELECT SUM(CASE WHEN shadow = 'BLOCK' THEN 1 ELSE 0 END) AS block, SUM(CASE WHEN shadow = 'APPROVAL' THEN 1 ELSE 0 END) AS hold
     FROM agent_logs WHERE timestamp >= ? AND shadow IS NOT NULL AND status != 'TOOL_EVENT'${wf.sql}`,
    [since, ...wf.params]
  );
  const responses = await ctx.db.get<{ n: number }>(
    `SELECT COUNT(*) AS n FROM agent_logs WHERE timestamp >= ? AND status IN ('WOULD_BLOCK', 'WOULD_REDACT') AND ${INBOUND_FINDING_SQL}${wf.sql}`,
    [since, ...wf.params]
  );
  const pf = workspaceFilter(workspaceId);
  const pending = await ctx.db.get<{ n: number }>(`SELECT COUNT(*) AS n FROM pending_actions WHERE status = 'PENDING'${pf.sql}`, pf.params);
  const topBlocked = await ctx.db.all<{ method: string; path: string; count: number }>(
    `SELECT method, path, COUNT(*) AS count FROM agent_logs
     WHERE timestamp >= ? AND status IN ('BLOCKED', 'RATE_LIMITED', 'REJECTED', 'RESPONSE_BLOCKED')${wf.sql}
     GROUP BY method, path ORDER BY count DESC LIMIT 5`,
    [since, ...wf.params]
  );
  const topCallers = await ctx.db.all<{ caller: string; blocked: number }>(
    `SELECT COALESCE(agent_key, caller_ip, user_agent, 'unknown') AS caller, COUNT(*) AS blocked FROM agent_logs
     WHERE timestamp >= ? AND status IN ('BLOCKED', 'RATE_LIMITED', 'REJECTED', 'RESPONSE_BLOCKED')${wf.sql}
     GROUP BY caller ORDER BY blocked DESC LIMIT 5`,
    [since, ...wf.params]
  );
  const round = (n: number | null | undefined): number => Math.round((n ?? 0) * 100) / 100;
  const globalEmergency = ctx.emergency.current();
  const ws = workspaceId !== null ? ctx.workspaces.get(workspaceId) : undefined;
  let emergency: EmergencyState = globalEmergency;
  if (ws && !ws.isDefault && ws.mode !== "normal" && (globalEmergency.mode === "normal" || (globalEmergency.mode === "approval_only" && ws.mode === "lockdown"))) {
    emergency = { mode: ws.mode, reason: ws.modeReason, changedBy: ws.modeChangedBy, changedAt: ws.modeChangedAt };
  }
  const ruleSets = (workspaceId === null ? ctx.workspaces.list().map((w) => w.id) : [workspaceId]).map((id) => ctx.workspaces.rules(id));
  const ownMode = (mode: "enforce" | "monitor"): number => ruleSets.reduce((n, r) => n + rulesWithMode(r, mode).length, 0);
  return {
    windowHours: hours,
    since,
    workspaceId,
    counts,
    monitoredResponses: responses?.n ?? 0,
    moneyProtected: round(money?.protected),
    moneyExecuted: round(money?.executed),
    moneyMonitored: round(money?.monitored),
    policyMode: { ...ctx.policyMode.global(), monitoredRules: ownMode("monitor"), enforcedRules: ownMode("enforce") },
    pending: pending?.n ?? 0,
    emergency,
    globalEmergency,
    shadow: { wouldBlock: shadow?.block ?? 0, wouldHold: shadow?.hold ?? 0 },
    budgets: await ctx.guards.usage(workspaceId),
    topBlocked,
    topCallers,
  };
}

const fmt = (n: number): string => n.toLocaleString("en-US", { maximumFractionDigits: 2 });

export function modeLabel(mode: EmergencyState["mode"]): string {
  return mode === "lockdown" ? "🔴 LOCKDOWN (all agent requests refused)" : mode === "approval_only" ? "🟠 APPROVAL-ONLY (every write needs a human)" : "🟢 Normal";
}

/** Plain-text lines for chat messages (digest, /status). */
export function summaryLines(s: ProtectionSummary): string[] {
  const c = s.counts;
  const lines = [
    `Mode: ${modeLabel(s.emergency.mode)}${s.emergency.reason ? ` · ${s.emergency.reason}` : ""}`,
    `Last ${s.windowHours}h: ${c.ALLOWED} allowed · ${c.BLOCKED} blocked · ${c.RATE_LIMITED} rate-limited · ${c.APPROVED} approved · ${c.REJECTED} rejected`,
    `Money protected: ${fmt(s.moneyProtected)} · executed: ${fmt(s.moneyExecuted)}`,
    `Waiting for approval: ${s.pending}`,
  ];
  if (s.policyMode.mode === "monitor") lines.unshift("⚠️ MONITOR MODE (DRY RUN): default-deny and rule blocks are bypassed, only logged");
  else if (s.policyMode.monitoredRules > 0) lines.push(`Monitor mode (dry run) on ${s.policyMode.monitoredRules} rule(s)`);
  if (c.WOULD_BLOCK + c.WOULD_REQUIRE_APPROVAL > 0) {
    lines.push(`Monitor mode forwarded: ${c.WOULD_BLOCK} would have been blocked · ${c.WOULD_REQUIRE_APPROVAL} would have been held · amount: ${fmt(s.moneyMonitored)}`);
  }
  if (c.WOULD_REDACT > 0) lines.push(`Redaction (dry run): sensitive data went through unmasked ${c.WOULD_REDACT} time(s)`);
  if (c.RESPONSE_BLOCKED + c.RESPONSE_SCRUBBED > 0) {
    lines.push(`Response guard and redaction: ${c.RESPONSE_BLOCKED} responses withheld · ${c.RESPONSE_SCRUBBED} scrubbed`);
  }
  // The shadow counters include monitor mode, which has its own line above.
  const shadowBlock = s.shadow.wouldBlock - c.WOULD_BLOCK;
  const shadowHold = s.shadow.wouldHold - c.WOULD_REQUIRE_APPROVAL;
  if (shadowBlock + shadowHold > 0) {
    lines.push(`Shadow rules: ${shadowBlock} would have been blocked · ${shadowHold} would have been held`);
  }
  for (const b of s.budgets) {
    lines.push(
      `Budget ${b.workspaceId !== DEFAULT_WORKSPACE_ID ? `[${b.workspaceSlug}] ` : ""}${b.ruleKey}: ${fmt(b.spent)} / ${fmt(b.max)} per ${b.windowMinutes} min${b.per === "caller" ? " (per agent)" : ""}`
    );
  }
  if (s.topBlocked.length) lines.push(`Most blocked: ${s.topBlocked.map((t) => `${t.method} ${t.path} ×${t.count}`).join(", ")}`);
  return lines;
}
