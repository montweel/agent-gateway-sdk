import type { LicenseStatus } from "../core/license";
import type { AgentGatewayOptions } from "../core/types";
import type { McpAppOptions } from "../listeners";

/** Everything a worker needs to start. Sent over IPC, so that no secret is on a command line. */
export interface WorkerInit {
  options: AgentGatewayOptions;
  host: string;
  /** Set for mcp-http, absent for start. */
  mcp?: McpAppOptions;
  /** Names this worker in the ids of its legacy SSE sessions. */
  tag: string;
  license: LicenseStatus;
  replaySecret: string;
  replayEncryptionKey: string;
}

/** What workers keep in memory and the primary says has changed. */
export type Topic =
  | "pins" // MCP tool pins
  | "workspaces"
  | "blocklist"
  | "keys" // agent keys
  | "emergency" // lockdown / approval-only
  | "settings"
  | "files" // rules.json or config.json
  | "pending"; // a held request was decided

const TABLES: Record<string, Topic> = {
  tool_schema_pins: "pins",
  workspaces: "workspaces",
  blocked_callers: "blocklist",
  agent_keys: "keys",
  pending_actions: "pending",
};

/** system_settings also holds alert timers, leases and the chain head, which change all the time. */
export const WATCHED_SETTINGS: Record<string, Topic> = {
  emergency_state: "emergency",
  gateway_settings_v1: "settings",
  approval_signing_secret: "settings",
};

export interface Statement {
  table: string;
  topic: Topic | null;
  /** INSERT INTO agent_logs: which parameter is response_pending. -1 for everything else. */
  pendingParam: number;
}

const seen = new Map<string, Statement>();

/** What a writing statement touches. Remembered per statement text (the code uses a fixed set of them). */
export function describeStatement(sql: string): Statement {
  let s = seen.get(sql);
  if (!s) {
    const table = /^\s*(?:INSERT(?:\s+OR\s+\w+)?\s+INTO|REPLACE\s+INTO|UPDATE|DELETE\s+FROM)\s+(\w+)/i.exec(sql)?.[1].toLowerCase() ?? "";
    let topic: Topic | null = TABLES[table] ?? null;
    if (topic === "keys" && /SET last_used_at/i.test(sql)) topic = null;
    if (topic === "pending" && !/SET status/i.test(sql)) topic = null;
    const columns = /^\s*INSERT INTO agent_logs \(([^)]*)\)/i.exec(sql)?.[1].split(",").map((c) => c.trim()) ?? [];
    s = { table, topic, pendingParam: columns.indexOf("response_pending") };
    if (seen.size < 1_000) seen.set(sql, s);
  }
  return s;
}

/** The topic a finished write belongs to, or null when no worker needs to know. */
export function topicOf(sql: string, params: unknown[] | undefined): Topic | null {
  const s = describeStatement(sql);
  return s.table === "system_settings" ? (WATCHED_SETTINGS[String(params?.[0])] ?? null) : s.topic;
}
