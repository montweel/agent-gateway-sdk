/**
 * `agent-gateway-sdk tools list | diff | approve`: review MCP tool definitions from a terminal.
 *
 * Opens logs.db next to a gateway that may be running, so it deliberately does NOT call db.init():
 * that is the start-up path and would, among other things, mark the live gateway's in-flight
 * approvals as failed. Approvals apply to the gateway's very next call (it reads pins from SQLite).
 */
import fs from "fs";
import os from "os";
import path from "path";
import { parseArgs } from "util";
import { createDatabase } from "./core/db";
import type { Db } from "./core/db";
import { createAuditLedger } from "./core/auditLedger";
import { createRedactor } from "./core/redactor";
import { approverLabel } from "./core/approvals";
import { DB_OPERATION_TIMEOUT_MS } from "./core/constants";
import { approvePin, diffJson, diffPin, findingsOf, getPin, listPins } from "./core/toolPins";
import type { PinRow } from "./core/toolPins";
import { visible } from "./core/toolScanner";

export const TOOLS_USAGE = "Usage: agent-gateway-sdk tools list | tools diff <server-id> <tool> | tools approve <server-id> <tool> --hash <hash>   [--data-dir <dir>]";

function osUser(): string {
  try {
    return os.userInfo().username;
  } catch {
    return "unknown";
  }
}

function printFindings(row: PinRow, indent: string): void {
  for (const f of findingsOf(row).items) console.log(`${indent}${f.severity === "high" ? "!!" : " ?"} ${f.rule} at ${f.path}: ${f.excerpt}`);
}

function printDiff(row: PinRow): void {
  console.log(`${visible(row.tool_name)}  [${row.server_id}]`);
  console.log(`status:   ${row.status}${row.approved_by ? ` (pinned definition trusted by ${row.approved_by})` : " (never approved)"}`);
  console.log(`pinned:   ${row.schema_hash}`);
  console.log(`offered:  ${row.observed_hash}`);
  const changes = row.pending_descriptor === null ? (row.approved_by === null ? diffJson({}, JSON.parse(row.raw_descriptor)) : []) : diffPin(row);
  console.log(changes.length ? "" : "\nNo difference from the pinned definition.");
  for (const c of changes) {
    console.log(`@ ${c.path} (${c.kind})`);
    if (c.before !== null) console.log(`  - ${c.before}`);
    if (c.after !== null) console.log(`  + ${c.after}`);
  }
  if (findingsOf(row).items.length) {
    console.log("\nSuspicious text in the offered definition:");
    printFindings(row, "  ");
  }
  if (row.status !== "approved" || row.pending_hash !== null) {
    console.log(`\nTo trust the offered definition:\n  agent-gateway-sdk tools approve "${row.server_id}" "${visible(row.tool_name)}" --hash ${row.observed_hash}`);
  }
}

async function open(dataDir: string): Promise<Db> {
  const dbPath = path.join(dataDir, "logs.db");
  if (!fs.existsSync(dbPath)) throw new Error(`No logs.db in ${dataDir}. Point --data-dir at the gateway's data folder.`);
  const db = createDatabase(dbPath);
  await db.run("PRAGMA busy_timeout = 5000");
  if (!(await db.get("SELECT 1 AS x FROM sqlite_master WHERE type = 'table' AND name = 'tool_schema_pins' LIMIT 1"))) {
    await db.close();
    throw new Error("This database has no tool pins yet. Start the gateway once with this version first.");
  }
  return db;
}

/** Returns the process exit code. */
export async function toolsCommand(argv: string[]): Promise<number> {
  const { values, positionals } = parseArgs({
    args: argv,
    options: { "data-dir": { type: "string" }, hash: { type: "string" } },
    allowPositionals: true,
    strict: true,
  });
  const [action, serverId, toolName, ...extra] = positionals;
  const needsTool = action === "diff" || action === "approve";
  if (extra.length || (needsTool ? !serverId || !toolName : action !== "list" || serverId !== undefined) || (action === "approve") !== (values.hash !== undefined)) {
    console.error(TOOLS_USAGE);
    return 1;
  }

  const db = await open(path.resolve(values["data-dir"] ?? process.cwd()));
  try {
    if (action === "list") {
      const rows = await listPins(db);
      if (rows.length === 0) console.log("No MCP tools recorded yet. They are pinned when a client first lists them.");
      for (const r of rows) {
        console.log(`${r.status.toUpperCase().padEnd(12)}${visible(r.tool_name)}  [${r.server_id}]  ${r.observed_hash.slice(0, 12)}${r.pending_hash ? `  (pinned ${r.schema_hash.slice(0, 12)})` : ""}`);
        if (r.status !== "approved") printFindings(r, "            ");
      }
      return 0;
    }
    if (action === "diff") {
      const row = await getPin(db, serverId, toolName);
      if (!row) {
        console.error("No such tool. See: agent-gateway-sdk tools list");
        return 1;
      }
      printDiff(row);
      return 0;
    }
    const ledger = createAuditLedger(db);
    const actor = `cli:${osUser()}`;
    const redactor = createRedactor(() => ({ redactEmails: true, redactPhones: true }));
    const out = await approvePin({ db, ledger, redactor, dbTimeoutMs: DB_OPERATION_TIMEOUT_MS }, serverId, toolName, values.hash!, actor, approverLabel(actor));
    await ledger.sealPending().catch(() => undefined); // a running gateway seals it otherwise
    ledger.stop();
    if (!out.ok) {
      console.error(out.message);
      return 1;
    }
    console.log(`Approved ${visible(toolName)} (${out.row.schema_hash}). Clients see it the next time they list tools; some need to reconnect.`);
    return 0;
  } finally {
    await db.close();
  }
}
