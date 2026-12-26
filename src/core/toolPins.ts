import crypto from "crypto";
import path from "path";
import type { GatewayContext } from "./context";
import type { Db } from "./db";
import type { McpSecurityConfig } from "./types";
import type { Caller } from "./pendingQueue";
import { createAudit } from "./pendingQueue";
import { MCP_RULE_METHOD, MCP_TOOL_PATH_PREFIX } from "./constants";
import { withTimeout } from "./utils";
import { hasHigh, sanitizeDescriptor, scanDescriptor, visible } from "./toolScanner";
import type { Finding } from "./toolScanner";

/**
 * MCP tool pinning: detects a tool whose definition changes after it was trusted (a "rug pull") and
 * tools whose definition is poisoned (toolScanner.ts).
 *
 * One row of tool_schema_pins per (server_id, tool_name):
 *   schema_hash / raw_descriptor          the pinned definition
 *   pending_hash / pending_descriptor     a different definition the server offered since
 *   observed_hash                         what the server offered in its latest tools/list: the
 *                                         definition that is active when a tool is called
 *   findings                              scanner result for the observed definition
 *   approved_by                           who trusted schema_hash; NULL = nobody yet
 *
 * The verdict (derive) is computed from those facts and the current config, both when a list is
 * filtered and when a tool is called, so a config change or an approval made by another process
 * applies to the very next call. `status` is the result as of the last list, for people to read.
 */

export const TOFU_ACTOR = "trust-on-first-use";
export const AUTO_ACTOR = "policy:onChange=approve";
const MAX_PINS_PER_SERVER = 2_000;

export type PinStatus = "approved" | "quarantined" | "flagged";

export interface PinRow {
  server_id: string;
  tool_name: string;
  schema_hash: string;
  raw_descriptor: string;
  status: PinStatus;
  first_seen_at: string;
  updated_at: string;
  pending_hash: string | null;
  pending_descriptor: string | null;
  observed_hash: string;
  findings: string;
  approved_by: string | null;
}

// ---------------------------------------------------------------------------
// Canonical form
// ---------------------------------------------------------------------------
export const PINNED_FIELDS = ["name", "title", "description", "inputSchema", "outputSchema", "annotations"] as const;

/** JSON with every object's keys sorted, at every level. Array order is significant and kept. */
export function canonicalJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  if (typeof value === "object" && value !== null) {
    const o = value as Record<string, unknown>;
    return `{${Object.keys(o)
      .filter((k) => o[k] !== undefined)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${canonicalJson(o[k])}`)
      .join(",")}}`;
  }
  return JSON.stringify(value) ?? "null";
}

/** Canonical JSON of the pinned fields (absent fields are left out) and its SHA-256. */
export function describeTool(tool: Record<string, unknown>): { json: string; hash: string } {
  const picked: Record<string, unknown> = {};
  for (const f of PINNED_FIELDS) if (tool[f] !== undefined) picked[f] = tool[f];
  const json = canonicalJson(picked);
  return { json, hash: crypto.createHash("sha256").update(json, "utf8").digest("hex") };
}

export interface DiffEntry {
  path: string;
  kind: "added" | "removed" | "changed";
  /** JSON text with hidden characters escaped; null when absent. */
  before: string | null;
  after: string | null;
}

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const show = (v: unknown): string => visible(JSON.stringify(v));

/** Every leaf that differs between two JSON values. */
export function diffJson(before: unknown, after: unknown, at = ""): DiffEntry[] {
  if (canonicalJson(before) === canonicalJson(after)) return [];
  const pathOf = (k: string): string => (at ? `${at}.${visible(k, 80)}` : visible(k, 80));
  const own = (o: object, k: string): boolean => Object.prototype.hasOwnProperty.call(o, k);
  if (isObject(before) && isObject(after)) {
    return [...new Set([...Object.keys(before), ...Object.keys(after)])].sort().flatMap((k): DiffEntry[] => {
      if (!own(before, k)) return [{ path: pathOf(k), kind: "added", before: null, after: show(after[k]) }];
      if (!own(after, k)) return [{ path: pathOf(k), kind: "removed", before: show(before[k]), after: null }];
      return diffJson(before[k], after[k], pathOf(k));
    });
  }
  if (Array.isArray(before) && Array.isArray(after) && before.length === after.length) {
    return before.flatMap((b, i) => diffJson(b, after[i], `${at}[${i}]`));
  }
  return [{ path: at || "(tool)", kind: "changed", before: show(before), after: show(after) }];
}

export function diffPin(row: PinRow): DiffEntry[] {
  return row.pending_descriptor === null ? [] : diffJson(JSON.parse(row.raw_descriptor), JSON.parse(row.pending_descriptor));
}

// ---------------------------------------------------------------------------
// Server identity
// ---------------------------------------------------------------------------
const shortHash = (s: string): string => crypto.createHash("sha256").update(s, "utf8").digest("hex").slice(0, 16);
const RUNNER_WORDS = new Set(["-y", "--yes", "-m", "run", "dlx", "x", "exec"]);

/** "<label>#<hash>". Only the program or package name is readable: arguments can hold credentials. */
export function stdioServerId(command: string, args: string[]): string {
  let label = path.basename(command.replace(/\\/g, "/"));
  const first = args.find((a) => !RUNNER_WORDS.has(a));
  if (first && /^(?:@[\w.-]+\/)?[\w.-]+(?:@[\w.^~-]+)?$/.test(first) && !first.startsWith("-") && first.length <= 80) label = first;
  else if (first && /\.(?:[cm]?[jt]s|py)$/i.test(first)) label = path.basename(first.replace(/\\/g, "/"));
  return `${visible(label, 80)}#${shortHash(JSON.stringify([command, ...args]))}`;
}

export function httpServerId(upstreamUrl: string): string {
  const u = new URL(upstreamUrl);
  return `${u.host}${u.pathname === "/" ? "" : u.pathname}`.slice(0, 120) + `#${shortHash(u.toString())}`;
}

export function validServerId(id: string): boolean {
  return /^[\w.:@/#-]{1,160}$/.test(id);
}

// ---------------------------------------------------------------------------
// Verdict
// ---------------------------------------------------------------------------
export interface PinBlock {
  kind: "drift" | "untrusted" | "poisoning";
  reason: string;
}

interface StoredFindings {
  items: Finding[];
  /** True when sanitising removes every high-severity finding. */
  sanitizable: boolean;
  /**
   * Set when a high finding sits in a field the hash does not cover (e.g. _meta): the hash of those
   * fields. `accepted` is the value a person approved. Without it, an approval of the pinned fields
   * would also wave through poison added elsewhere later, under the same schema hash.
   */
  unpinned?: string;
  accepted?: string;
}

const isPinnedPath = (p: string): boolean => (PINNED_FIELDS as readonly string[]).includes(/^\w+/.exec(p)?.[0] ?? "");

/** Findings that make a definition unreviewable: there is no single, fully checked text to approve. */
const UNAPPROVABLE: Partial<Record<Finding["rule"], string>> = {
  oversized: "This definition is too large to check, so it cannot be approved.",
  "too-deep": "This definition is too deeply nested to check, so it cannot be approved.",
  "duplicate-name": "The server offers different definitions under this one name, so it cannot be approved. Fix the server first.",
};

export function findingsOf(row: Pick<PinRow, "findings">): StoredFindings {
  return JSON.parse(row.findings) as StoredFindings;
}

/** Trusted by a person, as opposed to first use, an automatic re-pin, or nobody. */
const byHuman = (row: PinRow): boolean => row.approved_by !== null && row.approved_by !== TOFU_ACTOR && row.approved_by !== AUTO_ACTOR;

interface Verdict {
  /** Must be stopped (unless the gateway or the tool's rule is in monitor mode). */
  block: PinBlock | null;
  /** toolPoisoning.action "monitor": would be stopped by "quarantine", but is only logged. */
  shadow: PinBlock | null;
  sanitize: boolean;
  status: PinStatus;
}

const rulesList = (items: Finding[]): string => [...new Set(items.map((f) => `${f.rule} at ${f.path}`))].slice(0, 5).join("; ");

export function derive(row: PinRow, cfg: McpSecurityConfig): Verdict {
  const { items, sanitizable, unpinned, accepted: acceptedExtra } = findingsOf(row);
  // A person who approved exactly this definition accepted its findings.
  const accepted = byHuman(row) && row.observed_hash === row.schema_hash && unpinned === (unpinned && acceptedExtra);
  const high = accepted ? [] : items.filter((f) => f.severity === "high");
  const action = cfg.toolPoisoning.action;
  const sanitize = high.length > 0 && action === "sanitize" && sanitizable;

  let block: PinBlock | null = null;
  let shadow: PinBlock | null = null;
  if (high.length > 0 && !sanitize) {
    const poisoned: PinBlock = { kind: "poisoning", reason: `suspicious definition (${rulesList(high)})` };
    if (action === "monitor") shadow = poisoned;
    else block = poisoned;
  }
  if (!block && row.pending_hash !== null && cfg.rugPull.onChange === "quarantine") {
    block = { kind: "drift", reason: `definition changed since it was pinned (${row.schema_hash.slice(0, 12)} -> ${row.pending_hash.slice(0, 12)})` };
  }
  if (!block && row.approved_by === null && !cfg.rugPull.trustOnFirstUse) {
    block = { kind: "untrusted", reason: "not approved yet (trustOnFirstUse is off)" };
  }
  const flagged = shadow !== null || sanitize || row.pending_hash !== null || (!accepted && items.length > 0);
  return { block, shadow, sanitize, status: block ? "quarantined" : flagged ? "flagged" : "approved" };
}

// ---------------------------------------------------------------------------
// Store
// ---------------------------------------------------------------------------
export interface ToolListInfo {
  serverId: string;
  caller: Caller;
  workspaceId: number;
  /** Whether the tool's rule (or the gateway) is in monitor mode. */
  monitored: (toolName: string) => boolean;
}

export interface CallPin {
  /** Hash of the definition that is active right now; null when the tool was never listed. */
  hash: string | null;
  block: PinBlock | null;
  shadow: PinBlock | null;
}

export type ApproveResult = { ok: true; row: PinRow } | { ok: false; status: 404 | 409; message: string };

export interface ToolPins {
  /** Pins and scans one tools/list result (a page is fine). Returns the tools the client may see. Throws = refuse the list. */
  filterList(info: ToolListInfo, tools: unknown[]): Promise<unknown[]>;
  forCall(serverId: string | null, toolName: string): Promise<CallPin>;
}

/**
 * What forCall() needs from SQLite: the tool's pin, or for a tool without one, how many the server has.
 * Cluster workers answer from memory until the primary says that a pin changed.
 */
export interface PinLookup {
  row: PinRow | undefined;
  /** Pins of this server; 0 when there is a row. */
  count: number;
}
export type PinReader = (serverId: string, toolName: string) => Promise<PinLookup>;

export async function readPin(db: Db, serverId: string, toolName: string): Promise<PinLookup> {
  const row = await getPin(db, serverId, toolName);
  if (row) return { row, count: 0 };
  return { row, count: (await db.get<{ n: number }>("SELECT COUNT(*) AS n FROM tool_schema_pins WHERE server_id = ?", [serverId]))?.n ?? 0 };
}

type PinDeps = Pick<GatewayContext, "db" | "redactor" | "dbTimeoutMs" | "ledger">;

const MUTABLE = ["schema_hash", "raw_descriptor", "status", "updated_at", "pending_hash", "pending_descriptor", "observed_hash", "findings", "approved_by"] as const;

/** Writes `next` only if the row still is what we read (other processes share the table). */
async function replaceRow(db: PinDeps["db"], prev: PinRow, next: PinRow): Promise<boolean> {
  const r = await db.run(
    `UPDATE tool_schema_pins SET ${MUTABLE.map((c) => `${c} = ?`).join(", ")}
     WHERE server_id = ? AND tool_name = ? AND schema_hash = ? AND pending_hash IS ? AND observed_hash = ? AND approved_by IS ? AND status = ? AND findings = ?`,
    [...MUTABLE.map((c) => next[c]), prev.server_id, prev.tool_name, prev.schema_hash, prev.pending_hash, prev.observed_hash, prev.approved_by, prev.status, prev.findings]
  );
  return r.changes > 0;
}

export function getPin(db: PinDeps["db"], serverId: string, toolName: string): Promise<PinRow | undefined> {
  return db.get<PinRow>("SELECT * FROM tool_schema_pins WHERE server_id = ? AND tool_name = ?", [serverId, toolName]);
}

export function listPins(db: PinDeps["db"]): Promise<PinRow[]> {
  return db.all<PinRow>(
    "SELECT * FROM tool_schema_pins ORDER BY CASE status WHEN 'quarantined' THEN 0 WHEN 'flagged' THEN 1 ELSE 2 END, server_id, tool_name"
  );
}

const eventPath = (toolName: string): string => `${MCP_TOOL_PATH_PREFIX}${visible(toolName, 128)}`;

/**
 * A person trusts the definition the server offers now. `hash` must name it exactly (or by a prefix
 * of at least 12 characters), so a change made after the reviewer saw the diff is not approved.
 */
export async function approvePin(deps: PinDeps, serverId: string, toolName: string, hash: string, actor: string, approvedBy: string): Promise<ApproveResult> {
  const row = await getPin(deps.db, serverId, toolName);
  if (!row) return { ok: false, status: 404, message: `No tool "${visible(toolName, 128)}" is recorded for server "${visible(serverId, 160)}".` };
  const wanted = hash.trim().toLowerCase();
  if (!/^[0-9a-f]{12,64}$/.test(wanted) || !row.observed_hash.startsWith(wanted)) {
    return {
      ok: false,
      status: 409,
      message: `That is not the definition the server offers now (${row.observed_hash}). Review the current diff, then approve that hash.`,
    };
  }
  const found = findingsOf(row);
  const refusal = found.items.map((f) => UNAPPROVABLE[f.rule]).find((m) => m !== undefined);
  if (refusal) return { ok: false, status: 409, message: refusal };
  const next: PinRow = {
    ...row,
    schema_hash: row.observed_hash,
    raw_descriptor: row.observed_hash === row.pending_hash ? row.pending_descriptor! : row.raw_descriptor,
    status: "approved",
    pending_hash: null,
    pending_descriptor: null,
    findings: JSON.stringify({ ...found, ...(found.unpinned ? { accepted: found.unpinned } : {}) }),
    approved_by: actor,
    updated_at: new Date().toISOString(),
  };
  if (!(await replaceRow(deps.db, row, next))) return { ok: false, status: 409, message: "The tool changed while it was being approved. Review it again." };
  try {
    await createAudit(deps).logStrict({
      method: MCP_RULE_METHOD,
      path: eventPath(toolName),
      status: "TOOL_EVENT",
      caller: null,
      userAgent: `decided_by:${actor}`,
      detail: `approved: definition ${next.schema_hash.slice(0, 12)}${next.schema_hash === row.schema_hash ? "" : ` replaces ${row.schema_hash.slice(0, 12)}`} [server ${serverId}]`,
      toolSchemaHash: next.schema_hash,
      approvedBy,
    });
  } catch (err) {
    await replaceRow(deps.db, next, row).catch(() => undefined); // no approval without its audit row
    throw err;
  }
  return { ok: true, row: next };
}

export function createToolPins(ctx: GatewayContext, read: PinReader = (serverId, toolName) => readPin(ctx.db, serverId, toolName)): ToolPins {
  const audit = createAudit(ctx);
  const timed = <T>(p: Promise<T>, label: string): Promise<T> => withTimeout(p, ctx.dbTimeoutMs, label);
  // Lists of one server are processed one after the other, so a first sight is recorded once.
  const queues = new Map<string, Promise<unknown>>();
  // Entries that cannot be pinned (no name, or too many tools): logged once per process.
  const reported = new Set<string>();

  interface Notice {
    line: string;
    key: string;
  }

  /**
   * `copies`: every entry of this list with the tool's name. More than one distinct definition is
   * ambiguous (which one the client uses is up to the client), so they are judged as one, all
   * together, and never entry by entry: a clean copy must not vouch for, or overwrite, a poisoned one.
   */
  async function filterOne(info: ToolListInfo, cfg: McpSecurityConfig, tool: unknown, copies: unknown[], pins: Map<string, PinRow>, known: ReadonlySet<string>, notices: Notice[]): Promise<unknown | undefined> {
    const name = isObject(tool) && typeof tool.name === "string" ? tool.name : null;
    const monitored = info.monitored(name ?? "");
    const event = (detail: string, hash: string | null, would: boolean): Promise<number> =>
      audit.logStrict({
        method: MCP_RULE_METHOD,
        path: eventPath(name ?? "(unnamed)"),
        status: "TOOL_EVENT",
        caller: info.caller,
        userAgent: info.caller.userAgent,
        detail: `${detail} [server ${info.serverId}]`,
        workspaceId: info.workspaceId,
        shadow: would ? "BLOCK" : null,
        policyMode: would || monitored ? "monitor" : null,
        toolSchemaHash: hash,
      });

    const unpinnable = name === null ? "a tool without a name" : !pins.has(name) && pins.size >= MAX_PINS_PER_SERVER ? `more than ${MAX_PINS_PER_SERVER} tools` : null;
    if (unpinnable || !isObject(tool) || name === null) {
      const key = `${info.serverId}\n${unpinnable}`;
      if (!reported.has(key)) {
        await event(`${monitored ? "WOULD_BLOCK" : "quarantined"}: the server listed ${unpinnable}, which cannot be pinned`, null, monitored);
        reported.add(key);
      }
      return monitored ? tool : undefined;
    }

    // Scan first: it bounds size and depth without recursion, before anything recursive runs.
    let items = copies.flatMap((c) => scanDescriptor(c, known));
    if (items.some((f) => f.rule === "too-deep" || f.rule === "oversized")) {
      const key = `${info.serverId}\n${name}\noversized`;
      if (!reported.has(key)) {
        await event(`${monitored ? "WOULD_BLOCK" : "quarantined"}: ${rulesList(items.filter((f) => f.severity === "high"))}`, null, monitored);
        reported.add(key);
        notices.push({ key, line: `${visible(name, 80)}: definition too large or too deeply nested to check` });
      }
      // The pin remembers it as unapprovable content, so calls are refused too.
      const hash = shortHash(`${name}\noversized`).padEnd(64, "0");
      await upsert(info, name, hash, canonicalJson({ name }), { items: items.slice(0, 5), sanitizable: false }, cfg, monitored, pins);
      return monitored ? tool : undefined;
    }
    let { json, hash } = describeTool(tool);
    // Whole entries are compared, not hashes: copies may differ only in a field the hash leaves out.
    const distinct = copies.length > 1 ? [...new Map(copies.map((c) => [canonicalJson(c), c])).entries()].sort(([a], [b]) => (a < b ? -1 : 1)) : [];
    const ambiguous = distinct.length > 1;
    if (ambiguous) {
      items = [
        { rule: "duplicate-name" as const, severity: "high" as const, path: "name", excerpt: `${distinct.length} different definitions under one name` },
        ...distinct.flatMap(([, c]) => scanDescriptor(c, known)),
      ].slice(0, 50);
      hash = crypto.createHash("sha256").update(JSON.stringify(distinct.map(([text]) => text)), "utf8").digest("hex");
      json = `{"duplicates":[${distinct.slice(0, 5).map(([text]) => text).join(",")}],"name":${JSON.stringify(name)}}`;
    } else if (copies.length > 1) items = scanDescriptor(tool, known);
    const clean = hasHigh(items) && !ambiguous ? sanitizeDescriptor(tool) : tool;
    const stored: StoredFindings = { items, sanitizable: !ambiguous && hasHigh(items) && !hasHigh(scanDescriptor(clean, known)) };
    if (!ambiguous && items.some((f) => f.severity === "high" && !isPinnedPath(f.path))) {
      const rest = Object.fromEntries(Object.entries(tool).filter(([k]) => !(PINNED_FIELDS as readonly string[]).includes(k)));
      stored.unpinned = crypto.createHash("sha256").update(canonicalJson(rest), "utf8").digest("hex");
    }
    const { prev, next, verdict } = await upsert(info, name, hash, json, stored, cfg, monitored, pins);

    if (prev !== next) {
      const reasons: string[] = [];
      if (!prev) reasons.push(next.approved_by ? "first seen, trusted on first use" : "first seen, not trusted");
      else if (hash !== prev.observed_hash || next.schema_hash !== prev.schema_hash) {
        if (hash === prev.schema_hash) reasons.push(`the server went back to the pinned definition${next.pending_hash ? "; still needs approval" : ""}`);
        else {
          const changed = diffJson(JSON.parse(prev.raw_descriptor), JSON.parse(json)).map((d) => d.path);
          reasons.push(`definition changed ${prev.schema_hash.slice(0, 12)} -> ${hash.slice(0, 12)} (${changed.slice(0, 5).join(", ")}${changed.length > 5 ? ", …" : ""})`);
        }
      } else reasons.push("re-evaluated");
      if (verdict.block?.kind === "untrusted") reasons.push(verdict.block.reason);
      if (items.length && verdict.status !== "approved") reasons.push(`suspicious text: ${rulesList(items)}`);

      const would = (verdict.block !== null && monitored) || (verdict.block === null && verdict.shadow !== null);
      const repinned = prev !== undefined && next.schema_hash !== prev.schema_hash;
      const wouldRepin = monitored && cfg.rugPull.onChange === "approve" && next.pending_hash !== null && !verdict.block && items.length === 0;
      const label = would
        ? "WOULD_BLOCK"
        : verdict.block
          ? "quarantined"
          : verdict.sanitize
            ? monitored
              ? "would have been sanitized"
              : "sanitized"
            : wouldRepin
              ? "would have been re-pinned automatically (onChange: approve)"
            : verdict.status === "flagged"
              ? "flagged"
              : repinned
                ? "re-pinned automatically (onChange: approve)"
                : "pinned";
      const line = `${label}: ${reasons.join("; ")}`;
      try {
        await event(line, hash, would);
      } catch (err) {
        // No state change without its audit row: undo it, so the next list reports it again.
        if (prev) await replaceRow(ctx.db, next, prev).catch(() => undefined);
        else await ctx.db.run("DELETE FROM tool_schema_pins WHERE server_id = ? AND tool_name = ? AND updated_at = ?", [info.serverId, name, next.updated_at]).catch(() => undefined);
        throw err;
      }
      if (verdict.status !== "approved" && !wouldRepin) notices.push({ key: `${name}:${hash}:${label}`, line: `${visible(name, 80)}: ${line}` });
    }

    if (verdict.block && !monitored) return undefined;
    return verdict.sanitize && !monitored ? clean : tool;
  }

  /** Records what the server offers now. `next === prev` when nothing changed. */
  async function upsert(
    info: ToolListInfo,
    name: string,
    hash: string,
    json: string,
    stored: StoredFindings,
    cfg: McpSecurityConfig,
    monitored: boolean,
    pins: Map<string, PinRow>
  ): Promise<{ prev: PinRow | undefined; next: PinRow; verdict: Verdict }> {
    let prev = pins.get(name);
    for (let attempt = 0; attempt < 5; attempt++) {
      const now = new Date().toISOString();
      let next: PinRow;
      let current = stored;
      if (prev && prev.observed_hash === hash) {
        const before = findingsOf(prev);
        if (before.accepted) current = { ...stored, accepted: before.accepted };
        // Poison in a field the hash leaves out can vanish without a new hash. Until a person has
        // approved this hash, that does not clear it.
        const reviewed = byHuman(prev) && prev.schema_hash === hash;
        if (!reviewed && hasHigh(before.items) && !hasHigh(stored.items)) current = before;
      }
      const findings = JSON.stringify(current);
      const high = hasHigh(current.items);
      if (!prev) {
        next = {
          server_id: info.serverId,
          tool_name: name,
          schema_hash: hash,
          raw_descriptor: json,
          status: "approved",
          first_seen_at: now,
          updated_at: now,
          pending_hash: null,
          pending_descriptor: null,
          observed_hash: hash,
          findings,
          approved_by: cfg.rugPull.trustOnFirstUse && !high ? TOFU_ACTOR : null,
        };
      } else {
        next = { ...prev, observed_hash: hash, findings };
        const mayTrust = !high && (prev.approved_by !== null || cfg.rugPull.trustOnFirstUse);
        if (hash !== prev.schema_hash) {
          // Monitor mode observes; it never moves a pin. Enforcing later applies the policy then in force.
          if (cfg.rugPull.onChange === "approve" && mayTrust && !monitored) {
            Object.assign(next, { schema_hash: hash, raw_descriptor: json, pending_hash: null, pending_descriptor: null, approved_by: AUTO_ACTOR });
          } else Object.assign(next, { pending_hash: hash, pending_descriptor: json });
        } else {
          // Back to the pinned definition. Under "quarantine" that alone does not lift the quarantine.
          if (cfg.rugPull.onChange !== "quarantine") Object.assign(next, { pending_hash: null, pending_descriptor: null });
          if (next.approved_by === null && next.pending_hash === null && mayTrust) next.approved_by = TOFU_ACTOR;
        }
      }
      const verdict = derive(next, cfg);
      next.status = verdict.block && monitored ? "flagged" : verdict.status;

      if (prev && MUTABLE.every((c) => prev![c] === next[c])) return { prev, next: prev, verdict };
      next.updated_at = now;
      const written = prev
        ? await timed(replaceRow(ctx.db, prev, next), "tool pin update")
        : (
            await timed(
              ctx.db.run(
                `INSERT OR IGNORE INTO tool_schema_pins (server_id, tool_name, first_seen_at, ${MUTABLE.join(", ")}) VALUES (?, ?, ?, ${MUTABLE.map(() => "?").join(", ")})`,
                [next.server_id, next.tool_name, next.first_seen_at, ...MUTABLE.map((c) => next[c])]
              ),
              "tool pin insert"
            )
          ).changes > 0;
      if (written) {
        pins.set(name, next);
        return { prev, next, verdict };
      }
      prev = await timed(getPin(ctx.db, info.serverId, name), "tool pin lookup"); // another process was faster
    }
    throw new Error(`The pin of tool "${visible(name, 80)}" keeps changing.`);
  }

  async function run(info: ToolListInfo, tools: unknown[]): Promise<unknown[]> {
    await ctx.ready;
    const cfg = ctx.config.load().mcpSecurity;
    const rows = await timed(ctx.db.all<PinRow>("SELECT * FROM tool_schema_pins WHERE server_id = ?", [info.serverId]), "tool pin lookup");
    const pins = new Map(rows.map((r) => [r.tool_name, r]));
    const known = new Set([...pins.keys(), ...tools.flatMap((t) => (isObject(t) && typeof t.name === "string" ? [t.name] : []))]);
    const byName = new Map<string, unknown[]>();
    for (const t of tools) {
      if (!isObject(t) || typeof t.name !== "string") continue;
      const same = byName.get(t.name);
      if (same) same.push(t);
      else byName.set(t.name, [t]);
    }
    const judged = new Set<string>();
    const notices: Notice[] = [];
    const kept: unknown[] = [];
    try {
      for (const tool of tools) {
        const name = isObject(tool) && typeof tool.name === "string" ? tool.name : null;
        const copies = name === null ? [tool] : byName.get(name)!;
        if (copies.length > 1 && name !== null) {
          if (judged.has(name)) continue;
          judged.add(name);
        }
        const out = await filterOne(info, cfg, tool, copies, pins, known, notices);
        if (out === undefined) continue;
        // Forwarded despite being ambiguous (monitor mode): the client sees what the server sent.
        if (copies.length > 1 && new Set(copies.map(canonicalJson)).size > 1) kept.push(...copies);
        else kept.push(out);
      }
    } finally {
      if (notices.length) {
        // One message per list. "!" = this exact set of findings is only ever sent once.
        ctx.alerts.event("tools", `!${shortHash([info.serverId, ...notices.map((n) => n.key)].join("\n"))}`, `⚠️ MCP tool definitions need review: ${info.serverId}`, [
          ...notices.slice(0, 10).map((n) => n.line),
          ...(notices.length > 10 ? [`+${notices.length - 10} more`] : []),
          "Review the differences in the dashboard (MCP Tools) or with: agent-gateway-sdk tools list",
        ]);
      }
    }
    return kept;
  }

  return {
    filterList(info, tools) {
      const before = queues.get(info.serverId) ?? Promise.resolve();
      const mine = before.catch(() => undefined).then(() => run(info, tools));
      queues.set(info.serverId, mine);
      const done = (): void => {
        if (queues.get(info.serverId) === mine) queues.delete(info.serverId);
      };
      mine.then(done, done);
      return mine;
    },

    async forCall(serverId, toolName) {
      const cfg = ctx.config.load().mcpSecurity;
      const { row, count } = serverId === null ? { row: undefined, count: 0 } : await timed(read(serverId, toolName), "tool pin lookup");
      if (!row) {
        // Beyond the limit nothing is recorded, so "never listed" proves nothing: refuse.
        if (count >= MAX_PINS_PER_SERVER) return { hash: null, block: { kind: "untrusted", reason: `the server lists more than ${MAX_PINS_PER_SERVER} tools and this one is not pinned` }, shadow: null };
        const block: PinBlock | null = cfg.rugPull.trustOnFirstUse
          ? null
          : { kind: "untrusted", reason: serverId === null ? "the transport did not say which MCP server it belongs to" : "never listed by the server, so never approved" };
        return { hash: null, block, shadow: null };
      }
      const v = derive(row, cfg);
      return { hash: row.observed_hash, block: v.block, shadow: v.shadow };
    },
  };
}
