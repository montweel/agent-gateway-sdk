import type { GatewayContext } from "./context";
import type { Db } from "./db";
import type { McpSecurityConfig } from "./types";
import type { Caller } from "./pendingQueue";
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
export declare const TOFU_ACTOR = "trust-on-first-use";
export declare const AUTO_ACTOR = "policy:onChange=approve";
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
export declare const PINNED_FIELDS: readonly ["name", "title", "description", "inputSchema", "outputSchema", "annotations"];
/** JSON with every object's keys sorted, at every level. Array order is significant and kept. */
export declare function canonicalJson(value: unknown): string;
/** Canonical JSON of the pinned fields (absent fields are left out) and its SHA-256. */
export declare function describeTool(tool: Record<string, unknown>): {
    json: string;
    hash: string;
};
export interface DiffEntry {
    path: string;
    kind: "added" | "removed" | "changed";
    /** JSON text with hidden characters escaped; null when absent. */
    before: string | null;
    after: string | null;
}
/** Every leaf that differs between two JSON values. */
export declare function diffJson(before: unknown, after: unknown, at?: string): DiffEntry[];
export declare function diffPin(row: PinRow): DiffEntry[];
/** "<label>#<hash>". Only the program or package name is readable: arguments can hold credentials. */
export declare function stdioServerId(command: string, args: string[]): string;
export declare function httpServerId(upstreamUrl: string): string;
export declare function validServerId(id: string): boolean;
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
export declare function findingsOf(row: Pick<PinRow, "findings">): StoredFindings;
interface Verdict {
    /** Must be stopped (unless the gateway or the tool's rule is in monitor mode). */
    block: PinBlock | null;
    /** toolPoisoning.action "monitor": would be stopped by "quarantine", but is only logged. */
    shadow: PinBlock | null;
    sanitize: boolean;
    status: PinStatus;
}
export declare function derive(row: PinRow, cfg: McpSecurityConfig): Verdict;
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
export type ApproveResult = {
    ok: true;
    row: PinRow;
} | {
    ok: false;
    status: 404 | 409;
    message: string;
};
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
export declare function readPin(db: Db, serverId: string, toolName: string): Promise<PinLookup>;
type PinDeps = Pick<GatewayContext, "db" | "redactor" | "dbTimeoutMs" | "ledger">;
export declare function getPin(db: PinDeps["db"], serverId: string, toolName: string): Promise<PinRow | undefined>;
export declare function listPins(db: PinDeps["db"]): Promise<PinRow[]>;
/**
 * A person trusts the definition the server offers now. `hash` must name it exactly (or by a prefix
 * of at least 12 characters), so a change made after the reviewer saw the diff is not approved.
 */
export declare function approvePin(deps: PinDeps, serverId: string, toolName: string, hash: string, actor: string, approvedBy: string): Promise<ApproveResult>;
export declare function createToolPins(ctx: GatewayContext, read?: PinReader): ToolPins;
export {};
