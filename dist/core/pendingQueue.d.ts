import type { GatewayContext } from "./context";
import type { LogStatus, PolicyMode } from "./types";
import type { Workspace } from "./workspaces";
/**
 * Audit logging and the approval queue, shared by the HTTP interceptor and the MCP tool guard.
 * Everything written here passes through ctx.redactor first: SQLite never holds a raw secret,
 * card number or (unless switched off) email / phone. The only unredacted copy of a queued
 * request is the AES-256-GCM encrypted replay payload, wiped as soon as the action is decided.
 */
/** Who sent the request, as far as the gateway can tell. */
export interface Caller {
    /** bucketIp() of the client address (IPv4 as is, IPv6 as its /64), or "stdio" for local MCP. */
    ip: string;
    userAgent: string;
    agentKeyName: string | null;
    agentKeyId: number | null;
    agentKeyPrefix: string | null;
    /** The human the agent acts for (SSO user header, default x-forwarded-user). */
    endUser?: string | null;
    /** True only when the identity proxy proved itself with the SSO shared secret; otherwise agent-claimed. */
    endUserVerified?: boolean;
}
export interface AuditEntry {
    method: string;
    path: string;
    status: LogStatus;
    caller: Caller | null;
    userAgent: string;
    actionId?: number | null;
    detail?: string | null;
    /** Money value of the request (body.amount etc.), for "money protected" totals. */
    amount?: number | null;
    /** Workspace (client) the request belongs to. Default workspace when omitted. */
    workspaceId?: number | null;
    /** What a SHADOW_* rule, or any rule in monitor mode, would have done ("BLOCK" / "APPROVAL"). */
    shadow?: string | null;
    /** "monitor" when the request was decided in monitor mode. Stored as NULL for "enforce". */
    policyMode?: PolicyMode | null;
    /** Redacted request snapshot (see buildSnapshot) for the policy time-machine. */
    snapshot?: string | null;
    /** MCP: SHA-256 of the tool definition that was active (see toolPins.ts). */
    toolSchemaHash?: string | null;
    /** What in-flight redaction found (DlpVerdict.record). Holds no values. */
    redaction?: string | null;
    /** Who decided (TOOL_EVENT approvals; request decisions are written by approvals.ts). */
    approvedBy?: string | null;
    /**
     * The response will be attached later (payloadCapture.ts): the ledger holds this row unsealed
     * until it is, or until RESPONSE_CAPTURE_GRACE_MS passes.
     */
    responsePending?: boolean;
}
export interface SnapshotInput {
    kind: "http" | "mcp";
    body: unknown;
    /** True when the body was not parsed (e.g. rate-limited before parsing). */
    bodyUnknown?: boolean;
    query: unknown;
    headers: Record<string, string | string[] | undefined>;
    callerId: string;
}
/**
 * The redacted copy of a request kept with its audit row, so "Test rules against history" can
 * replay it later. Same scrubbing as everything else stored; capped at MAX_SNAPSHOT_CHARS (a
 * larger request keeps its query and headers but is marked truncated).
 */
export declare function buildSnapshot(ctx: GatewayContext, s: SnapshotInput): string;
export interface Audit {
    /** Throws on failure (including timeouts). Use before anything is forwarded or queued. Resolves with the row id. */
    logStrict(e: AuditEntry): Promise<number>;
    /** Best-effort, for refusals: the request is refused whether or not the row lands. */
    logRefusal(e: AuditEntry): Promise<void>;
}
export declare function createAudit(ctx: Pick<GatewayContext, "db" | "redactor" | "dbTimeoutMs" | "ledger">): Audit;
export interface QueueRequest {
    kind: "http" | "mcp";
    method: string;
    /** Original path including the query string. Encrypted for replay; shown redacted. */
    originalPath: string;
    /** Path without query (audit log). */
    cleanPath: string;
    /** Original body text (JSON), encrypted for replay. */
    originalBody: string | null;
    query: unknown;
    headers: Record<string, string | string[] | undefined>;
    caller: Caller;
    agentReason: string | null;
    /** PolicyDecision.matched */
    matched: string;
    amount?: number | null;
    workspace: Workspace;
    /** "monitor" when the matched rule (or default deny) was only being simulated. See approvals.ts checkRelease. */
    policyMode?: PolicyMode | null;
    /** Redacted snapshot for the QUEUED audit row (policy time-machine). */
    snapshot?: string | null;
    /** MCP: the server and the tool definition active now; approvals.ts re-checks them at release. */
    mcpServerId?: string | null;
    toolSchemaHash?: string | null;
    /** What in-flight redaction found in the request (already masked here, unless in monitor mode). */
    redaction?: string | null;
    redactionDetail?: string | null;
}
export type QueueResult = {
    ok: true;
    id: number;
    queuedAt: string;
    expiresAt: number;
} | {
    ok: false;
    status: number;
    error: string;
    message: string;
    retryAfter?: number;
};
export declare function queuePending(ctx: GatewayContext, audit: Audit, q: QueueRequest): Promise<QueueResult>;
/** Marks an action that is no longer queued-for-real (agent gone, error after insert) as EXPIRED. */
export declare function discardPending(ctx: GatewayContext, id: number, reason: string): Promise<void>;
