import type { GatewayContext } from "./context";
/**
 * Guard for MCP `tools/call` (JSON-RPC 2.0). Transport-agnostic: mcpProxy.ts uses it for
 * Streamable HTTP and stdio, and custom transports can call it directly.
 *
 * Mapping onto the existing engine:
 *   rule key   "MCP /api/mcp/tools/<tool name>"   (wildcards work: "MCP /api/mcp/tools/*delete*")
 *   body       params.arguments                   (payload policies: "body.amount", "body.to.email", ...)
 *   caller     IP / agent key / client name       (rate limits, kill-switch, audit)
 *
 * Approval is a gate, not a replay: the transport keeps the original call in memory and runs
 * it only when an approver decides APPROVE (dashboard, phone link, Telegram or Slack button).
 * If the agent disconnects or the wait times out, the action is EXPIRED so it can never run later.
 * Every internal error yields BLOCK (fail closed).
 */
export interface ToolCallRequest {
    toolName: string;
    /** params.arguments */
    arguments: unknown;
    /** agentKey: an agk_ agent key or a workspace's mws_ key. */
    caller: {
        ip: string;
        userAgent: string;
        agentKey?: string | null;
    };
    agentReason?: string | null;
    /** Workspace slug (x-mont-workspace header, /w/<slug>/ mount, or the proxy's --workspace option). */
    workspace?: string | null;
    /**
     * The MCP server the tool belongs to, as passed to inspectToolsList. Needed for tool pinning; without
     * it the definition is not checked (and with rugPull.trustOnFirstUse off, the call is refused).
     */
    serverId?: string | null;
}
export interface ToolsListRequest {
    serverId: string;
    caller: {
        ip: string;
        userAgent: string;
        agentKey?: string | null;
    };
    workspace?: string | null;
}
export type GuardResult = 
/** `redactedArguments`: in-flight redaction masked something. Send these arguments, not the original ones. */
{
    decision: "ALLOW";
    ruleKey: string;
    workspaceId: number;
    toolSchemaHash: string | null;
    redactedArguments?: Record<string, unknown>;
} | {
    decision: "BLOCK";
    reason: string;
} | {
    decision: "RATE_LIMITED";
    retryAfterSec: number;
    reason: string;
} | {
    decision: "PENDING";
    actionId: number;
    expiresAt: number;
    workspaceId: number;
    toolSchemaHash: string | null;
    monitored: boolean;
    redactedArguments?: Record<string, unknown>;
};
/** The held call's tool as it was when check() answered PENDING, for a last pin check before it runs. */
export interface HeldTool {
    serverId: string;
    toolName: string;
    toolSchemaHash: string | null;
    monitored: boolean;
}
/** The approver's edited tool arguments ("Edit & Approve"). */
export interface ExecuteOverride {
    arguments: unknown;
}
/** Where a message from the MCP server belongs. */
export interface InboundInfo {
    toolName: string | null;
    workspaceId?: number;
    callerIp: string;
    userAgent: string;
    toolSchemaHash?: string | null;
}
/** Outbound guard verdict for a tool result. */
export interface ResultInspection {
    action: "pass" | "modified" | "block";
    /** The (possibly scrubbed) result to return when not blocked. */
    result: unknown;
    /** Explanation for the model when blocked. */
    message: string | null;
}
export type WaitResult<T> = {
    status: "APPROVED";
    value: T;
} | {
    status: "FAILED";
    value?: T;
    error: string;
} | {
    status: "REJECTED" | "EXPIRED";
    reason: string;
};
export interface ExecuteOutcome<T> {
    ok: boolean;
    /** Short text kept in the approval row (redacted before storage). */
    preview: string;
    value: T;
}
/** Registered while an MCP call waits; approvals.ts calls it when someone decides. */
export interface McpWaiter {
    /** Claims the call for an in-process decision before the DB row changes. False if already decided. */
    reserve(): boolean;
    /** Undo reserve() when the DB claim lost a race. */
    unreserve(): void;
    onDecision(decision: "APPROVE" | "REJECT", override?: ExecuteOverride): Promise<{
        ok: boolean;
        preview: string;
    }>;
    /** Look in SQLite now for a decision made by another process, instead of at the next poll. */
    look(): void;
}
export interface McpGuard {
    check(req: ToolCallRequest): Promise<GuardResult>;
    /**
     * Waits for a human decision on a PENDING tool call. `execute` runs only on APPROVE and
     * must perform the call, with `override.arguments` instead of the original arguments when the
     * approver edited them; its outcome is recorded on the approval row.
     */
    awaitDecision<T>(actionId: number, opts: {
        timeoutMs: number;
        signal?: AbortSignal;
        tool?: HeldTool;
    }, execute: (override?: ExecuteOverride) => Promise<ExecuteOutcome<T>>): Promise<WaitResult<T>>;
    /**
     * Outbound response guard for a tool's result (bulk dumps, secrets). Synchronous so transports
     * can keep message order; the audit row is written in the background.
     */
    inspectResult(info: {
        toolName: string;
        workspaceId: number;
        callerIp: string;
        userAgent: string;
        toolSchemaHash?: string | null;
    }, result: unknown): ResultInspection;
    /**
     * In-flight redaction only, for what inspectResult does not cover: JSON-RPC errors, bodies that are
     * not JSON-RPC, and results of calls this transport does not know (toolName null). Synchronous.
     */
    redactInbound(info: InboundInfo, payload: unknown): ResultInspection;
    /**
     * Tool pinning and poisoning detection for one tools/list result (or page), BEFORE the client sees
     * it. Resolves with the result to forward; rejects when it could not be checked (do not forward it).
     */
    inspectToolsList<T extends {
        tools: unknown[];
    }>(req: ToolsListRequest, result: T): Promise<T>;
    /** "MCP /api/mcp/tools/<name>" */
    ruleKeyFor(toolName: string): string;
}
export declare function createMcpGuard(ctx: GatewayContext): McpGuard;
