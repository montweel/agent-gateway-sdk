import type { Router } from "express";
import { Readable } from "stream";
import type { Writable } from "stream";
import type { AgentGateway } from "./gateway";
import type { ExecuteOutcome, ExecuteOverride, McpGuard } from "./core/toolGuard";
export declare const DEFAULT_APPROVAL_WAIT_MS: number;
type JsonRpcId = string | number | null;
export interface JsonRpcMessage {
    jsonrpc?: string;
    id?: JsonRpcId;
    method?: string;
    params?: unknown;
    result?: unknown;
    error?: unknown;
}
export interface McpCaller {
    ip: string;
    userAgent: string;
    /** agk_ agent key or mws_ workspace key. */
    agentKey: string | null;
    reason: string | null;
    /** Workspace slug selector, if any. */
    workspace?: string | null;
    /** The MCP server behind this proxy: tools are pinned per server. */
    serverId?: string | null;
}
export declare function isToolsCall(m: unknown): m is JsonRpcMessage & {
    method: "tools/call";
};
/** A tool result the model can read (MCP: tool errors are results with isError: true). */
export declare function toolRefusal(id: JsonRpcId, text: string, decision: string, extra?: Record<string, unknown>): JsonRpcMessage;
export declare function rpcError(id: JsonRpcId, code: number, message: string): JsonRpcMessage;
/** The same tools/call with the approver's edited arguments. */
export declare function withArguments(msg: JsonRpcMessage, override: ExecuteOverride | undefined): JsonRpcMessage;
export type GateOutcome<T> = 
/** Send `message`: the call as it came, or with its arguments redacted. */
{
    kind: "forward";
    message: JsonRpcMessage;
    workspaceId: number;
    toolSchemaHash: string | null;
} | {
    kind: "respond";
    message: JsonRpcMessage;
} | {
    kind: "executed";
    value: T;
    workspaceId: number;
    toolSchemaHash: string | null;
};
/**
 * Decides one tools/call. "forward" = send it on now; "respond" = answer with this message;
 * "executed" = it was held, approved and already sent upstream by `executeLater` (with the
 * approver's edited arguments when they changed them).
 */
export declare function gateToolCall<T>(guard: McpGuard, msg: JsonRpcMessage, caller: McpCaller, opts: {
    approvalWaitMs: number;
    signal?: AbortSignal;
}, executeLater: (override: ExecuteOverride | undefined, workspaceId: number, toolSchemaHash: string | null) => Promise<ExecuteOutcome<T>>): Promise<GateOutcome<T>>;
/** Applies the outbound response guard and in-flight redaction to the reply for one tools/call. */
export declare function guardToolReply(guard: McpGuard, m: JsonRpcMessage, callId: JsonRpcId, info: {
    toolName: string;
    workspaceId: number;
    callerIp: string;
    userAgent: string;
    toolSchemaHash?: string | null;
}): JsonRpcMessage;
export interface SseEvent {
    event: string | null;
    id: string | null;
    data: string;
}
/** Parses a complete text/event-stream body into events (comments and retry lines dropped). */
export declare function parseSse(text: string): SseEvent[];
export declare function formatSse(e: SseEvent): string;
export interface McpHttpProxyOptions {
    /** The real MCP server endpoint, e.g. http://127.0.0.1:9000/mcp */
    upstreamUrl: string;
    /** How long a held tool call waits for a human. Default 5 minutes. */
    approvalWaitMs?: number;
    /** Upstream timeout per request. Default 120 s. */
    upstreamTimeoutMs?: number;
    /**
     * Name under which this server's tools are pinned. Default: derived from upstreamUrl, so set it to
     * keep the pins when the URL changes.
     */
    serverId?: string;
    /**
     * Workspace for every call through this router, unless the request names one (x-mont-workspace
     * header, a mws_ key, or a /w/:slug mount: `app.use("/w/:slug/mcp", router)`).
     */
    workspace?: string;
    /** @internal Set by cluster workers (cluster/worker.ts). */
    sessionRelay?: SessionRelay;
}
/** A POST of a legacy HTTP+SSE client, without its connection, so that another process can handle it. */
export interface LegacyPost {
    sessionId: string;
    body: unknown;
    headers: Array<[string, string]>;
    userAgent: string | null;
    agentKey: string | null;
    reason: string | null;
    workspace: string | null;
}
/**
 * In a cluster, a legacy client's POST may reach another worker than the one that holds its event stream.
 * Session ids start with the tag of the worker that made them, and that worker is given the message.
 */
export interface SessionRelay {
    tag: string;
    /** False when the session is gone. */
    forward(post: LegacyPost, tag: string): Promise<boolean>;
    /** Registers what handles posts relayed to this process. */
    onPost(deliver: (post: LegacyPost) => boolean): void;
}
export declare function createMcpHttpProxy(gateway: AgentGateway, opts: McpHttpProxyOptions): Router;
export interface McpStdioProxyOptions {
    command: string;
    args?: string[];
    cwd?: string;
    env?: NodeJS.ProcessEnv;
    /** Run the command through the system shell (needed for npx / .cmd shims on Windows). */
    shell?: boolean;
    approvalWaitMs?: number;
    /** Optional agent key (agk_) or workspace key (mws_) for this local client (env MONT_AGENT_KEY in the CLI). */
    agentKey?: string | null;
    /** Workspace slug for every call (CLI --workspace). */
    workspace?: string | null;
    /**
     * Name under which this server's tools are pinned (CLI --server-id). Default: derived from the
     * command and its arguments, so set it to keep the pins when those change.
     */
    serverId?: string;
    /** Client side of the protocol. Defaults to process.stdin / process.stdout. */
    input?: Readable;
    output?: Writable;
}
export interface McpStdioProxy {
    /** Resolves with the child's exit code when the server process ends. */
    exited: Promise<number | null>;
    /** Closes the server's stdin, and ends the server (with its child processes on Windows) if it does not exit within STOP_GRACE_MS. */
    stop(): void;
}
export declare function startMcpStdioProxy(gateway: AgentGateway, opts: McpStdioProxyOptions): McpStdioProxy;
export {};
