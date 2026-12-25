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
export type Topic = "pins" | "workspaces" | "blocklist" | "keys" | "emergency" | "settings" | "files" | "pending";
/** system_settings also holds alert timers, leases and the chain head, which change all the time. */
export declare const WATCHED_SETTINGS: Record<string, Topic>;
export interface Statement {
    table: string;
    topic: Topic | null;
    /** INSERT INTO agent_logs: which parameter is response_pending. -1 for everything else. */
    pendingParam: number;
}
/** What a writing statement touches. Remembered per statement text (the code uses a fixed set of them). */
export declare function describeStatement(sql: string): Statement;
/** The topic a finished write belongs to, or null when no worker needs to know. */
export declare function topicOf(sql: string, params: unknown[] | undefined): Topic | null;
