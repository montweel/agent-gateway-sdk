import type { AgentGatewayOptions } from "../core/types";
import type { McpAppOptions } from "../listeners";
import type { WorkerCount } from "./workers";
export interface ClusterOptions {
    options: AgentGatewayOptions;
    host: string;
    adminPort: number;
    adminHost: string;
    workers: WorkerCount;
    mcp?: McpAppOptions;
    label: string;
}
/** Starts the primary's services, the admin console and all workers. Rejects (nothing left running) if any of it fails. */
export declare function startCluster(o: ClusterOptions): Promise<void>;
