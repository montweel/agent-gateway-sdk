/** The CLI's Express apps. A cluster worker serves the same agent-facing app as a single process. */
import type { Express, NextFunction, Request, Response } from "express";
import type { AgentGateway } from "./gateway";
import type { McpHttpProxyOptions } from "./mcpProxy";
/** `start`: /api/* guarded and forwarded, discovery, and the phone approval pages. */
export declare function createProxyApp(gateway: AgentGateway): Express;
export interface McpAppOptions extends McpHttpProxyOptions {
    mountPath: string;
}
/** `mcp-http`: the MCP endpoint and the phone approval pages. */
export declare function createMcpApp(gateway: AgentGateway, { mountPath, ...opts }: McpAppOptions): Express;
/** The admin API and the dashboard. `before` runs ahead of both. */
export declare function createAdminApp(gateway: AgentGateway, before?: (req: Request, res: Response, next: NextFunction) => void): Express;
