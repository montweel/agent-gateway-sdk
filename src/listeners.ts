/** The CLI's Express apps. A cluster worker serves the same agent-facing app as a single process. */
import type { Express, NextFunction, Request, Response } from "express";
import type { AgentGateway } from "./gateway";
import { sendCaughtError, sendError } from "./core/utils";
import { createBaseApp, mountAdmin } from "./host";
import { createMcpHttpProxy } from "./mcpProxy";
import type { McpHttpProxyOptions } from "./mcpProxy";

/** `start`: /api/* guarded and forwarded, discovery, and the phone approval pages. */
export function createProxyApp(gateway: AgentGateway): Express {
  const proxy = createBaseApp();
  proxy.use(gateway.discoveryRouter);
  proxy.use(gateway.approvalCallbackRouter);
  proxy.use("/api", gateway.agentGateway);
  // Reached only when a request was ALLOWED but no upstream is configured: refuse, never pretend.
  proxy.use("/api", (_req: Request, res: Response) => {
    sendError(res, 503, "Service Unavailable", "No upstream target is configured. Set one in the admin console (Gateway Setup tab).");
  });
  proxy.use((_req: Request, res: Response) => {
    sendError(res, 404, "Not Found", "Only /api/* is served by this gateway.");
  });
  proxy.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => sendCaughtError(res, err));
  return proxy;
}

export interface McpAppOptions extends McpHttpProxyOptions {
  mountPath: string;
}

/** `mcp-http`: the MCP endpoint and the phone approval pages. */
export function createMcpApp(gateway: AgentGateway, { mountPath, ...opts }: McpAppOptions): Express {
  const app = createBaseApp();
  app.use(gateway.approvalCallbackRouter);
  const mcpRouter = createMcpHttpProxy(gateway, opts);
  app.use(mountPath, mcpRouter);
  // Path-prefix workspace routing: http://<host>:<port>/w/<slug><path>
  app.use(`/w/:slug${mountPath}`, mcpRouter);
  app.use((_req: Request, res: Response) => sendError(res, 404, "Not Found", `The MCP endpoint is ${mountPath} (or /w/<workspace>${mountPath}).`));
  return app;
}

/** The admin API and the dashboard. `before` runs ahead of both. */
export function createAdminApp(gateway: AgentGateway, before?: (req: Request, res: Response, next: NextFunction) => void): Express {
  const admin = createBaseApp();
  if (before) admin.use(before);
  mountAdmin(admin, gateway, process.env.NODE_ENV === "production");
  admin.get("/", (_req: Request, res: Response) => res.redirect("/agent-admin/"));
  admin.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => sendCaughtError(res, err));
  return admin;
}
