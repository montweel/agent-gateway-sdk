import type { Response, Router } from "express";
import type { GatewayContext } from "../context";
import type { AuthenticatedRequest } from "../types";
import type { ClusterInfo } from "../../cluster/info";

const startedAt = new Date(Date.now() - process.uptime() * 1000).toISOString();

/** GET /cluster: the worker processes and their health (any signed-in user). */
export function registerClusterRoutes(router: Router, ctx: GatewayContext): void {
  router.get("/cluster", (_req: AuthenticatedRequest, res: Response) => {
    const single: ClusterInfo = { enabled: false, workers: 1, ready: 1, primaryPid: process.pid, startedAt, scheduling: null, list: [] };
    res.json(ctx.cluster?.() ?? single);
  });
}
