import type { Router } from "express";
import type { GatewayContext } from "../context";
/**
 * GET /metrics: Prometheus text exposition. Team Pro only.
 * Lives on the admin router, so it sits behind the normal auth middleware
 * (scrapers can send `Authorization: Bearer <static viewer token>`).
 */
export declare function registerMetricsRoutes(router: Router, ctx: GatewayContext): void;
