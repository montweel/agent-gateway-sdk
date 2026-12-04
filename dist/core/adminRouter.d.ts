import type { Router } from "express";
import type { GatewayContext } from "./context";
/**
 * Admin API. Mount it BEFORE the gateway so it is never intercepted.
 * Order matters: public auth routes, then the auth/RBAC middleware, then everything else.
 */
export declare function createAdminRouter(ctx: GatewayContext): Router;
