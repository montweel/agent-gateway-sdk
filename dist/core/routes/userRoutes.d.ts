import type { Router } from "express";
import type { GatewayContext } from "../context";
/** Team & user management. Every route is admin-only. */
export declare function registerUserRoutes(router: Router, ctx: GatewayContext): void;
