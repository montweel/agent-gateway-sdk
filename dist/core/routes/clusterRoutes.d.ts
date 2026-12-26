import type { Router } from "express";
import type { GatewayContext } from "../context";
/** GET /cluster: the worker processes and their health (any signed-in user). */
export declare function registerClusterRoutes(router: Router, ctx: GatewayContext): void;
