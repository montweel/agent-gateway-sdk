import type { Router } from "express";
import type { GatewayContext } from "../context";
/** Agent API keys. Admin-only: the list shows prefixes, never full keys. */
export declare function registerAgentKeyRoutes(router: Router, ctx: GatewayContext): void;
