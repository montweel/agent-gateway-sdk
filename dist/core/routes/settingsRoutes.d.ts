import type { Router } from "express";
import type { GatewayContext } from "../context";
/** Gateway settings (/config) and access rules (/rules). */
export declare function registerSettingsRoutes(router: Router, ctx: GatewayContext): void;
