import type { Router } from "express";
import type { GatewayContext } from "../context";
/** License status (any signed-in user) and key management (admin only). */
export declare function registerLicenseRoutes(router: Router, ctx: GatewayContext): void;
