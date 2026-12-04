import type { Router } from "express";
import type { GatewayContext } from "../context";
import { modeLabel } from "../protection";
export declare function csvCell(v: unknown): string;
export declare function registerProtectionRoutes(router: Router, ctx: GatewayContext): void;
export { modeLabel };
