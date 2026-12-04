import type { Router } from "express";
import type { GatewayContext } from "../context";
/** Pending approvals, post-approval revocation and the kill-switch list. Logic lives in approvals.ts. */
export declare function registerApprovalRoutes(router: Router, ctx: GatewayContext): void;
