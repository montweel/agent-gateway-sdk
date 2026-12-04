import type { Router } from "express";
import type { GatewayContext } from "../context";
/**
 * Multi-tenant workspaces (an agency's client stores).
 *
 *   GET    /workspaces                       list (+ license limit, entitlement per workspace)
 *   GET    /workspaces/overview?hours=24     "All Clients" numbers per workspace
 *   POST   /workspaces                       { name, slug?, upstreamUrl?, requireKey?, telegramChatId?, slackChannel?, timezone?, schedule? }  (admin)
 *                                            -> { workspace, apiKey }   (the key is shown once)
 *   PATCH  /workspaces/:slug                 same fields (admin; slug cannot change)
 *   POST   /workspaces/:slug/rotate-key      new mws_ key, the old one stops working at once (admin)
 *   DELETE /workspaces/:slug                 (admin; not the default one; not while approvals wait)
 */
export declare function registerWorkspaceRoutes(router: Router, ctx: GatewayContext): void;
