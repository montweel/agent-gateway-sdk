import type { Response, Router } from "express";
import type { GatewayContext } from "../context";
import type { AuthenticatedRequest } from "../types";
import { approverLabel } from "../approvals";
import { approvePin, derive, diffJson, diffPin, findingsOf, getPin, listPins } from "../toolPins";
import type { PinRow } from "../toolPins";
import { visible } from "../toolScanner";
import { sendError, sendInternalError } from "../utils";
import { actorOf } from "./scope";

/**
 * MCP tool pins (every plan; shared by all workspaces, because a tool belongs to its server):
 *   GET  /tools                          every known tool with its status, findings and current reason
 *   GET  /tools/diff?serverId=&toolName= pinned vs offered definition, leaf by leaf
 *   POST /tools/approve                  { serverId, toolName, hash }   (admin) trust exactly that definition
 */
export function registerToolRoutes(router: Router, ctx: GatewayContext): void {
  const summary = (r: PinRow) => {
    const v = derive(r, ctx.config.load().mcpSecurity);
    return {
      serverId: r.server_id,
      toolName: r.tool_name,
      displayName: visible(r.tool_name, 200),
      status: r.status,
      reason: (v.block ?? v.shadow)?.reason ?? null,
      pinnedHash: r.schema_hash,
      pendingHash: r.pending_hash,
      observedHash: r.observed_hash,
      approvedBy: r.approved_by,
      firstSeenAt: r.first_seen_at,
      updatedAt: r.updated_at,
      findings: findingsOf(r).items,
    };
  };

  router.get("/tools", async (_req: AuthenticatedRequest, res: Response) => {
    try {
      res.json({ policy: ctx.config.load().mcpSecurity, effectiveMode: ctx.policyMode.global().mode, tools: (await listPins(ctx.db)).map(summary) });
    } catch (err) {
      sendInternalError(res, "Tool pins error", err, "Could not load the MCP tools.");
    }
  });

  router.get("/tools/diff", async (req: AuthenticatedRequest, res: Response) => {
    const { serverId, toolName } = req.query;
    if (typeof serverId !== "string" || typeof toolName !== "string") {
      sendError(res, 400, "Bad Request", "serverId and toolName are required.");
      return;
    }
    try {
      const row = await getPin(ctx.db, serverId, toolName);
      if (!row) {
        sendError(res, 404, "Not Found", "No such tool is recorded for that server.");
        return;
      }
      res.json({
        ...summary(row),
        changes: diffPin(row),
        // A tool nobody trusted yet has nothing to compare with: its whole definition is new.
        definition: diffJson({}, JSON.parse(row.pending_descriptor ?? row.raw_descriptor)),
      });
    } catch (err) {
      sendInternalError(res, "Tool diff error", err, "Could not compare the tool definitions.");
    }
  });

  router.post("/tools/approve", async (req: AuthenticatedRequest, res: Response) => {
    if (req.user?.role !== "admin") {
      sendError(res, 403, "Forbidden", "Only administrators can approve MCP tools.");
      return;
    }
    const { serverId, toolName, hash } = (req.body ?? {}) as Record<string, unknown>;
    if (typeof serverId !== "string" || typeof toolName !== "string" || typeof hash !== "string") {
      sendError(res, 400, "Bad Request", "serverId, toolName and hash are required.");
      return;
    }
    try {
      const actor = actorOf(req);
      const out = await approvePin(ctx, serverId, toolName, hash, actor, approverLabel(actor));
      if (!out.ok) {
        sendError(res, out.status, out.status === 404 ? "Not Found" : "Conflict", out.message);
        return;
      }
      res.json({ success: true, tool: summary(out.row) });
    } catch (err) {
      sendInternalError(res, "Tool approval error", err, "Could not approve the tool.");
    }
  });
}
