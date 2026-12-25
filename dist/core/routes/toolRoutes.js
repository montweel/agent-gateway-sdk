"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.registerToolRoutes = registerToolRoutes;
const approvals_1 = require("../approvals");
const toolPins_1 = require("../toolPins");
const toolScanner_1 = require("../toolScanner");
const utils_1 = require("../utils");
const scope_1 = require("./scope");
/**
 * MCP tool pins (every plan; shared by all workspaces, because a tool belongs to its server):
 *   GET  /tools                          every known tool with its status, findings and current reason
 *   GET  /tools/diff?serverId=&toolName= pinned vs offered definition, leaf by leaf
 *   POST /tools/approve                  { serverId, toolName, hash }   (admin) trust exactly that definition
 */
function registerToolRoutes(router, ctx) {
    const summary = (r) => {
        const v = (0, toolPins_1.derive)(r, ctx.config.load().mcpSecurity);
        return {
            serverId: r.server_id,
            toolName: r.tool_name,
            displayName: (0, toolScanner_1.visible)(r.tool_name, 200),
            status: r.status,
            reason: (v.block ?? v.shadow)?.reason ?? null,
            pinnedHash: r.schema_hash,
            pendingHash: r.pending_hash,
            observedHash: r.observed_hash,
            approvedBy: r.approved_by,
            firstSeenAt: r.first_seen_at,
            updatedAt: r.updated_at,
            findings: (0, toolPins_1.findingsOf)(r).items,
        };
    };
    router.get("/tools", async (_req, res) => {
        try {
            res.json({ policy: ctx.config.load().mcpSecurity, effectiveMode: ctx.policyMode.global().mode, tools: (await (0, toolPins_1.listPins)(ctx.db)).map(summary) });
        }
        catch (err) {
            (0, utils_1.sendInternalError)(res, "Tool pins error", err, "Could not load the MCP tools.");
        }
    });
    router.get("/tools/diff", async (req, res) => {
        const { serverId, toolName } = req.query;
        if (typeof serverId !== "string" || typeof toolName !== "string") {
            (0, utils_1.sendError)(res, 400, "Bad Request", "serverId and toolName are required.");
            return;
        }
        try {
            const row = await (0, toolPins_1.getPin)(ctx.db, serverId, toolName);
            if (!row) {
                (0, utils_1.sendError)(res, 404, "Not Found", "No such tool is recorded for that server.");
                return;
            }
            res.json({
                ...summary(row),
                changes: (0, toolPins_1.diffPin)(row),
                // A tool nobody trusted yet has nothing to compare with: its whole definition is new.
                definition: (0, toolPins_1.diffJson)({}, JSON.parse(row.pending_descriptor ?? row.raw_descriptor)),
            });
        }
        catch (err) {
            (0, utils_1.sendInternalError)(res, "Tool diff error", err, "Could not compare the tool definitions.");
        }
    });
    router.post("/tools/approve", async (req, res) => {
        if (req.user?.role !== "admin") {
            (0, utils_1.sendError)(res, 403, "Forbidden", "Only administrators can approve MCP tools.");
            return;
        }
        const { serverId, toolName, hash } = (req.body ?? {});
        if (typeof serverId !== "string" || typeof toolName !== "string" || typeof hash !== "string") {
            (0, utils_1.sendError)(res, 400, "Bad Request", "serverId, toolName and hash are required.");
            return;
        }
        try {
            const actor = (0, scope_1.actorOf)(req);
            const out = await (0, toolPins_1.approvePin)(ctx, serverId, toolName, hash, actor, (0, approvals_1.approverLabel)(actor));
            if (!out.ok) {
                (0, utils_1.sendError)(res, out.status, out.status === 404 ? "Not Found" : "Conflict", out.message);
                return;
            }
            res.json({ success: true, tool: summary(out.row) });
        }
        catch (err) {
            (0, utils_1.sendInternalError)(res, "Tool approval error", err, "Could not approve the tool.");
        }
    });
}
