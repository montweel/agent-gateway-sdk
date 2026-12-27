"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.createMcpGuard = createMcpGuard;
const constants_1 = require("./constants");
const policy_1 = require("./policy");
const rateLimit_1 = require("./rateLimit");
const pendingQueue_1 = require("./pendingQueue");
const utils_1 = require("./utils");
const operatingMode_1 = require("./operatingMode");
const policyMode_1 = require("./policyMode");
const guards_1 = require("./guards");
const workspaces_1 = require("./workspaces");
const crypto_1 = require("./crypto");
const responseGuard_1 = require("./responseGuard");
const wireDlp_1 = require("./wireDlp");
const httpRedaction_1 = require("./httpRedaction");
// Letters, digits, "_", "-", "." (no "..", no "/"), 1-128 chars: what MCP servers use in practice.
const TOOL_NAME = /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$/;
function createMcpGuard(ctx) {
    const audit = (0, pendingQueue_1.createAudit)(ctx);
    const timed = (p, label) => (0, utils_1.withTimeout)(p, ctx.dbTimeoutMs, label);
    async function check(req) {
        const path = `${constants_1.MCP_TOOL_PATH_PREFIX}${req.toolName}`;
        let caller = null;
        // The tool definition active now, read from SQLite once per call: an approval or a new list in
        // another process counts immediately. Lazy, so a flood of rate-limited calls does not read it.
        let pinRead = null;
        const pinNow = () => (pinRead ?? (pinRead = ctx.toolPins.forCall(req.serverId ?? null, req.toolName)));
        /** Refusals that do not depend on the pin still record it; they stand even if it cannot be read. */
        const refuse = async (e) => audit.logRefusal({ ...e, toolSchemaHash: await pinNow().then((p) => p.hash, () => null) });
        try {
            await ctx.ready;
            if (typeof req.toolName !== "string" || !TOOL_NAME.test(req.toolName) || req.toolName.includes("..")) {
                await audit.logRefusal({ method: constants_1.MCP_RULE_METHOD, path: `${constants_1.MCP_TOOL_PATH_PREFIX}(invalid)`, status: "BLOCKED", caller: null, userAgent: req.caller.userAgent, detail: "invalid MCP tool name" });
                return { decision: "BLOCK", reason: "Invalid tool name." };
            }
            const args = req.arguments === undefined ? {} : req.arguments;
            if (typeof args !== "object" || args === null || Array.isArray(args)) {
                await refuse({ method: constants_1.MCP_RULE_METHOD, path, status: "BLOCKED", caller: null, userAgent: req.caller.userAgent, detail: "params.arguments is not an object" });
                return { decision: "BLOCK", reason: "params.arguments must be an object." };
            }
            const config = ctx.config.load();
            caller = { ip: (0, rateLimit_1.bucketIp)(req.caller.ip), userAgent: req.caller.userAgent, agentKeyName: null, agentKeyId: null, agentKeyPrefix: null };
            // Workspace: the proxy's selector (header / mount / option) and/or the caller's mws_ key.
            const rawCredential = req.caller.agentKey ?? null;
            const workspaceKey = rawCredential && rawCredential.startsWith(constants_1.WORKSPACE_KEY_PREFIX) ? rawCredential : null;
            const rawKey = workspaceKey ? null : rawCredential;
            const resolved = (0, workspaces_1.resolveWorkspace)(ctx.workspaces, { pathSlug: null, headerSlug: req.workspace ?? null, key: workspaceKey });
            if (!resolved.ok) {
                await refuse({ method: constants_1.MCP_RULE_METHOD, path, status: "BLOCKED", caller, userAgent: caller.userAgent, detail: `mcp ${resolved.reason}` });
                return { decision: "BLOCK", reason: resolved.message };
            }
            const workspace = resolved.workspace;
            const wsId = workspace.id;
            if (!ctx.workspaces.isEntitled(wsId, ctx.license.current().maxWorkspaces)) {
                await refuse({ method: constants_1.MCP_RULE_METHOD, path, status: "BLOCKED", caller, userAgent: caller.userAgent, detail: "mcp workspace over the license limit", workspaceId: wsId });
                return { decision: "BLOCK", reason: `Workspace "${workspace.slug}" is beyond this installation's Mont license.` };
            }
            const entry = ctx.workspaces.lookupEntry(wsId, constants_1.MCP_RULE_METHOD, path);
            // Rate limit (per caller, per rule when the rule sets one).
            const custom = typeof entry?.rule.rateLimit === "number" && entry.rule.rateLimit > 0 ? entry.rule.rateLimit : null;
            const counted = custom
                ? ctx.shared.checkRateLimit(req.caller.ip, custom, (0, workspaces_1.scopedRuleKey)(wsId, entry.key))
                : ctx.shared.checkRateLimit(req.caller.ip, config.rateLimitPerMinute);
            const rate = counted instanceof Promise ? await timed(counted, "rate limit") : counted;
            const monitored = ctx.policyMode.forRule(entry?.rule) === "monitor";
            const floor = () => (monitored ? (0, operatingMode_1.emergencyFloor)(ctx, constants_1.MCP_RULE_METHOD, "mcp", workspace) : null);
            const limited = (who) => {
                if (rate.firstLimited) {
                    void refuse({
                        method: constants_1.MCP_RULE_METHOD,
                        path,
                        status: "RATE_LIMITED",
                        caller: who,
                        userAgent: who.userAgent,
                        detail: "mcp tools/call",
                        workspaceId: wsId,
                        snapshot: (0, pendingQueue_1.buildSnapshot)(ctx, { kind: "mcp", body: args, query: {}, headers: {}, callerId: (0, guards_1.callerIdOf)(who) }),
                    });
                }
                return { decision: "RATE_LIMITED", retryAfterSec: rate.retryAfterSec, reason: `Rate limit of ${custom ?? config.rateLimitPerMinute} calls per minute exceeded.` };
            };
            // Monitor mode goes on (unless the emergency switch is on) and logs WOULD_BLOCK below; an
            // enforced check that refuses the caller anyway still answers "rate limited".
            if (rate.limited && (!monitored || floor()))
                return limited(caller);
            // Agent key (a workspace's own mws_ key also authenticates the caller for that workspace).
            if (rawKey || (config.requireAgentApiKey && !resolved.authenticatedByKey)) {
                const info = rawKey ? await timed(ctx.agentKeys.verify(rawKey), "agent key lookup") : null;
                if (info && rawKey) {
                    caller.agentKeyName = info.name;
                    caller.agentKeyId = info.id;
                    caller.agentKeyPrefix = rawKey.slice(0, constants_1.AGENT_KEY_PREFIX.length + 4);
                }
                else if (config.requireAgentApiKey && !resolved.authenticatedByKey) {
                    if (rate.limited)
                        return limited(caller);
                    await refuse({ method: constants_1.MCP_RULE_METHOD, path, status: "BLOCKED", caller, userAgent: caller.userAgent, detail: "missing or invalid agent key", workspaceId: wsId });
                    return { decision: "BLOCK", reason: "A valid agent API key is required." };
                }
            }
            if (resolved.authenticatedByKey && caller.agentKeyName === null)
                caller.agentKeyName = `workspace:${workspace.slug}`;
            // Kill-switch.
            const blocked = ctx.blocklist.match({ ip: req.caller.ip, agentKeyId: caller.agentKeyId });
            if (blocked) {
                if (rate.limited)
                    return limited(caller);
                await refuse({ method: constants_1.MCP_RULE_METHOD, path, status: "BLOCKED", caller, userAgent: caller.userAgent, detail: `caller blocked (${blocked.kind})`, workspaceId: wsId });
                return { decision: "BLOCK", reason: "This caller has been blocked by a gateway administrator." };
            }
            // Rules + payload policies on params.arguments (default deny).
            const rule = entry?.rule ?? { mode: "BLOCK", description: "" };
            const rawVerdict = entry ? (0, policy_1.evaluateRule)(rule, { body: args, query: {}, headers: {} }) : { mode: "BLOCK", matched: "default-deny" };
            const { decision: ruleVerdict, shadow } = (0, policy_1.splitShadow)(rawVerdict);
            const byRules = rate.limited
                ? { mode: "BLOCK", matched: `rate-limit: over ${custom ?? config.rateLimitPerMinute} calls per minute` } // monitor mode only
                : (0, operatingMode_1.applyOperatingMode)(ctx, ruleVerdict, constants_1.MCP_RULE_METHOD, "mcp", workspace);
            // A quarantined tool is blocked whatever its rule says. Lockdown keeps its own reason.
            const pin = await pinNow();
            const moded = pin.block && byRules.matched !== "lockdown" ? { mode: "BLOCK", matched: `tool-quarantine (${pin.block.kind})` } : byRules;
            const callerId = (0, guards_1.callerIdOf)(caller);
            const guard = await ctx.guards.evaluate(entry ? (0, workspaces_1.scopedRuleKey)(wsId, entry.key) : null, entry?.rule ?? null, moded, args, callerId, monitored);
            const amount = (0, guards_1.extractAmount)(args);
            const snapshot = () => (0, pendingQueue_1.buildSnapshot)(ctx, { kind: "mcp", body: args, query: {}, headers: {}, callerId });
            try {
                const outcome = (0, policyMode_1.applyMonitor)(monitored, guard.decision, floor()); // read last: a lockdown set while we waited counts
                const { decision: verdict, would } = outcome;
                const quarantined = verdict.matched.startsWith("tool-quarantine");
                const whyReason = outcome.note ?? (quarantined ? pin.block.reason : guard.reason);
                const why = whyReason ? `${verdict.matched}: ${whyReason}` : verdict.matched;
                if (!would && verdict.mode === "BLOCK") {
                    await audit.logRefusal({ method: constants_1.MCP_RULE_METHOD, path, status: "BLOCKED", caller, userAgent: caller.userAgent, detail: `mcp ${why}`, amount, workspaceId: wsId, snapshot: snapshot(), toolSchemaHash: pin.hash });
                    let reason;
                    if (verdict.matched === "default-deny")
                        reason = `Tool "${req.toolName}" is not allowed by gateway rules.`;
                    else if (verdict.matched === "lockdown")
                        reason = "The gateway is in emergency lockdown: no tool calls are being accepted right now.";
                    else if (quarantined)
                        reason = `Tool "${req.toolName}" is quarantined: its definition ${pin.block.kind === "drift" ? "changed after it was approved" : pin.block.kind === "poisoning" ? "contains suspicious text" : "has not been approved yet"}. An administrator must review it.`;
                    else if (verdict.matched === "duplicate")
                        reason = `This "${req.toolName}" call duplicates one already made. ${guard.reason ?? ""}`.trim();
                    else if (verdict.matched === "budget")
                        reason = `The spending budget for "${req.toolName}" has been reached.`;
                    else
                        reason = `Tool "${req.toolName}" was blocked by a gateway policy.`;
                    return { decision: "BLOCK", reason };
                }
                // In-flight redaction: rules, budgets and quarantine decided on the original arguments.
                const dlp = ctx.dlp.forRule(entry?.rule);
                const scan = dlp?.outbound ? (0, wireDlp_1.attempt)(() => dlp.scanner.json(args, "$")) : null;
                const found = dlp && scan ? (0, wireDlp_1.judge)(dlp, "outbound", scan.value?.findings ?? [], scan.problem) : null;
                if (found?.act === "block") {
                    await audit.logRefusal({ method: constants_1.MCP_RULE_METHOD, path, status: "BLOCKED", caller, userAgent: caller.userAgent, detail: `mcp ${found.detail}`, amount, workspaceId: wsId, snapshot: snapshot(), toolSchemaHash: pin.hash, redaction: found.record });
                    return {
                        decision: "BLOCK",
                        reason: found.findings.length > 0
                            ? `The arguments contain sensitive data (${(0, wireDlp_1.describeWireFindings)(found.findings)}). Remove it and call the tool again.`
                            : "The arguments could not be scanned for sensitive data.",
                    };
                }
                const redactedArguments = found?.act === "redact" && scan?.value?.changed ? scan.value.value : undefined;
                if (!would && verdict.mode === "REQUIRE_APPROVAL") {
                    const queued = await (0, pendingQueue_1.queuePending)(ctx, audit, {
                        kind: "mcp",
                        method: constants_1.MCP_RULE_METHOD,
                        originalPath: path,
                        cleanPath: path,
                        originalBody: JSON.stringify(redactedArguments ?? args),
                        query: {},
                        headers: { "user-agent": req.caller.userAgent },
                        caller,
                        agentReason: req.agentReason ?? null,
                        matched: why,
                        amount,
                        workspace,
                        policyMode: monitored ? "monitor" : null,
                        snapshot: snapshot(),
                        mcpServerId: req.serverId ?? null,
                        toolSchemaHash: pin.hash,
                        redaction: found?.record,
                        redactionDetail: found?.detail,
                    });
                    if (!queued.ok)
                        return { decision: "BLOCK", reason: queued.message };
                    try {
                        await guard.commit(queued.id);
                    }
                    catch (err) {
                        await (0, pendingQueue_1.discardPending)(ctx, queued.id, "Discarded: the duplicate-protection record could not be written.").catch(() => undefined);
                        throw err;
                    }
                    return { decision: "PENDING", actionId: queued.id, expiresAt: queued.expiresAt, workspaceId: wsId, toolSchemaHash: pin.hash, monitored, ...(redactedArguments ? { redactedArguments } : {}) };
                }
                await guard.commit(null);
                const note = found?.detail ? `; ${found.detail}` : "";
                await audit.logStrict({
                    method: constants_1.MCP_RULE_METHOD,
                    path,
                    status: would?.status ?? found?.status ?? "ALLOWED",
                    caller,
                    userAgent: caller.userAgent,
                    redaction: found?.record,
                    detail: would
                        ? `mcp ${entry ? (0, utils_1.ruleDetail)(why, entry.key) : why}`
                        : pin.shadow
                            ? `mcp shadow: would have blocked (tool-poisoning): ${pin.shadow.reason}${note}`
                            : shadow
                                ? `mcp shadow: would have ${shadow === "BLOCK" ? "blocked" : "held for approval"} (${ruleVerdict.matched})${note}`
                                : verdict.matched === "rule"
                                    ? `mcp${note}`
                                    : `mcp ${verdict.matched}${note}`,
                    amount,
                    workspaceId: wsId,
                    shadow: would?.shadow ?? (pin.shadow || found?.status === "WOULD_BLOCK" ? "BLOCK" : shadow),
                    policyMode: monitored ? "monitor" : null,
                    snapshot: snapshot(),
                    toolSchemaHash: pin.hash,
                });
                // In monitor mode an unlisted tool gets here with no matching rule.
                return { decision: "ALLOW", ruleKey: entry?.key ?? `${constants_1.MCP_RULE_METHOD} ${path}`, workspaceId: wsId, toolSchemaHash: pin.hash, ...(redactedArguments ? { redactedArguments } : {}) };
            }
            finally {
                guard.release();
            }
        }
        catch (err) {
            console.error("[agent-gateway] FAIL-CLOSED (mcp tools/call):", err);
            return { decision: "BLOCK", reason: "The gateway could not safely evaluate this tool call, so it was refused." };
        }
    }
    function awaitDecision(actionId, opts, execute) {
        return new Promise((resolve) => {
            let settled = false;
            let decided = false;
            let poll;
            let timer;
            const finish = (r) => {
                if (settled)
                    return;
                settled = true;
                if (timer)
                    clearTimeout(timer);
                if (poll)
                    clearInterval(poll);
                ctx.mcpWaiters.delete(actionId);
                opts.signal?.removeEventListener("abort", onAbort);
                resolve(r);
            };
            /** Runs the call (with the approver's edited arguments, if any) once a decision to APPROVE is final. */
            const run = async (override) => {
                try {
                    // approvals.ts checked the pin when the human decided, but that may have been another process
                    // a moment ago. This is the last look before the call leaves.
                    if (opts.tool && !opts.tool.monitored) {
                        const pin = await ctx.toolPins.forCall(opts.tool.serverId, opts.tool.toolName);
                        if (pin.block || (opts.tool.toolSchemaHash !== null && pin.hash !== opts.tool.toolSchemaHash)) {
                            throw new Error("the tool's definition changed while the call was waiting, so it was not executed");
                        }
                    }
                    const out = await execute(override);
                    finish(out.ok ? { status: "APPROVED", value: out.value } : { status: "FAILED", value: out.value, error: out.preview });
                    return { ok: out.ok, preview: out.preview };
                }
                catch (err) {
                    const message = err instanceof Error ? err.message : String(err);
                    finish({ status: "FAILED", error: message });
                    return { ok: false, preview: `Tool call failed: ${message}` };
                }
            };
            /** Approved by another process: it marked the row EXECUTING; we run the call and record it. */
            const runForRemoteApproval = async () => {
                decided = true;
                // The approver may have edited the arguments: they travel encrypted on the row.
                let override;
                try {
                    const row = await ctx.db.get("SELECT patch_encrypted FROM pending_actions WHERE id = ?", [actionId]);
                    if (row?.patch_encrypted) {
                        const parsed = JSON.parse((0, crypto_1.decryptPayload)(row.patch_encrypted, ctx.config.replayEncryptionKey()));
                        override = { arguments: parsed.arguments };
                    }
                }
                catch (err) {
                    // Fail closed: never run the unedited call when the approver asked for an edited one.
                    console.error("Could not read the approver's edits for an MCP tool call:", err);
                    const message = "The approver's edits could not be read, so the tool call was not executed.";
                    finish({ status: "FAILED", error: message });
                    await ctx.db
                        .run("UPDATE pending_actions SET status = 'FAILED', response_preview = ?, encrypted_payload = NULL, patch_encrypted = NULL WHERE id = ? AND status = 'EXECUTING'", [
                        message,
                        actionId,
                    ])
                        .catch(() => undefined);
                    return;
                }
                const out = await run(override);
                const preview = ctx.redactor.text(out.preview).slice(0, 500);
                await ctx.db
                    .run("UPDATE pending_actions SET status = ?, response_preview = ?, encrypted_payload = NULL, patch_encrypted = NULL WHERE id = ? AND status = 'EXECUTING'", [
                    out.ok ? "APPROVED" : "FAILED",
                    preview,
                    actionId,
                ])
                    .catch((err) => console.error("Could not record the MCP tool call outcome:", err));
            };
            const handleStatus = async (status) => {
                if (settled || decided)
                    return true;
                if (status === "EXECUTING") {
                    await runForRemoteApproval();
                    return true;
                }
                if (status === "REJECTED") {
                    decided = true;
                    finish({ status: "REJECTED", reason: "Rejected by an approver." });
                    return true;
                }
                if (status === "EXPIRED" || status === undefined) {
                    decided = true;
                    finish({ status: "EXPIRED", reason: "The approval request expired." });
                    return true;
                }
                return false;
            };
            const expire = async (reason) => {
                if (settled || decided)
                    return;
                ctx.mcpWaiters.delete(actionId);
                try {
                    const r = await ctx.db.run("UPDATE pending_actions SET status = 'EXPIRED', encrypted_payload = NULL, response_preview = ? WHERE id = ? AND status = 'PENDING'", [`Expired: ${reason}. The tool call was never executed.`, actionId]);
                    if (r.changes === 0) {
                        // Someone decided at the same moment: honour that decision instead.
                        const row = await ctx.db.get("SELECT status FROM pending_actions WHERE id = ?", [actionId]);
                        if (await handleStatus(row?.status))
                            return;
                    }
                }
                catch (err) {
                    console.error("Could not expire a held MCP tool call:", err);
                }
                decided = true;
                finish({ status: "EXPIRED", reason });
            };
            const onAbort = () => void expire("the agent disconnected while waiting for approval");
            if (opts.signal?.aborted) {
                void (0, pendingQueue_1.discardPending)(ctx, actionId, "Expired: the agent disconnected before approval. The tool call was never executed.").catch(() => undefined);
                finish({ status: "EXPIRED", reason: "the agent disconnected" });
                return;
            }
            opts.signal?.addEventListener("abort", onAbort, { once: true });
            timer = setTimeout(() => void expire(`no decision within ${Math.round(opts.timeoutMs / 1000)} s`), opts.timeoutMs);
            timer.unref();
            // Decisions taken by another process (or by direct DB updates such as revoke) arrive via SQLite.
            let polling = false;
            const look = () => {
                if (polling || settled || decided)
                    return;
                polling = true;
                ctx.db
                    .get("SELECT status FROM pending_actions WHERE id = ?", [actionId])
                    .then((row) => handleStatus(row?.status))
                    .catch(() => undefined)
                    .finally(() => {
                    polling = false;
                });
            };
            poll = setInterval(look, 750);
            poll.unref();
            // Same-process decisions take the fast path and get the result back synchronously.
            let reserved = false;
            ctx.mcpWaiters.set(actionId, {
                reserve() {
                    if (settled || decided)
                        return false;
                    reserved = true;
                    decided = true; // the DB poll and the timeout now leave this call alone
                    return true;
                },
                unreserve() {
                    if (reserved && !settled) {
                        reserved = false;
                        decided = false;
                    }
                },
                async onDecision(decision, override) {
                    if (settled || (decided && !reserved))
                        return { ok: false, preview: "The agent was no longer waiting." };
                    reserved = false;
                    decided = true;
                    if (decision === "REJECT") {
                        finish({ status: "REJECTED", reason: "Rejected by an approver." });
                        return { ok: true, preview: "rejected" };
                    }
                    return run(override);
                },
                look,
            });
        });
    }
    async function inspectToolsList(req, result) {
        await ctx.ready;
        const key = req.caller.agentKey ?? null;
        const resolved = (0, workspaces_1.resolveWorkspace)(ctx.workspaces, {
            pathSlug: null,
            headerSlug: req.workspace ?? null,
            key: key?.startsWith(constants_1.WORKSPACE_KEY_PREFIX) ? key : null,
        });
        // An unknown workspace cannot call anything; its list is still pinned, with no rule to relax it.
        const wsId = resolved.ok ? resolved.workspace.id : constants_1.DEFAULT_WORKSPACE_ID;
        const tools = await ctx.toolPins.filterList({
            serverId: req.serverId,
            workspaceId: wsId,
            caller: { ip: (0, rateLimit_1.bucketIp)(req.caller.ip), userAgent: req.caller.userAgent, agentKeyName: null, agentKeyId: null, agentKeyPrefix: null },
            monitored: (name) => ctx.policyMode.forRule(resolved.ok ? ctx.workspaces.lookupEntry(wsId, constants_1.MCP_RULE_METHOD, `${constants_1.MCP_TOOL_PATH_PREFIX}${name}`)?.rule : undefined) === "monitor",
        }, result.tools);
        return { ...result, tools };
    }
    function redactInbound(info, payload) {
        try {
            const wsId = info.workspaceId ?? constants_1.DEFAULT_WORKSPACE_ID;
            const path = `${constants_1.MCP_TOOL_PATH_PREFIX}${info.toolName ?? "(unknown)"}`;
            const rule = info.toolName === null ? undefined : ctx.workspaces.lookupEntry(wsId, constants_1.MCP_RULE_METHOD, path)?.rule;
            const dlp = ctx.dlp.forRule(rule);
            if (!dlp?.inbound)
                return { action: "pass", result: payload, message: null };
            const scan = (0, wireDlp_1.attempt)(() => dlp.scanner.json(payload, "$", { mcp: true }));
            const verdict = (0, wireDlp_1.judge)(dlp, "inbound", scan.value?.findings ?? [], scan.problem);
            if (verdict.act === "pass")
                return { action: "pass", result: payload, message: null };
            void (0, httpRedaction_1.logInbound)(audit, {
                method: constants_1.MCP_RULE_METHOD,
                path,
                caller: { ip: (0, rateLimit_1.bucketIp)(info.callerIp), userAgent: info.userAgent, agentKeyName: null, agentKeyId: null, agentKeyPrefix: null },
                userAgent: info.userAgent,
                workspaceId: wsId,
                policyMode: ctx.policyMode.forRule(rule) === "monitor" ? "monitor" : null,
                toolSchemaHash: info.toolSchemaHash ?? null,
            }, verdict);
            if (verdict.act === "block")
                return { action: "block", result: payload, message: (0, httpRedaction_1.withheldMessage)(verdict) };
            return verdict.act === "redact" && scan.value?.changed ? { action: "modified", result: scan.value.value, message: null } : { action: "pass", result: payload, message: null };
        }
        catch (err) {
            console.error("[agent-gateway] FAIL-CLOSED (mcp redaction):", err instanceof Error ? err.name : "error");
            return { action: "block", result: payload, message: "Response Policy Violation: the tool result could not be inspected, so it was withheld." };
        }
    }
    /** The response guard, then in-flight redaction. */
    function inspectResult(info, result) {
        const first = guardResult(info, result);
        if (first.action === "block")
            return first;
        const second = redactInbound(info, first.result);
        return second.action === "pass" ? first : second;
    }
    function guardResult(info, result) {
        const settings = ctx.settings.peek().responseGuard;
        try {
            const v = (0, responseGuard_1.inspectMcpResult)(result, settings);
            if (v.action === "pass")
                return { action: "pass", result, message: null };
            const summary = (0, responseGuard_1.describeFindings)(v.findings);
            const blocked = v.action === "block";
            void audit.logRefusal({
                method: constants_1.MCP_RULE_METHOD,
                path: `${constants_1.MCP_TOOL_PATH_PREFIX}${info.toolName}`,
                status: blocked ? "RESPONSE_BLOCKED" : "RESPONSE_SCRUBBED",
                caller: { ip: (0, rateLimit_1.bucketIp)(info.callerIp), userAgent: info.userAgent, agentKeyName: null, agentKeyId: null, agentKeyPrefix: null },
                userAgent: info.userAgent,
                detail: `mcp result ${blocked ? "withheld" : "scrubbed"}: ${summary}`,
                workspaceId: info.workspaceId,
                toolSchemaHash: info.toolSchemaHash ?? null,
            });
            return blocked
                ? { action: "block", result, message: `Response Policy Violation: the tool result contained ${summary}, so the Mont gateway withheld it.` }
                : { action: "modified", result: v.result, message: null };
        }
        catch (err) {
            console.error("[agent-gateway] FAIL-CLOSED (mcp response guard):", err);
            return { action: "block", result, message: "Response Policy Violation: the tool result could not be inspected, so it was withheld." };
        }
    }
    return { check, awaitDecision, inspectResult, redactInbound, inspectToolsList, ruleKeyFor: (name) => `${constants_1.MCP_RULE_METHOD} ${constants_1.MCP_TOOL_PATH_PREFIX}${name}` };
}
