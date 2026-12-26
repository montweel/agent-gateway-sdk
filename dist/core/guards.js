"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.unguarded = exports.validateDedupe = exports.validateBudget = void 0;
exports.extractAmount = extractAmount;
exports.callerIdOf = callerIdOf;
exports.guardInput = guardInput;
exports.createGuards = createGuards;
const crypto_1 = __importDefault(require("crypto"));
var policy_1 = require("./policy");
Object.defineProperty(exports, "validateBudget", { enumerable: true, get: function () { return policy_1.validateBudget; } });
Object.defineProperty(exports, "validateDedupe", { enumerable: true, get: function () { return policy_1.validateDedupe; } });
const policy_2 = require("./policy");
const utils_1 = require("./utils");
const workspaces_1 = require("./workspaces");
/**
 * Stateful guards that look across requests (policies only see one request at a time):
 *
 *   budget  "agents may auto-refund at most $300 per hour" - 20 refunds of $90 each would
 *           pass a per-request "amount <= 100" tier, but not this.
 *   dedupe  "never the same refund twice" - a looping agent re-issuing a refund for the same
 *           orderId is refused (or held) while the first one is allowed, queued or executed.
 *
 * Both are persistent (SQLite guard_ledger, survive restarts) and race-free inside a process:
 * check-and-record for a rule runs under a per-rule lock, so a burst of 50 concurrent requests
 * cannot all see "budget left" before any of them is recorded. Every failure fails closed.
 *
 * Monitor mode (dry run) writes EXACTLY the ledger rows enforce mode would write for the same
 * traffic: callers commit the undoctored decision. So `spend` is the total of requests that fit the
 * budget, and stays a faithful simulation: a request that would have been blocked or held is
 * forwarded but not added (in enforce mode it would not have run, or only once a human approved it).
 * That extra, real spend is not lost: it is the amount on the WOULD_* audit rows, reported as
 * moneyMonitored (protection.ts). Switching to enforce therefore starts from the simulated total.
 */
/** Best-effort money value of a request body, used for audit rows and "money protected" totals. */
function extractAmount(body) {
    if (typeof body !== "object" || body === null || Array.isArray(body))
        return null;
    const b = body;
    for (const k of ["amount", "total", "price", "value", "refund_amount", "refundAmount"]) {
        const v = b[k];
        if (typeof v === "number" && Number.isFinite(v) && v >= 0)
            return v;
    }
    // One level down: { refund: { amount } }, { order: { total } } ...
    for (const v of Object.values(b)) {
        if (typeof v === "object" && v !== null && !Array.isArray(v)) {
            const inner = v;
            for (const k of ["amount", "total"]) {
                const x = inner[k];
                if (typeof x === "number" && Number.isFinite(x) && x >= 0)
                    return x;
            }
        }
    }
    return null;
}
/** Identity used for per-caller budgets: the agent key when there is one, else the IP bucket. */
function callerIdOf(caller) {
    return caller.agentKeyId !== null ? `key:${caller.agentKeyId}` : `ip:${caller.ip}`;
}
function fingerprintOf(ruleKey, spec, body) {
    const values = [];
    for (const f of spec.fields) {
        const r = (0, policy_2.resolveField)({ body, query: {}, headers: {} }, f);
        if (!r.found || (typeof r.value === "object" && r.value !== null))
            return null; // cannot identify the action
        values.push(r.value);
    }
    return crypto_1.default.createHash("sha256").update(`${ruleKey}\n${JSON.stringify(values)}`).digest("hex");
}
/** Null when no guard applies: the decision stands and nothing needs to be locked or recorded. */
function guardInput(ruleKey, rule, decision, body, callerId, dryRun) {
    if (!ruleKey || !rule || (!rule.budget && !rule.dedupe) || decision.mode === "BLOCK")
        return null;
    const amount = rule.budget ? (0, policy_2.resolveField)({ body, query: {}, headers: {} }, rule.budget.field) : null;
    return {
        ruleKey,
        decision,
        budget: rule.budget ?? null,
        dedupe: rule.dedupe ?? null,
        fingerprint: rule.dedupe ? fingerprintOf(ruleKey, rule.dedupe, body) : null,
        amount: amount?.found && typeof amount.value === "number" && Number.isFinite(amount.value) && amount.value >= 0 ? amount.value : null,
        callerId,
        dryRun,
    };
}
const unguarded = (decision) => ({ decision, reason: null, commit: async () => undefined, release: () => undefined });
exports.unguarded = unguarded;
function createGuards(ctx) {
    const locks = new Map();
    const timed = (p, label) => (0, utils_1.withTimeout)(p, ctx.dbTimeoutMs, label);
    /** FIFO lock per key. Resolves with a release function. */
    async function lock(key) {
        const prev = locks.get(key) ?? Promise.resolve();
        let release;
        const mine = new Promise((r) => (release = r));
        const chained = prev.then(() => mine);
        locks.set(key, chained);
        await prev;
        let released = false;
        return () => {
            if (released)
                return;
            released = true;
            release();
            if (locks.get(key) === chained)
                locks.delete(key);
        };
    }
    async function spent(ruleKey, spec, callerId) {
        const since = Date.now() - spec.windowMinutes * 60000;
        const row = await timed(ctx.db.get(`SELECT SUM(amount) AS s FROM guard_ledger WHERE rule_key = ? AND kind = 'spend' AND ts >= ?${callerId ? " AND caller = ?" : ""}`, callerId ? [ruleKey, since, callerId] : [ruleKey, since]), "budget lookup");
        return row?.s ?? 0;
    }
    async function evaluate(ruleKey, rule, decision, body, callerId, dryRun = false) {
        const input = guardInput(ruleKey, rule, decision, body, callerId, dryRun);
        return input ? open(input) : (0, exports.unguarded)(decision);
    }
    async function open({ ruleKey, decision, budget, dedupe, fingerprint, amount, callerId, dryRun }) {
        const release = await lock(ruleKey);
        try {
            let current = decision;
            let reason = null;
            let spendAmount = null;
            // ---- duplicate protection ----
            if (dedupe) {
                if (fingerprint) {
                    const since = Date.now() - dedupe.windowMinutes * 60000;
                    // A duplicate of something allowed, waiting, executing or executed. Rejected / expired
                    // attempts do not count, so a legitimately retried action is not refused forever.
                    const dup = await timed(ctx.db.get(`SELECT g.id FROM guard_ledger g LEFT JOIN pending_actions p ON p.id = g.action_id
               WHERE g.rule_key = ? AND g.kind = 'dedupe' AND g.fingerprint = ? AND g.ts >= ?
                 AND (g.action_id IS NULL OR p.status IN ('PENDING', 'EXECUTING', 'APPROVED', 'FAILED'))
               LIMIT 1`, [ruleKey, fingerprint, since]), "duplicate lookup");
                    if (dup) {
                        current = { mode: dedupe.onDuplicate, matched: "duplicate" };
                        reason = `Duplicate of an action already sent in the last ${dedupe.windowMinutes} minutes (${dedupe.fields.join(", ")}).`;
                    }
                }
            }
            // ---- spending budget (only for what would run without a human) ----
            if (budget && current.mode === "ALLOW") {
                const spec = budget;
                if (amount === null) {
                    // Fail closed: an amount we cannot read cannot be checked against the budget.
                    current = { mode: spec.onExceed, matched: "budget" };
                    reason = `${spec.field} is missing or not a number, so the spending budget cannot be checked.`;
                }
                else {
                    const used = await spent(ruleKey, spec, spec.per === "caller" ? callerId : null);
                    if (used + amount > spec.max) {
                        current = { mode: spec.onExceed, matched: "budget" };
                        reason = `Spending budget reached: ${used} of ${spec.max} used in the last ${spec.windowMinutes} minutes; this request adds ${amount}.`;
                        const wsMatch = /^ws:(\d+)\|(.*)$/.exec(ruleKey);
                        const label = wsMatch ? `${wsMatch[2]} (${ctx.workspaces.get(Number(wsMatch[1]))?.name ?? `workspace ${wsMatch[1]}`})` : ruleKey;
                        ctx.alerts.event("budget", ruleKey, `Spending budget reached on ${label}`, [
                            `Used ${used} of ${spec.max} in the last ${spec.windowMinutes} min${spec.per === "caller" ? ` by ${callerId}` : ""}.`,
                            dryRun
                                ? `MONITOR MODE (dry run): requests over budget are still forwarded; enforced, they would ${spec.onExceed === "BLOCK" ? "be blocked" : "need your approval"}.`
                                : `Requests over budget now ${spec.onExceed === "BLOCK" ? "are blocked" : "need your approval"}.`,
                        ]);
                    }
                    else {
                        spendAmount = amount;
                    }
                }
            }
            const finalDecision = current;
            return {
                decision: finalDecision,
                reason,
                async commit(actionId) {
                    const now = Date.now();
                    if (fingerprint && finalDecision.mode !== "BLOCK") {
                        await timed(ctx.db.run("INSERT INTO guard_ledger (rule_key, kind, caller, fingerprint, amount, action_id, ts) VALUES (?, 'dedupe', ?, ?, NULL, ?, ?)", [
                            ruleKey,
                            callerId,
                            fingerprint,
                            actionId,
                            now,
                        ]), "duplicate record");
                    }
                    if (spendAmount !== null && finalDecision.mode === "ALLOW") {
                        await timed(ctx.db.run("INSERT INTO guard_ledger (rule_key, kind, caller, fingerprint, amount, action_id, ts) VALUES (?, 'spend', ?, NULL, ?, ?, ?)", [
                            ruleKey,
                            callerId,
                            spendAmount,
                            actionId,
                            now,
                        ]), "budget record");
                    }
                },
                release,
            };
        }
        catch (err) {
            release();
            throw err;
        }
    }
    async function recordApproved(ruleKey, rule, body, actionId, callerId) {
        if (!rule.budget)
            return;
        const amount = (0, policy_2.resolveField)({ body, query: {}, headers: {} }, rule.budget.field);
        if (!amount.found || typeof amount.value !== "number" || !Number.isFinite(amount.value) || amount.value < 0)
            return;
        await ctx.db.run("INSERT INTO guard_ledger (rule_key, kind, caller, fingerprint, amount, action_id, ts) VALUES (?, 'spend', ?, NULL, ?, ?, ?)", [
            ruleKey,
            callerId,
            amount.value,
            actionId,
            Date.now(),
        ]);
    }
    async function usage(workspaceId) {
        const workspaces = workspaceId === undefined || workspaceId === null ? ctx.workspaces.list() : [ctx.workspaces.get(workspaceId)].filter((w) => w !== undefined);
        const out = [];
        for (const ws of workspaces) {
            for (const [key, rule] of Object.entries(ctx.workspaces.rules(ws.id))) {
                if (!rule.budget)
                    continue;
                const spec = rule.budget;
                const ledgerKey = (0, workspaces_1.scopedRuleKey)(ws.id, key);
                const since = Date.now() - spec.windowMinutes * 60000;
                let used;
                if (spec.per === "global") {
                    used = await spent(ledgerKey, spec, null);
                }
                else {
                    const row = await ctx.db.get("SELECT MAX(t) AS s FROM (SELECT SUM(amount) AS t FROM guard_ledger WHERE rule_key = ? AND kind = 'spend' AND ts >= ? GROUP BY caller)", [ledgerKey, since]);
                    used = row?.s ?? 0;
                }
                out.push({
                    ruleKey: key,
                    workspaceId: ws.id,
                    workspaceSlug: ws.slug,
                    field: spec.field,
                    max: spec.max,
                    windowMinutes: spec.windowMinutes,
                    per: spec.per,
                    onExceed: spec.onExceed,
                    spent: used,
                    remaining: Math.max(0, spec.max - used),
                });
            }
        }
        return out;
    }
    async function budgetExceededBy(ruleKey, rule, body, callerId) {
        const spec = rule.budget;
        if (!spec)
            return null;
        const amount = (0, policy_2.resolveField)({ body, query: {}, headers: {} }, spec.field);
        if (!amount.found || typeof amount.value !== "number" || !Number.isFinite(amount.value) || amount.value < 0) {
            return `${spec.field} is missing or not a number, so the spending budget cannot be checked.`;
        }
        const used = await spent(ruleKey, spec, spec.per === "caller" ? callerId : null);
        if (used + amount.value <= spec.max)
            return null;
        return `${used} of ${spec.max} already used in the last ${spec.windowMinutes} minutes; this request adds ${amount.value}.`;
    }
    return { evaluate, open, recordApproved, usage, budgetExceededBy };
}
