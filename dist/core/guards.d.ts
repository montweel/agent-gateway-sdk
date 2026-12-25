import type { GatewayContext } from "./context";
import type { BudgetSpec, DedupeSpec, Rule } from "./types";
export { validateBudget, validateDedupe } from "./policy";
import type { PolicyDecision } from "./policy";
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
export declare function extractAmount(body: unknown): number | null;
export interface GuardSession {
    decision: PolicyDecision;
    /** Human-readable reason when a guard changed the decision. */
    reason: string | null;
    /** Records the request in the ledger. Call before forwarding / right after queueing. */
    commit(actionId: number | null): Promise<void>;
    /** Always call (finally). Releases the per-rule lock. */
    release(): void;
}
/** What a guard needs to know about one request: the rule's limits and the few values they look at. */
export interface GuardInput {
    ruleKey: string;
    decision: PolicyDecision;
    budget: BudgetSpec | null;
    dedupe: DedupeSpec | null;
    /** SHA-256 over the dedupe fields; null when they cannot identify the action. */
    fingerprint: string | null;
    /** The budget field's value; null when it is missing or not a usable number. */
    amount: number | null;
    callerId: string;
    dryRun: boolean;
}
export interface BudgetUsage {
    ruleKey: string;
    workspaceId: number;
    workspaceSlug: string;
    field: string;
    max: number;
    windowMinutes: number;
    per: "global" | "caller";
    onExceed: string;
    /** Global: total spent in the window. Per caller: the highest single caller's spend. */
    spent: number;
    remaining: number;
}
export interface Guards {
    /**
     * `ruleKey` is the workspace-scoped key (scopedRuleKey), so clients never share a budget or ledger.
     * `dryRun` (monitor mode) only changes the wording of the budget alert.
     */
    evaluate(ruleKey: string | null, rule: Rule | null, decision: PolicyDecision, body: unknown, callerId: string, dryRun?: boolean): Promise<GuardSession>;
    /** evaluate() for values already taken from the body (cluster workers send only those to the primary). */
    open(input: GuardInput): Promise<GuardSession>;
    /** Spend from a human-approved request counts toward the budget too. */
    recordApproved(ruleKey: string, rule: Rule, body: unknown, actionId: number, callerId: string): Promise<void>;
    /** Budgets of one workspace, or of every workspace when omitted. */
    usage(workspaceId?: number | null): Promise<BudgetUsage[]>;
    /**
     * Read-only budget check (no lock, no ledger write): why `body` would push the rule's budget past
     * its max, or null when it fits (or the rule has no budget). Fails closed on a missing amount.
     */
    budgetExceededBy(ruleKey: string, rule: Rule, body: unknown, callerId: string): Promise<string | null>;
}
/** Identity used for per-caller budgets: the agent key when there is one, else the IP bucket. */
export declare function callerIdOf(caller: {
    agentKeyId: number | null;
    ip: string;
}): string;
/** Null when no guard applies: the decision stands and nothing needs to be locked or recorded. */
export declare function guardInput(ruleKey: string | null, rule: Rule | null, decision: PolicyDecision, body: unknown, callerId: string, dryRun: boolean): GuardInput | null;
export declare const unguarded: (decision: PolicyDecision) => GuardSession;
export declare function createGuards(ctx: GatewayContext): Guards;
