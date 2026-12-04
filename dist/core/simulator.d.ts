import type { GatewayContext } from "./context";
import type { Rules } from "./types";
/**
 * Policy Time-Machine: replays the last N recorded requests through a ruleset (the current one,
 * or a candidate you have not saved yet) and reports, request by request, what would have
 * happened differently.
 *
 * Every audit row written by the rule pipeline (v2+) carries a redacted request snapshot (body,
 * query, headers, caller). The replay applies, in the gateway's own order and on the recorded
 * timestamps:
 *
 *   rule lookup (default deny) -> per-rule / global rate limit (60 s sliding window per caller)
 *   -> payload policies -> shadow modes -> duplicate protection -> spending budget
 *
 * Budgets and duplicate protection are replayed with an in-memory ledger that starts empty at the
 * oldest replayed request, so they only "see" the requests in the replay window. Operating modes
 * (lockdown, approval-only, business hours) are not replayed: they describe the shop, not the
 * rules. Fields the redactor masked (emails, phones, secrets) are compared in their masked form.
 */
export type SimOutcome = "ALLOW" | "BLOCK" | "REQUIRE_APPROVAL" | "RATE_LIMITED";
export interface SimulationRow {
    logId: number;
    timestamp: string;
    method: string;
    path: string;
    historical: SimOutcome;
    simulated: SimOutcome;
    /** Why the replay decided what it did ("tier:huge", "default-deny", "budget", ...). */
    reason: string;
    /** What a SHADOW_* rule would have done, when the simulated outcome came from one. */
    shadow: "BLOCK" | "APPROVAL" | null;
    amount: number | null;
    caller: string;
}
export interface SimulationReport {
    workspaceId: number | null;
    /** Rows in the window that had a snapshot and were replayed. */
    evaluated: number;
    /** Rows replayed whose body was needed but not recorded (too large / rate-limited before parsing). */
    unevaluable: number;
    /** Rows in the window without a snapshot (written before v2, or refusals that never reached the rules). */
    skippedNoSnapshot: number;
    historical: Record<SimOutcome, number>;
    simulated: Record<SimOutcome, number>;
    changed: number;
    transitions: Array<{
        from: SimOutcome;
        to: SimOutcome;
        count: number;
    }>;
    /** Requests that went through (or waited) but would now be blocked. */
    wouldBlock: number;
    /** Requests that ran without a human but would now wait for approval. */
    wouldHold: number;
    /** Requests that went through but would now be rate-limited. */
    wouldRateLimit: number;
    /** Requests that were refused or held but would now run without a human. */
    wouldAllow: number;
    /** SHADOW_* verdicts among the simulated ALLOWs. */
    shadow: {
        wouldBlock: number;
        wouldHold: number;
    };
    moneyNewlyBlocked: number;
    /** Changed rows (newest first), at most `maxRows`. */
    rows: SimulationRow[];
    from: string | null;
    to: string | null;
    usedCandidateRules: boolean;
}
export declare function simulateHistory(ctx: GatewayContext, opts: {
    workspaceId: number | null;
    limit: number;
    rules?: Rules;
    maxRows?: number;
}): Promise<SimulationReport>;
