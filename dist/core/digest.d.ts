import type { GatewayContext } from "./context";
/**
 * Zero-LLM "money saved" digest: one SQLite aggregation over the last 24 hours of agent_logs,
 * turned into a plain-English sentence by a fixed template. Nothing leaves the machine.
 *
 *   total requests   every request an agent sent (ALLOWED, BLOCKED, QUEUED, RATE_LIMITED, WOULD_* rows;
 *                    a human's later APPROVED / REJECTED decision is not a second request)
 *   risky calls      BLOCKED by a rule / policy / budget / kill-switch, RATE_LIMITED, or
 *                    REJECTED by a human
 *   monitored        forwarded in monitor mode although a rule would have stopped them (WOULD_*):
 *                    requests, but never risky calls "blocked" or money "prevented"
 *   money prevented  the amount / price of those risky calls: the amount recorded with the row,
 *                    else body.amount / body.price from its redacted request snapshot
 */
export declare const DIGEST_WINDOW_HOURS = 24;
export interface AuditDigest {
    windowHours: number;
    since: string;
    generatedAt: string;
    /** null = every workspace. */
    workspaceId: number | null;
    totalRequests: number;
    blocked: number;
    rateLimited: number;
    rejected: number;
    /** Forwarded in monitor mode although a rule would have blocked or held them. */
    monitored?: number;
    /** blocked + rateLimited + rejected */
    riskyCalls: number;
    /** Sum of the amount / price of every risky call that carried one. */
    moneyPrevented: number;
    /** How many risky calls carried an amount / price (the rest moved no money we could see). */
    riskyCallsWithAmount: number;
    pendingApprovals: number;
    /** The plain-English, template-based summary. */
    summary: string;
}
export declare function buildDigest(ctx: GatewayContext, workspaceId?: number | null, now?: number): Promise<AuditDigest>;
export declare function formatMoney(n: number): string;
/** The template. Deterministic: same numbers in, same sentence out. */
export declare function digestSentence(d: Omit<AuditDigest, "summary">): string;
