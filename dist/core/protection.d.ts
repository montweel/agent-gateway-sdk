import type { GatewayContext } from "./context";
import type { EmergencyState, LogStatus } from "./types";
import type { BudgetUsage } from "./guards";
import type { GlobalPolicyMode } from "./policyMode";
/** What the gateway did for the shop over a time window: the numbers an owner cares about. */
export interface ProtectionSummary {
    windowHours: number;
    since: string;
    /** null = every workspace. */
    workspaceId: number | null;
    counts: Record<LogStatus, number>;
    /** WOULD_* rows that report a finding in a response. Their requests have rows of their own. */
    monitoredResponses: number;
    /** Sum of request amounts that were blocked or rejected (money an agent tried to move and could not). */
    moneyProtected: number;
    /** Sum of request amounts that went through (auto-allowed, approved, or forwarded in monitor mode). */
    moneyExecuted: number;
    /** The part of moneyExecuted that enforced policies would have stopped (WOULD_* rows). */
    moneyMonitored: number;
    /** Gateway-wide mode, plus how many rules in scope set their own. */
    policyMode: GlobalPolicyMode & {
        monitoredRules: number;
        enforcedRules: number;
    };
    pending: number;
    /** Effective mode (the stricter of the global switch and the workspace's own). */
    emergency: EmergencyState;
    /** The global switch, for context when a workspace is selected. */
    globalEmergency: EmergencyState;
    /** SHADOW_* rules and monitor mode: requests that were let through but would have been blocked / held. */
    shadow: {
        wouldBlock: number;
        wouldHold: number;
    };
    budgets: BudgetUsage[];
    topBlocked: Array<{
        method: string;
        path: string;
        count: number;
    }>;
    topCallers: Array<{
        caller: string;
        blocked: number;
    }>;
}
/** SQL filter for one workspace (rows from before v2 have NULL = the default workspace). */
export declare function workspaceFilter(workspaceId: number | null | undefined, column?: string): {
    sql: string;
    params: unknown[];
};
export declare function buildSummary(ctx: GatewayContext, hours: number, workspaceId?: number | null): Promise<ProtectionSummary>;
export declare function modeLabel(mode: EmergencyState["mode"]): string;
/** Plain-text lines for chat messages (digest, /status). */
export declare function summaryLines(s: ProtectionSummary): string[];
