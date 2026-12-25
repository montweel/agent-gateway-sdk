import type { GatewayContext } from "./context";
import type { Workspace } from "./workspaces";
export interface PackFilters {
    from: string | null;
    to: string | null;
    agentName: string | null;
    endUser: string | null;
}
export interface EvidenceLog {
    id: number;
    timestamp: string;
    workspace: string | null;
    agent: string | null;
    callerIp: string | null;
    endUser: string | null;
    endUserVerification: "verified" | "agent-claimed" | null;
    method: string;
    route: string;
    status: string;
    actionId: number | null;
    /** Who approved (APPROVED rows), e.g. "Admin (Dashboard)", "alice@corp.com (SSO)", "Admin (Telegram @bob)". */
    approvedBy: string | null;
    /** Who rejected (REJECTED rows). */
    rejectedBy: string | null;
    /** The raw decider id for decision rows (APPROVED / REJECTED / revocations). */
    decidedBy: string | null;
    detail: string | null;
    amount: number | null;
    shadow: string | null;
    /** "monitor" = decided in monitor mode (dry run): a WOULD_* status was forwarded, not stopped. */
    policyMode: "enforce" | "monitor";
    /** MCP: SHA-256 of the tool definition that was active when the call was decided. */
    toolSchemaHash: string | null;
    /** In-flight redaction: direction, detector names, JSON paths and counts. Never a value. */
    redaction: unknown;
    request: unknown;
    response: unknown;
    approverEdit: {
        original: unknown;
        modified: unknown;
    } | null;
    sealed: boolean;
    prevHash: string | null;
    rowHash: string | null;
}
export interface EvidenceBundle {
    metadata: Record<string, unknown>;
    ledgerVerification: Record<string, unknown>;
    policySnapshot: Record<string, unknown>;
    summary: EvidenceSummary;
    logs: EvidenceLog[];
}
interface Counts {
    total: number;
    allowed: number;
    blocked: number;
    heldForApproval: number;
    approved: number;
    rejected: number;
}
export interface EvidenceSummary extends Counts {
    /** Audit rows in scope, including human decision rows (APPROVED / REJECTED). */
    auditRows: number;
    /** Counted in `allowed`: forwarded in monitor mode although a rule would have blocked or held them. */
    forwardedInMonitorMode: number;
    byStatus: Record<string, number>;
    perAgent: Array<{
        agent: string;
    } & Counts>;
    endUsers: {
        verifiedRows: number;
        agentClaimedRows: number;
        noEndUserRows: number;
        distinctVerified: number;
        distinctAgentClaimed: number;
        top: Array<{
            endUser: string;
            verifiedRows: number;
            agentClaimedRows: number;
        }>;
    };
    approvers: Array<{
        approvedBy: string;
        approvals: number;
    }>;
}
export declare function buildEvidenceBundle(ctx: GatewayContext, scoped: Workspace | null, filters: PackFilters, generatedBy: string): Promise<EvidenceBundle>;
/** The JSON evidence file: the bundle plus its SHA-256 checksum (see the header). */
export declare function bundleToJson(bundle: EvidenceBundle): string;
/** Agent-controlled text must not become links, HTML or table breaks in the auditor's viewer. */
export declare function mdEscape(value: unknown): string;
export declare function bundleToMarkdown(bundle: EvidenceBundle): string;
export {};
