import type { GatewayContext } from "./context";
/**
 * Approval state machine, shared by the dashboard API and the signed phone links.
 *
 *   PENDING --approve--> EXECUTING --ok--> APPROVED --revoke--> APPROVED (+revoked_at, caller blocked)
 *                              \--error--> FAILED --retry--> EXECUTING
 *   PENDING|FAILED --reject--> REJECTED
 *   PENDING|FAILED --24h----> EXPIRED
 *
 * EXECUTING is claimed with a conditional UPDATE, so two deciders (two admins, or an
 * admin and a phone link) can never replay the same action twice.
 *
 * v2.0 "Edit & Approve": an approver may change the body / query (HTTP) or the arguments (MCP)
 * before releasing a request. The edit is merged into the ORIGINAL request (payloadPatch.ts),
 * re-checked against the rule, recorded (redacted original + redacted modified) in the audit log,
 * and forwarded with a freshly computed Content-Length.
 *
 * In-flight redaction runs once more at release: an approver can type a secret into an edit, and a
 * request may have been held before redaction was switched on.
 */
/** Characters of a reply that are masked to make its 500-character preview. */
export declare const PREVIEW_INPUT_CHARS: number;
export type Decision = "APPROVE" | "REJECT" | "RETRY";
export interface ServiceResult {
    status: number;
    body: Record<string, unknown>;
}
export interface RevokeOptions {
    blockAgentKey: boolean;
    blockIp: boolean;
    fireRollback: boolean;
    reason: string | null;
}
/** Approver edits (APPROVE only). `body` = JSON body (HTTP) or tool arguments (MCP). */
export interface ApprovalEdits {
    body?: unknown;
    query?: unknown;
}
export interface ApprovalService {
    expireStale(): Promise<void>;
    decide(id: number, decision: Decision, actorName: string, edits?: ApprovalEdits): Promise<ServiceResult>;
    /** Dry run of decide(id, "APPROVE", _, edits): null = it would go ahead now, else the refusal. Never writes. */
    previewEdit(id: number, edits: ApprovalEdits): Promise<ServiceResult | null>;
    revoke(id: number, options: RevokeOptions, actorName: string): Promise<ServiceResult>;
}
/**
 * Who decided, as recorded in agent_logs.approved_by and shown to auditors. `actor` is the raw
 * decider id used everywhere else (decided_by, API responses): the dashboard account, "sso:<user>",
 * "cli:<os user>", "telegram:@user", "slack:<user>", "mobile-link" (signed link) or "auto:caller-blocked-by:<actor>".
 */
export declare function approverLabel(actor: string): string;
/** 403 for an Edit & Approve attempt without Pro / Agency / Trial. The pending approval is left untouched. */
export declare const editRequiresPro: () => ServiceResult;
export declare function createApprovalService(ctx: GatewayContext): ApprovalService;
