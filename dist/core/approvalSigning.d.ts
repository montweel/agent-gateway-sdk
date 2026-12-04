/**
 * HMAC-SHA256 signed one-click approval links.
 *
 * The MAC covers: version, action id, decision, expiry, and the action's queued-at
 * timestamp (looked up server-side, never in the URL). Binding the timestamp means a
 * link can only ever act on the exact row it was issued for, even if ids are reused.
 * Links are effectively single-use: once an action is decided it is no longer PENDING.
 */
export type CallbackDecision = "APPROVE" | "REJECT";
export interface SignedLinkFields {
    id: number;
    decision: CallbackDecision;
    /** Expiry, unix ms. */
    exp: number;
    /** pending_actions.timestamp of the action. */
    queuedAt: string;
}
export declare function signApprovalLink(secret: string, fields: SignedLinkFields): string;
export type VerifyResult = {
    ok: true;
} | {
    ok: false;
    reason: "malformed" | "expired" | "bad_signature";
};
export declare function verifyApprovalLink(secret: string, fields: SignedLinkFields, signature: string, now?: number): VerifyResult;
export declare function parseCallbackDecision(value: unknown): CallbackDecision | null;
/**
 * "EDIT" (letter E) opens the in-chat Edit & Approve flow. It never decides anything by itself: the
 * edited payload goes through ApprovalService.decide like a dashboard edit. Its MAC differs from the
 * APPROVE one, so an edit token can never be replayed as a plain approval (or the other way round).
 */
export type ButtonDecision = CallbackDecision | "EDIT";
export declare function signButtonToken(secret: string, id: number, decision: ButtonDecision, queuedAt: string): string;
/** Parses a token without trusting it. Verify with verifyButtonToken once the row's queuedAt is known. */
export declare function parseButtonToken(token: unknown): {
    id: number;
    decision: ButtonDecision;
    mac: string;
} | null;
export declare function verifyButtonToken(secret: string, parsed: {
    id: number;
    decision: ButtonDecision;
    mac: string;
}, queuedAt: string): boolean;
/** Full confirmation URL, e.g. https://gw.example.com/_mont/approvals/12/confirm?d=APPROVE&exp=...&sig=... */
export declare function buildApprovalLink(publicBaseUrl: string, secret: string, fields: SignedLinkFields): string;
