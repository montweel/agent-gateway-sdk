import type { Response } from "express";
import type { GatewayContext } from "./context";
import type { GatewayConfig } from "./types";
/** Sanitised end-user value: trimmed, control characters removed, secrets masked, capped. */
export declare function cleanEndUser(raw: string | undefined, mask?: (text: string) => string): string | null;
export interface EndUser {
    endUser: string | null;
    /** The identity proxy proved itself with the SSO shared secret. */
    verified: boolean;
}
/** Who the agent acts for, and whether the trusted identity proxy vouched for it. */
export declare function endUserOf(get: (name: string) => string | undefined, cfg: Pick<GatewayConfig, "ssoTrustProxyHeader" | "ssoSharedSecret" | "ssoUserHeader">, mask?: (text: string) => string): EndUser;
export interface CapturedResponse {
    status: number;
    contentType: string | null;
    body: Buffer;
    /** The body was larger than what was buffered. */
    overflow: boolean;
    /** Total bytes seen (including any not buffered). */
    bytes: number;
    /** Why the body was not captured, if it was not (stream, compressed, client gone...). */
    note?: string;
}
/** Redacted, size-capped JSON for agent_logs.response_payload. Never throws. */
export declare function formatResponse(ctx: GatewayContext, c: CapturedResponse): string;
/**
 * Tees everything written to `res` and records it on audit row `logId` when the response ends.
 * Install it BEFORE any other res.write / res.end wrapper (e.g. the response guard), so what is
 * recorded is exactly what the agent received.
 */
export declare function captureResponse(ctx: GatewayContext, res: Response, logId: number): void;
