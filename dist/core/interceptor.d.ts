import type { Request, RequestHandler } from "express";
import type { GatewayContext } from "./context";
import type { Audit } from "./pendingQueue";
export { cleanAgentReason } from "./justification";
/** What an agent is told when it is refused. Thresholds stay private; the kind of refusal does not. */
export declare function blockMessage(matched: string, path: string, reason: string | null): string;
/** Splits a raw credential into an agent key (agk_) and a workspace key (mws_). */
export declare function splitCredentials(req: Request): {
    agentKey: string | null;
    workspaceKey: string | null;
};
/**
 * Builds the interceptor that guards every /api/* request.
 *
 * Order, cheapest and least trusting first:
 *   1. loop guard            (x-gateway-hops)
 *   2. workspace             (path prefix / x-mont-workspace / mws_ key; license entitlement)
 *   3. rate limit            (before any body is read or parsed)
 *   4. agent API key         (401 when required and missing/invalid)
 *   5. kill-switch           (403 for blocked agent keys / IPs)
 *   6. JSON body parsing     (1 MB cap)
 *   7. rule + payload policy (default deny) -> shadow / operating mode / budgets & dedupe
 *                            -> block / in-flight redaction (optional) / queue for approval / allow
 *   8. response guard, then in-flight redaction of the response (both optional)
 *
 * MONITOR MODE (policyMode.ts) changes the outcome of steps 3 and 7 only: what they would refuse or
 * hold is forwarded and audited as WOULD_BLOCK / WOULD_REQUIRE_APPROVAL. Lockdown, approval-only
 * mode, steps 1, 2, 4, 5, 6, the response guard and the contract below apply unchanged. In-flight
 * redaction only logs what it would do.
 *
 * FAIL-CLOSED CONTRACT. A request is forwarded (next() or the upstream proxy) only after
 * every step above succeeded AND its ALLOWED audit row is durably written. Any thrown
 * error, rejected promise, SQLite error, SQLite lock wait longer than ctx.dbTimeoutMs,
 * policy evaluation error or client disconnect ends the request with 4xx/503 (or a
 * destroyed socket) and nothing is forwarded. There is no code path that calls next()
 * from an error handler.
 */
export declare function createInterceptor(ctx: GatewayContext): RequestHandler;
export type { Audit };
