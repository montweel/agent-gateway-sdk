import type { Request, Response } from "express";
import type { GatewayConfig } from "./types";
type FetchResponse = Awaited<ReturnType<typeof fetch>>;
export declare class UpstreamTooLargeError extends Error {
    constructor();
}
/** Raised when the agent's own connection closes before the upstream answered. */
export declare class ClientAbortedError extends Error {
    constructor();
}
export declare function isTimeoutError(err: unknown): boolean;
/** Reads an upstream body, giving up (and cancelling the transfer) once it exceeds `max` bytes. */
export declare function readCapped(upstream: FetchResponse, max?: number): Promise<Buffer>;
export type InspectOutcome = {
    action: "pass";
} | {
    action: "modified";
    body: Buffer;
    headers?: HeaderEdits;
} | {
    action: "block";
    message: string;
    violations: unknown[];
    headers?: HeaderEdits;
};
export type ResponseHeaders = Record<string, string | string[]>;
/** Header values to set; null removes the header. */
export type HeaderEdits = Record<string, string | string[] | null>;
/** Sees a complete response before the agent does, and may replace it or withhold it. */
export type ResponseInspector = (r: {
    status: number;
    headers: ResponseHeaders;
    body: Buffer;
}) => Promise<InspectOutcome>;
export interface ProxyOptions {
    /** Path + query sent upstream. Default: req.originalUrl (workspace path prefixes are already stripped here). */
    forwardUrl?: string;
    /** Response guard and in-flight redaction. The body it gets is decompressed. Withheld = 502 Response Policy Violation. */
    inspectResponse?: ResponseInspector;
    /** Body to send instead of the parsed JSON body (a form or text body, see httpRedaction.ts). */
    body?: Buffer;
    /** Applied to everything this module prints. */
    mask?: (text: string) => string;
}
/**
 * Forwards an ALLOWED request to targetUrl.
 *
 * Fail-closed behaviour:
 *   - Nothing is sent upstream if the client has already disconnected.
 *   - If the client disconnects while the upstream call is in flight, the upstream call is aborted.
 *   - The whole upstream response is read (and size-capped) BEFORE any status or header is
 *     written, so an upstream that dies mid-response becomes a clean 502/504, never a
 *     truncated 200 that an agent could mistake for success. That is also what lets the
 *     response guard inspect it.
 */
export declare function proxyToTarget(req: Request, res: Response, targetUrl: string, config: GatewayConfig, options?: ProxyOptions): Promise<void>;
export {};
