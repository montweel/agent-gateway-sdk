import type { Request, Response } from "express";
import type { GatewayContext } from "./context";
import type { Audit, Caller } from "./pendingQueue";
import type { ResponseInspector } from "./proxy";
import type { PolicyMode } from "./types";
import type { DlpRun, DlpVerdict } from "./wireDlp";
/** A request body express.json did not parse. */
export type RawBody = {
    kind: "none";
} | {
    kind: "text"; /** As received, still compressed if it was. */
    bytes: Buffer;
    text: string;
    encode: (text: string) => Buffer;
}
/** `bytes` is set when the body was read before it turned out that it cannot be scanned. */
 | {
    kind: "opaque";
    reason: string;
    bytes: Buffer | null;
};
/** Makes a request body that was already read readable again, so the host app's own body parsers work. */
export declare function restoreBody(req: Request, bytes: Buffer): void;
/** Reads a body that is not JSON. In monitor mode it is only read when that cannot affect the request. */
export declare function readRawBody(req: Request, monitored: boolean): Promise<RawBody>;
export interface RequestScan {
    verdict: DlpVerdict;
    /** Refuse with 415: the body is not something the gateway can read. */
    unsupported: boolean;
    /** Path and query to send (the query masked where needed). */
    forwardUrl: string;
    /** Changes the request in place. Call it only for verdict "redact". */
    apply: () => void;
}
/** Scans everything the agent sends: body, query values, headers and (without changing it) the path. */
export declare function scanRequest(ctx: GatewayContext, dlp: DlpRun, req: Request, cleanPath: string, forwardUrl: string, raw: RawBody): RequestScan;
/** The request a response belongs to, for its audit rows. */
export interface ResponseMeta {
    method: string;
    path: string;
    caller: Caller | null;
    userAgent: string;
    workspaceId: number;
    policyMode: PolicyMode | null;
}
export declare const withheldMessage: (v: DlpVerdict) => string;
export declare function logInbound(audit: Audit, meta: ResponseMeta & {
    toolSchemaHash?: string | null;
}, v: DlpVerdict): Promise<void>;
/** Response guard first, then in-flight redaction, on a complete response. */
export declare function createResponseInspector(ctx: GatewayContext, audit: Audit, meta: ResponseMeta, dlp: DlpRun | null): ResponseInspector;
/** Middleware mode: installs what the response guard and redaction need on the host app's response. */
export declare function guardHost(ctx: GatewayContext, audit: Audit, res: Response, meta: ResponseMeta, dlp: DlpRun | null): void;
