import type { Response } from "express";
import type { HeaderEdits, InspectOutcome, ResponseHeaders, ResponseInspector } from "./proxy";
/**
 * Middleware mode (no upstream URL): the host app writes the response itself, straight to `res`.
 *
 * guardHostResponse() holds everything back, the headers included, until the complete body was
 * inspected. writeHead() and flushHeaders() only take note of what the app wants to send: once a
 * header is on the wire, Content-Length and Content-Encoding could no longer be corrected.
 *
 * watchHostResponse() never delays or changes anything. It copies what passes, for monitor mode.
 */
/** Filters an event stream while it runs. */
export interface EventFilter {
    /** Text to send now. `stop`: send it, then end the stream. */
    push(chunk: Buffer): {
        out: string;
        stop: boolean;
    };
    end(): {
        out: string;
        stop: boolean;
    };
}
/** Decided when the headers are final and the first byte is about to be written. */
export type HostPlan = 
/** Hold everything back and inspect it. */
{
    mode: "buffer";
}
/** Not inspected: send as it comes. */
 | {
    mode: "pass";
    edits?: HeaderEdits;
} | {
    mode: "events";
    edits?: HeaderEdits;
    filter: EventFilter;
} | {
    mode: "refuse";
    outcome: Extract<InspectOutcome, {
        action: "block";
    }>;
};
export declare function applyHeaderEdits(res: Response, edits: HeaderEdits | undefined): void;
export declare function guardHostResponse(res: Response, method: string, inspect: ResponseInspector, plan: (headers: ResponseHeaders) => HostPlan): void;
/** Copies the response while it is sent, and reports it once it is over. `body` is cut at the inspection limit. */
export declare function watchHostResponse(res: Response, wanted: (headers: ResponseHeaders) => boolean, done: (r: {
    headers: ResponseHeaders;
    body: Buffer;
    cut: boolean;
}) => void): void;
