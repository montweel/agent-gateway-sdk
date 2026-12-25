import type { RedactionConfig, RedactionDetectors } from "./types";
/**
 * Detection and masking for in-flight redaction (config.json "redaction"). Pure: no I/O, no logging.
 * wireDlp.ts decides when it runs and what happens with a hit.
 *
 * How one payload is scanned:
 *   1. every string in it is collected, at any depth. Object keys count, and so does JSON encoded
 *      inside a string (MCP tools usually return their data that way).
 *   2. detectors report spans of each string. Overlapping spans become one replacement that covers
 *      all of them, so nothing between two matches is left over.
 *   3. the payload is rebuilt with the spans replaced. Untouched payloads are returned as they came.
 *
 * Findings hold the detector's name, a path and a count. Never the value, nor a part of it: keys that
 * appear in a path are masked as well.
 *
 * Every built-in pattern starts at a fixed prefix or at the edge of a run of characters, so scanning is
 * linear in the size of the input. Patterns from config.json cannot be trusted to be: they run under a
 * time limit. Whatever cannot be scanned completely throws WireScanError, and the caller withholds it.
 */
/** Characters scanned per payload. */
export declare const MAX_SCAN_CHARS: number;
/** Nesting levels, those of JSON inside strings included. */
export declare const MAX_SCAN_DEPTH = 100;
export declare const MAX_CUSTOM_PATTERNS = 50;
export declare const MAX_ALLOWLIST_PATTERNS = 100;
/** The payload could not be scanned completely. The message never contains payload content. */
export declare class WireScanError extends Error {
    constructor(reason: string);
}
export interface WireFinding {
    /** "AWS_ACCESS_KEY", or the name of a custom pattern. */
    detector: string;
    /** "$.customer.note", "header.x-debug", "query.key". */
    path: string;
    count: number;
}
export interface WireScan<T> {
    value: T;
    changed: boolean;
    findings: WireFinding[];
}
export interface WireScanner {
    /** Any JSON value. `mcp` leaves base64 data of images, audio and embedded blobs alone. */
    json(value: unknown, path: string, opts?: {
        mcp?: boolean;
    }): WireScan<unknown>;
    /** Free text. Text that is JSON (or one JSON value per line) is scanned as JSON and stays valid. */
    text(value: string, path: string): WireScan<string>;
    /** One event of an event stream, or several. */
    sse(value: string, path: string): WireScan<string>;
    /** The same scanner without the email and phone detectors, for fields that say who somebody is. */
    secretsOnly(): WireScanner;
}
/** Digits that a card network issues, in a length it uses. Luhn is checked separately. */
export declare function cardNetwork(d: string): boolean;
export declare const DETECTOR_IDS: (keyof RedactionDetectors)[];
/** A custom pattern's name as it appears in placeholders and audit rows. */
export declare const cleanPatternName: (name: string) => string;
export declare function mergeFindings(lists: WireFinding[][]): WireFinding[];
/** The complete events at the start of a stream buffer, and what is left. */
export declare function takeSseEvents(buffer: string, from?: number): {
    events: string;
    rest: string;
};
export declare function createWireScanner(cfg: RedactionConfig): WireScanner;
