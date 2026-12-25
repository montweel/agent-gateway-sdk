import type { ConfigStore } from "./config";
import type { PolicyModeResolver } from "./policyMode";
import type { Redactor } from "./redactor";
import type { LogStatus, Rule } from "./types";
import type { WireFinding, WireScanner } from "./wireRedactor";
/**
 * In-flight redaction (config.json "redaction"): what happens with what wireRedactor.ts finds.
 *
 *   outbound   tools/call arguments; HTTP bodies, query values and headers. Scanned after rules,
 *              budgets and the emergency switch decided on the original request, and before it is
 *              queued or sent. A held request is therefore stored, and later sent, already masked.
 *   inbound    tool results and HTTP responses, after the response guard.
 *
 * "redact" masks, "block" refuses. What cannot be scanned (too large, too deep, unknown encoding, a
 * custom pattern that takes too long) is refused under both. "monitor", and any rule in policy monitor
 * mode, changes nothing and logs WOULD_REDACT / WOULD_BLOCK.
 *
 * While redaction is enabled, everything the gateway stores or sends in notifications passes the same
 * detectors (storageRedactor), whatever the directions and the action are.
 */
export type DlpDirection = "outbound" | "inbound";
/** The settings that apply to one request. */
export interface DlpRun {
    outbound: boolean;
    inbound: boolean;
    /** Change nothing, only log. */
    monitored: boolean;
    /** action: "block" (what monitor mode would do is still recorded). */
    blocks: boolean;
    scanner: WireScanner;
    exemptHeaders: ReadonlySet<string>;
}
export interface WireDlp {
    /** Null while redaction is off. `rule` decides whether policy monitor mode applies. */
    forRule(rule: Rule | undefined): DlpRun | null;
    /** The scanner for stored copies, or null while redaction is off. */
    storage(): WireScanner | null;
    /** Masks secrets, but not emails and phone numbers, in a field that says who somebody is. */
    identity(text: string): string;
}
export declare function createWireDlp(config: ConfigStore, policyMode: PolicyModeResolver): WireDlp;
export interface DlpVerdict {
    /** "would": monitor mode found something. The traffic is not changed. */
    act: "pass" | "redact" | "block" | "would";
    /** Status for the audit row in monitor mode. */
    status: Extract<LogStatus, "WOULD_REDACT" | "WOULD_BLOCK"> | null;
    /** agent_logs.redaction: detectors, paths and counts, never a value. */
    record: string | null;
    detail: string | null;
    findings: WireFinding[];
}
export declare function describeWireFindings(findings: WireFinding[]): string;
/** `problem`: why something could not be scanned. It is treated like a hit under action "block". */
export declare function judge(run: Pick<DlpRun, "monitored" | "blocks">, direction: DlpDirection, findings: WireFinding[], problem?: string | null): DlpVerdict;
/**
 * SQL condition: the row reports a finding in a response. Such a row comes on top of the request's own
 * row, so it must not be counted as another request.
 */
export declare const INBOUND_FINDING_SQL = "COALESCE(redaction, '') LIKE '{\"direction\":\"inbound\"%'";
export declare const isInboundFinding: (redaction: string | null | undefined) => boolean;
/** Runs a scan; what could not be scanned comes back as `problem`. Other errors are thrown. */
export declare function attempt<T>(scan: () => T): {
    value: T;
    problem: null;
} | {
    value: null;
    problem: string;
};
/**
 * Undoes one round of percent-encoding, "+" as space. Never gives up on the whole text because of one
 * broken escape, as decodeURIComponent does: servers that are less strict would still read the rest.
 */
export declare const percentDecode: (s: string) => string;
/** The text after each further round of decoding, up to MAX_DECODE_ROUNDS. */
export declare function decodedForms(text: string): Generator<string>;
/** The audit redactor, preceded by the wire detectors while redaction is enabled. */
export declare function storageRedactor(base: Redactor, scanner: () => WireScanner | null): Redactor;
export interface NamedScan {
    values: string[];
    names: string[];
    changed: boolean;
    findings: WireFinding[];
}
/** Scans "name: value" pairs in one go. Findings are reported as "<label>.<name>". */
export declare function scanPairs(scanner: WireScanner, pairs: Array<[string, string]>, label: string, scanNames?: boolean): NamedScan;
/** "a=1&b=2": query strings and form bodies. Pairs without a finding keep their exact spelling. */
export declare function redactFormText(scanner: WireScanner, text: string, label: string): {
    text: string;
    findings: WireFinding[];
};
/** The URL with its query values masked. The path is never changed: it says what the request is. */
export declare function redactUrlQuery(scanner: WireScanner, url: string): {
    url: string;
    findings: WireFinding[];
};
/** A masked header value is still a valid header value. */
export declare const headerSafe: (v: string) => string;
/** Types whose bytes are not text. Bodies of these types are never read or changed. */
export declare const isBinaryType: (contentType: string | null | undefined) => boolean;
export interface DecodedText {
    text: string;
    encode: (text: string) => Buffer;
}
/** Body bytes as text that encodes back to the same bytes, or null when they are not text. */
export declare function decodeText(contentType: string | null | undefined, body: Buffer): DecodedText | null;
/** Undoes Content-Encoding, up to `max` bytes. Throws WireScanError when it cannot. */
export declare function decompress(body: Buffer, contentEncoding: string | null | undefined, max?: number): Promise<Buffer>;
/** Scans decompressed body bytes. `body` in the result is the input itself when nothing was found. */
export declare function scanBodyBytes(scanner: WireScanner, contentType: string | null | undefined, body: Buffer): {
    body: Buffer;
    findings: WireFinding[];
};
