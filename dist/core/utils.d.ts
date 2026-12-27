import type { Request, Response } from "express";
import type { Rule } from "./types";
export declare function sendError(res: Response, status: number, error: string, message: string, extra?: Record<string, unknown>): void;
/** Audit detail of a request decided by `why` under rule `key`: "rule POST /api/x" or "tier:small [rule POST /api/x]". */
export declare const ruleDetail: (why: string, key: string) => string;
export declare const UPGRADE_URL = "https://montweel.com/#license-renewal";
export declare const PRO_REQUIRED_MESSAGE = "Pro feature \u2014 claim your free 90-day trial key (no payment card required) or upgrade at https://montweel.com";
/**
 * Paid-feature gate: 402 Payment Required with `proRequired: true` (and `agencyRequired: true` for
 * Agency-only features) so clients show an upgrade prompt instead of a generic failure.
 */
export declare function sendProRequired(res: Response, feature?: string, opts?: {
    agency?: boolean;
    message?: string;
}): void;
export declare function sendCaughtError(res: Response, err: unknown): void;
/** Logs the real error server-side and sends a generic message to the client. */
export declare function sendInternalError(res: Response, context: string, err: unknown, clientMessage: string): void;
export declare function normalizePath(p: string): string;
export declare function writeJsonAtomic(filePath: string, data: unknown): void;
export declare function parseJsonObject(text: string | null): Record<string, string>;
export declare function parseTargetUrl(value: string, gatewayPort: number): {
    ok: true;
    url: string;
} | {
    ok: false;
    message: string;
};
/**
 * Returns an error message when a rule path is unsafe, or null when it is fine.
 * Rules match the request path byte-for-byte, so anything ambiguous is refused:
 * traversal ("..", encoded dots/slashes), whitespace, control characters, "\\".
 */
export declare function validateRulePath(endpoint: string): string | null;
/** Deep copy of a parsed JSON value with sensitive keys replaced by "[REDACTED]". */
export declare function redactSensitive(value: unknown, depth?: number): unknown;
/** Rule key for a method-specific rule, e.g. "POST /api/flights". */
export declare function ruleKey(method: string | null, endpoint: string): string;
/**
 * Splits a rule key into its method (null = any method) and path. Accepts
 * "/api/x" and "POST /api/x" (method case-insensitive, "ANY /api/x" = "/api/x").
 * Returns an error message when the key is unusable. The returned `path` still
 * needs validateRulePath().
 */
export declare function parseRuleKey(raw: string): {
    method: string | null;
    path: string;
} | {
    error: string;
};
/** Replaces the values of sensitive query parameters, leaving everything else byte-for-byte. */
export declare function redactQueryString(url: string): string;
/** Parsed query object with sensitive parameter values replaced by "[REDACTED]". */
export declare function redactQueryObject(query: unknown): Record<string, unknown>;
export declare const MAX_RULE_RATE_LIMIT = 1000000;
export declare function isValidRuleRateLimit(n: unknown): n is number;
export declare function normalizeRule(value: unknown): Rule | null;
/** Thrown by withTimeout. The interceptor turns it into a fail-closed 503. */
export declare class DbTimeoutError extends Error {
    constructor(label: string, ms: number);
}
/** Rejects with DbTimeoutError when `promise` takes longer than `ms`. The original keeps running. */
export declare function withTimeout<T>(promise: Promise<T>, ms: number, label: string): Promise<T>;
/**
 * The single exit for "something went wrong while deciding": the request is refused and
 * never forwarded. 503 with Retry-After when we can still answer; if a response had already
 * started, the connection is destroyed so the client cannot mistake a partial reply for success.
 */
export declare function failClosed(res: Response, context: string, err: unknown): void;
/** Field names that the approval inspector and notifications flag as high-risk (substring, case-insensitive). */
export declare const HIGH_RISK_FIELDS: string[];
/** Dot paths (body.*) of every key in a JSON value that looks high-risk, with its value. */
export declare function findHighRiskFields(value: unknown, prefix?: string, depth?: number, out?: Array<{
    path: string;
    value: unknown;
}>): Array<{
    path: string;
    value: unknown;
}>;
export declare function extractBody(req: Request): string | null;
/** Like extractBody, but safe to store: sensitive JSON values are redacted. */
export declare function extractRedactedBody(req: Request): string | null;
export declare function sanitizeHeaders(req: Request): Record<string, string>;
/** Escapes % _ \ so user input is matched literally inside a LIKE ... ESCAPE '\' clause. */
export declare function escapeLike(input: string): string;
export declare function truncate(value: string, max: number): string;
