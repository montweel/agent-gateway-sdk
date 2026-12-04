import type { ResponseGuardSettings } from "./types";
/**
 * Outbound exfiltration breaker. Inspects what an upstream API (or MCP tool) sends BACK before the
 * agent sees it, because a prompt-injected agent's goal is usually to read data out, not to write:
 *
 *   bulk dump   any JSON array longer than maxArrayItems (an agent coaxing "list customers" into
 *               returning 1,000 rows)                     -> block (502) or truncate
 *   secrets     API keys, bearer tokens, JWTs, private keys in well-known formats, Luhn-valid card
 *               numbers, and string values under secret-looking keys ("password", "api_key",
 *               "access_token", ...)                       -> scrub in-flight or block (502)
 *
 * Deterministic and pure: the same response and settings always give the same verdict. JSON
 * bodies are inspected structurally; text bodies are scanned for secrets; binary bodies pass.
 */
export interface ResponseFinding {
    kind: "large_array" | "secret";
    /** JSON path ("$.customers", "$.items[3].api_key") or "$" for text bodies. */
    path: string;
    /** Array length (large_array) or number of masked values (secret). */
    count: number;
}
export type ResponseVerdict = {
    action: "pass";
    findings: [];
} | {
    action: "modified";
    findings: ResponseFinding[];
    body: Buffer;
} | {
    action: "block";
    findings: ResponseFinding[];
};
/** Walks a parsed JSON value. Mutates nothing: returns a new value when something changed. */
export declare function inspectJsonValue(value: unknown, opts: Pick<ResponseGuardSettings, "maxArrayItems" | "onLargeArray">): {
    value: unknown;
    findings: ResponseFinding[];
    changed: boolean;
};
/** Inspects an HTTP response body (already fully buffered and decompressed). */
export declare function inspectResponseBody(contentType: string | null, body: Buffer, settings: ResponseGuardSettings): ResponseVerdict;
/** Inspects a JSON value (an MCP tool result). */
export declare function inspectValue(value: unknown, settings: ResponseGuardSettings): {
    action: "pass" | "modified" | "block";
    findings: ResponseFinding[];
    value: unknown;
};
/**
 * MCP tool results usually carry their data as JSON text inside content blocks. Parses those
 * (when they are JSON) so a 1,000-row dump inside a text block is seen as an array too.
 */
export declare function inspectMcpResult(result: unknown, settings: ResponseGuardSettings): {
    action: "pass" | "modified" | "block";
    findings: ResponseFinding[];
    result: unknown;
};
export declare function describeFindings(findings: ResponseFinding[]): string;
export declare function validateResponseGuard(raw: unknown, current: ResponseGuardSettings): {
    ok: true;
    value: ResponseGuardSettings;
} | {
    ok: false;
    message: string;
};
