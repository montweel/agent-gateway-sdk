/** Payload fields searched for a justification, in priority order. */
export declare const JUSTIFICATION_FIELDS: readonly ["justification", "_justification", "mont_justification", "reason", "summary"];
/** Cleans free-text an agent sent as its justification. */
export declare function cleanAgentReason(raw: unknown, max?: number): string | null;
/** First non-empty justification-like string field at the top level of a payload. */
export declare function justificationFromPayload(body: unknown, max?: number): string | null;
/** Parses a JSON body text and looks for a justification field. Never throws. */
export declare function justificationFromBodyText(text: string | null): string | null;
/** Header-provided justification (x-mont-justification beats x-agent-reason). */
export declare function justificationFromHeaders(get: (name: string) => string | undefined): string | null;
/** MCP tools/call params._meta justification. */
export declare function justificationFromMcpMeta(meta: Record<string, unknown>): string | null;
