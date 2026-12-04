/**
 * "Why does the agent want to do this?" - shown to the approver right above Approve / Reject.
 *
 * Sources, first match wins:
 *   1. x-mont-justification header (HTTP request, or the MCP client's HTTP request)
 *   2. x-agent-reason header (older name, still honoured)
 *   3. MCP params._meta["mont/justification"] / ["mont/reason"]
 *   4. a top-level string field in the payload: justification, reason, summary
 *      (also _justification / mont_justification, for agents that namespace it)
 *
 * The text is cleaned of control characters and capped; it is redacted before storage like
 * everything else (pendingQueue.ts).
 */
/** Payload fields searched for a justification, in priority order. */
export declare const JUSTIFICATION_FIELDS: readonly ["justification", "_justification", "mont_justification", "reason", "summary"];
/** Cleans free-text an agent sent as its justification. */
export declare function cleanAgentReason(raw: unknown): string | null;
/** First non-empty justification-like string field at the top level of a payload. */
export declare function justificationFromPayload(body: unknown): string | null;
/** Parses a JSON body text and looks for a justification field. Never throws. */
export declare function justificationFromBodyText(text: string | null): string | null;
/** Header-provided justification (x-mont-justification beats x-agent-reason). */
export declare function justificationFromHeaders(get: (name: string) => string | undefined): string | null;
/** MCP tools/call params._meta justification. */
export declare function justificationFromMcpMeta(meta: Record<string, unknown>): string | null;
