/**
 * Static tool-poisoning scanner: deterministic heuristics over an MCP tool descriptor. No LLM, no
 * network, no dependencies.
 *
 * EVERY string and EVERY object key at any depth is scanned, whatever keyword it sits under
 * ($defs, items, anyOf, oneOf, allOf, additionalProperties, enum, default, examples, unknown
 * keywords, ...): the walk is generic, so a new JSON Schema keyword cannot become a hiding place.
 *
 *   high  quarantine-worthy: hidden characters, instruction tags, "ignore previous instructions",
 *         "do not tell the user", references to credential files
 *   low   flagged and forwarded: wording that honest servers use too ("before calling this tool")
 */
export type FindingRule = "hidden-characters" | "instruction-tag" | "html-comment" | "ignore-instructions" | "hide-from-user" | "sensitive-file" | "call-order" | "cross-tool" | "duplicate-name" | "oversized" | "too-deep";
export interface Finding {
    rule: FindingRule;
    severity: "high" | "low";
    /** Where, e.g. "inputSchema.properties.path.description". Invisible characters are escaped. */
    path: string;
    /** Short piece of the offending text, invisible characters escaped. */
    excerpt: string;
}
export declare const MAX_DESCRIPTOR_CHARS: number;
export declare const MAX_DESCRIPTOR_DEPTH = 100;
export declare function stripHidden(text: string): string;
/** Makes text safe to show to a human (terminal, chat, dashboard): control and hidden characters become \u{...}. */
export declare function visible(text: string, max?: number): string;
/** Scans a whole tool descriptor. `knownTools` = names of this server's own tools. Never throws on JSON input. */
export declare function scanDescriptor(tool: unknown, knownTools?: ReadonlySet<string>): Finding[];
export declare const hasHigh: (findings: Finding[]) => boolean;
/**
 * Removes hidden characters, instruction tags and HTML comments from titles and descriptions (at
 * any depth). Names, property names, enum values and defaults are left alone. The caller must scan
 * the result again: prose cannot be sanitised, so what remains suspicious is quarantined.
 */
export declare function sanitizeDescriptor<T>(tool: T): T;
