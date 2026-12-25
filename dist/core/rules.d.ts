import type { Rule, Rules } from "./types";
export interface RulesStore {
    /** Cached; re-read only when rules.json changes on disk. Returns a shallow copy. */
    load(): Rules;
    /**
     * Hot-path lookup, no copying. Precedence (first hit wins):
     *   1. exact "<METHOD> <path>"
     *   2. exact "<path>" (any method)
     *   3. wildcard "<METHOD> <pattern>"  e.g. "DELETE /api/*customers*"
     *   4. wildcard "<pattern>"           e.g. "/api/*"
     *   5. undefined (caller blocks: default deny)
     * Among wildcards of the same tier, the most specific (most literal characters) wins,
     * ties broken by key order, so the result never depends on file order.
     */
    lookup(method: string, endpoint: string): Rule | undefined;
    /** Like lookup, but also returns the rules.json key that matched (used to scope per-rule rate limits). */
    lookupEntry(method: string, endpoint: string): {
        key: string;
        rule: Rule;
    } | undefined;
    save(rules: Rules): void;
    /** Look at the file again on the next lookup (it only matters with `recheckMs`). */
    invalidate(): void;
}
interface Pattern {
    key: string;
    method: string | null;
    re: RegExp;
    /** Literal (non-*) characters: higher = more specific. */
    score: number;
}
/** "*" matches any run of characters (including "/") within the path; everything else is literal. */
export declare function compilePathPattern(path: string): RegExp;
export declare function isPatternKey(key: string): boolean;
/** Pure lookup over a rules object (exported for presets / tests). */
export declare function lookupInRules(rules: Rules, patterns: Pattern[], method: string, endpoint: string): {
    key: string;
    rule: Rule;
} | undefined;
/**
 * Normalises a parsed rules object (rules.json, or a workspace's rules in SQLite). Invalid keys
 * are dropped (= default deny); rules whose policies / guards cannot be trusted load as BLOCK.
 */
export declare function parseRulesObject(raw: unknown): Rules;
/** `recheckMs`: see createFileCache. */
export declare function createRulesStore(rulesPath: string, recheckMs?: number): RulesStore;
/** Compiles patterns for an arbitrary rules object (presets preview / tests). */
export declare function matcherFor(rules: Rules): (method: string, endpoint: string) => {
    key: string;
    rule: Rule;
} | undefined;
export {};
