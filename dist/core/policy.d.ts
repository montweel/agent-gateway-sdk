import type { BudgetSpec, DedupeSpec, PolicyCondition, PolicyOperator, PolicyTier, Rule, RuleMode } from "./types";
/**
 * Deterministic payload policy engine.
 *
 * A rule can carry ordered tiers. Each tier is a list of conditions that must ALL hold;
 * the first tier that matches decides the mode. When no tier matches, the rule's own
 * `mode` applies. Example for POST /api/refund:
 *
 *   { "mode": "REQUIRE_APPROVAL", "policies": [
 *       { "name": "small",  "when": [{ "field": "body.amount", "op": "<=", "value": 100 }],  "mode": "ALLOW" },
 *       { "name": "huge",   "when": [{ "field": "body.amount", "op": ">",  "value": 1000 }], "mode": "BLOCK" } ] }
 *
 * Fail-closed guarantees:
 *   - A field that is missing, or has the wrong type for the operator, makes that condition
 *     false (only "exists" looks at presence). A tier can therefore never ALLOW by accident.
 *   - Body values are never coerced: "amount": "50" is a string and does not satisfy <= 100.
 *   - Any unexpected evaluation error yields BLOCK.
 *   - rules.json entries whose policies fail validation are loaded as BLOCK (see normalizePolicies).
 */
export declare const POLICY_OPERATORS: PolicyOperator[];
export declare const POLICY_ROOTS: readonly ["body", "query", "headers"];
export type PolicyRoot = (typeof POLICY_ROOTS)[number];
export declare const MAX_POLICY_TIERS = 20;
export declare const MAX_POLICY_CONDITIONS = 10;
export declare const MAX_POLICY_FIELD_LENGTH = 200;
export declare const MAX_POLICY_PATH_DEPTH = 12;
export declare const MAX_REGEX_LENGTH = 256;
export declare const MAX_REGEX_INPUT = 4096;
export declare const MAX_IN_VALUES = 100;
export declare const MAX_POLICY_STRING = 1000;
export declare const NESTED_QUANTIFIER: RegExp;
export interface PolicyInput {
    body: unknown;
    query: unknown;
    /** Lower-cased header names. */
    headers: Record<string, string | string[] | undefined>;
}
export interface PolicyDecision {
    mode: RuleMode;
    /** "tier:<name or #n>" when a tier matched, "rule" when the base mode applied, "error" when evaluation failed. */
    matched: string;
}
/** Splits "body.items.0.price" into ["body", "items", "0", "price"], or returns an error. */
export declare function parseFieldPath(field: string): {
    root: PolicyRoot;
    segments: string[];
} | {
    error: string;
};
/** Resolves a field against the request. Own properties only; arrays accept numeric indexes. */
export declare function resolveField(input: PolicyInput, field: string): {
    found: boolean;
    value: unknown;
    root: PolicyRoot | null;
};
export declare function evaluateCondition(cond: PolicyCondition, input: PolicyInput): boolean;
/** Evaluates a rule against a request. Never throws: any internal error is a BLOCK. */
export declare function evaluateRule(rule: Rule, input: PolicyInput): PolicyDecision;
export type ShadowVerdict = "BLOCK" | "APPROVAL";
/**
 * Shadow ("dry run") modes are enforced as ALLOW; the verdict they would have given is returned
 * separately so the audit row can record it and the dashboard can count "would have blocked".
 */
export declare function splitShadow(d: PolicyDecision): {
    decision: PolicyDecision;
    shadow: ShadowVerdict | null;
};
/** True when any condition in the rule reads the request body. */
export declare function policiesReadBody(rule: Rule): boolean;
/** Strict validation used by the admin API. `null`/`undefined` mean "no policies". */
export declare function validatePolicies(raw: unknown): {
    ok: true;
    policies: PolicyTier[];
} | {
    ok: false;
    message: string;
};
/**
 * Used when loading rules.json. Returns the tiers, or "invalid" when the file has policies
 * that do not validate: the caller then loads the whole rule as BLOCK, because silently
 * dropping a BLOCK tier could otherwise turn a guarded endpoint into an open one.
 */
export declare function normalizePolicies(raw: unknown): PolicyTier[] | "invalid" | undefined;
type Check<T> = {
    ok: true;
    value: T;
} | {
    ok: false;
    message: string;
};
export declare function validateBudget(raw: unknown): Check<BudgetSpec | undefined>;
export declare function validateDedupe(raw: unknown): Check<DedupeSpec | undefined>;
export {};
