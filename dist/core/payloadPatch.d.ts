/**
 * "Edit & Approve": merges what the approver edited into the ORIGINAL request.
 *
 * The approver only ever sees the redacted copy (emails masked, secrets "[REDACTED]"). Forwarding
 * their edited copy verbatim would replace the real values with the masks. So the edit is applied
 * as a diff against what they were shown:
 *
 *   - a value the approver did not change keeps its ORIGINAL (unredacted) value
 *   - a value they changed (or added) takes their new value
 *   - a key they removed is removed
 *
 * Arrays are compared index by index; extra elements the approver appended are taken as typed.
 * Deterministic, pure, no prototype pollution (only own enumerable keys, "__proto__" refused).
 */
export declare class PatchError extends Error {
    constructor(message: string);
}
export declare function deepEqual(a: unknown, b: unknown): boolean;
/** Rejects values JSON cannot carry faithfully (and prototype-polluting keys). */
export declare function assertJsonValue(v: unknown, depth?: number): void;
/**
 * @param original the real request value (decrypted)
 * @param shown    the redacted value the approver saw
 * @param edited   what the approver submitted
 */
export declare function applyEdits(original: unknown, shown: unknown, edited: unknown, depth?: number): unknown;
/** Flat list of "path: before -> after" lines for the audit detail (values are already redacted by the caller). */
export declare function describeChanges(shown: unknown, edited: unknown, prefix?: string, out?: string[], depth?: number): string[];
/** Validates an edited query object: string values or lists of strings. */
export declare function validateQueryEdit(v: unknown): Record<string, string | string[]>;
/** "/api/refund?x=1" + { x: "2", y: ["a","b"] } -> "/api/refund?x=2&y=a&y=b" */
export declare function withQuery(path: string, query: Record<string, string | string[]>): string;
