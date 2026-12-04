import type { Rule, Rules } from "./types";
/**
 * Industry compliance templates: a redaction profile (audit.redactKeys), the frameworks an install
 * reports against, and recommended REQUIRE_APPROVAL route rules.
 *
 * Applying a template only ever ADDS:
 *   - its redact keys are merged into audit.redactKeys (existing keys are kept);
 *   - its rules (when asked for) are added only where they do not override a decision already made:
 *     a rule with the same key, or an explicit BLOCK / REQUIRE_APPROVAL rule that already covers the
 *     route, wins. Routes that are only default-denied get the template rule, which is the point:
 *     the route becomes usable, with a human approving each call.
 */
export type ComplianceTemplateId = "fintech" | "retail" | "travel" | "custom";
export declare const COMPLIANCE_TEMPLATE_IDS: ComplianceTemplateId[];
/** Framework tags offered in the dashboard. Any other short tag is accepted too. */
export declare const KNOWN_FRAMEWORKS: string[];
export interface ComplianceTemplate {
    id: ComplianceTemplateId;
    name: string;
    summary: string;
    frameworks: string[];
    redactKeys: string[];
    rules: Rules;
}
export declare const COMPLIANCE_TEMPLATES: ComplianceTemplate[];
export declare function findComplianceTemplate(id: string): ComplianceTemplate | undefined;
/** Framework tags: trimmed, 1-32 characters, de-duplicated (case-insensitively), at most 20. */
export declare function cleanFrameworks(value: unknown): string[] | null;
/** Existing keys first (in their order), then the template's new ones. Compared case-insensitively. */
export declare function mergeRedactKeys(existing: string[], add: string[]): {
    keys: string[];
    added: string[];
};
export interface TemplateRulesResult {
    rules: Rules;
    added: string[];
    skipped: Array<{
        key: string;
        reason: string;
    }>;
}
/**
 * Adds the template's rules where they do not override an existing decision (see the header).
 * `lookup` answers which current rule decides a method + path (undefined = default deny).
 */
export declare function mergeTemplateRules(current: Rules, template: ComplianceTemplate, lookup: (method: string, path: string) => {
    key: string;
    rule: Rule;
} | undefined): TemplateRulesResult;
