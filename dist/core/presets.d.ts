import type { Rules } from "./types";
/**
 * 1-click starter policy packs. Keys use "*" wildcards (see rules.ts), so a pack works on
 * /api/refund, /api/v2/orders/123/refund, /api/shop/refunds, ... without editing.
 * Anything a pack does not mention stays default-deny.
 */
export interface PolicyPreset {
    id: string;
    name: string;
    summary: string;
    /** Plain-language bullet points for the Setup tab. */
    highlights: string[];
    rules: Rules;
}
export declare const POLICY_PRESETS: PolicyPreset[];
export declare function findPreset(id: string): PolicyPreset | undefined;
/**
 * Merges (or replaces with) a pack. Every rule is re-validated with the same code that loads
 * rules.json, so a pack can never install something the admin API would refuse.
 */
export declare function applyPreset(current: Rules, preset: PolicyPreset, mode: "merge" | "replace"): {
    rules: Rules;
    added: string[];
    replaced: string[];
};
