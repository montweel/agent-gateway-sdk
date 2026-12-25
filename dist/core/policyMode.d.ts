import type { ConfigStore } from "./config";
import type { PolicyDecision, ShadowVerdict } from "./policy";
import type { PolicyMode, Rule, Rules } from "./types";
/**
 * Monitor mode (dry run): every rule, budget and rate limit is evaluated as usual, but a request
 * they would stop is forwarded and audited as WOULD_BLOCK / WOULD_REQUIRE_APPROVAL.
 *
 * Which mode applies to a request (first one that is set wins):
 *   1. rule.policyMode            (optional; undefined = follow the gateway-wide mode)
 *   2. the `mode` option          (CLI --monitor)
 *   3. MONT_MODE                  (environment)
 *   4. "mode" in config.json
 *   5. "enforce"
 *
 * An invalid value at any level is reported and ignored, so a typo never switches monitor mode on.
 * The option / environment override is never merged into ConfigStore.load(), because the admin API
 * saves what it loads: a temporary --monitor would otherwise end up in config.json for good.
 *
 * ALWAYS ENFORCED, whatever the mode: emergency lockdown, approval-only mode, blocked callers,
 * agent keys, workspace / license checks, malformed or oversized requests, the outbound response
 * guard, and fail-closed errors (an audit row that cannot be written still refuses the request).
 */
export type PolicyModeSource = "option" | "env" | "config" | "default";
export interface GlobalPolicyMode {
    mode: PolicyMode;
    source: PolicyModeSource;
}
export interface PolicyModeResolver {
    global(): GlobalPolicyMode;
    /** Mode for one request; `rule` is undefined when nothing matched (default deny). */
    forRule(rule: Rule | undefined): PolicyMode;
}
export declare function isPolicyMode(v: unknown): v is PolicyMode;
export declare function createPolicyModeResolver(config: ConfigStore, option: unknown, env: string | undefined): PolicyModeResolver;
/** Rule keys that carry their own policyMode of the given value. */
export declare function rulesWithMode(rules: Rules, mode: PolicyMode): string[];
export interface MonitoredOutcome {
    /** What the gateway does. When `would` is set the request is forwarded regardless of this. */
    decision: PolicyDecision;
    /** Set when the request is forwarded although the policy would have stopped it. */
    would: {
        status: "WOULD_BLOCK" | "WOULD_REQUIRE_APPROVAL";
        shadow: ShadowVerdict;
    } | null;
    /** Extra audit text: what the policy said about a request the emergency switch is holding. */
    note: string | null;
}
/**
 * Turns the final policy decision into what happens in monitor mode. `floor` is the emergency
 * switch (operatingMode.emergencyFloor): it is enforced even here. In particular a write whose
 * rule says BLOCK is HELD in approval-only mode, not forwarded; otherwise the writes the rules
 * consider worst would be the only ones to slip past the switch.
 */
export declare function applyMonitor(monitored: boolean, decision: PolicyDecision, floor: PolicyDecision | null): MonitoredOutcome;
/** Startup warning, or null when everything is enforced. */
export declare function monitorBanner(global: GlobalPolicyMode, monitoredRules: string[], enforcedRules: string[]): string | null;
