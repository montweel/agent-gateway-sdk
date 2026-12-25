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

export function isPolicyMode(v: unknown): v is PolicyMode {
  return v === "enforce" || v === "monitor";
}

export function createPolicyModeResolver(config: ConfigStore, option: unknown, env: string | undefined): PolicyModeResolver {
  let override: GlobalPolicyMode | null = null;
  const envValue = env?.trim().toLowerCase();
  if (envValue) {
    if (isPolicyMode(envValue)) override = { mode: envValue, source: "env" };
    else console.error(`[agent-gateway] MONT_MODE="${env}" is not "enforce" or "monitor"; it is ignored.`);
  }
  if (option !== undefined) {
    if (isPolicyMode(option)) override = { mode: option, source: "option" };
    else console.error(`[agent-gateway] The mode option must be "enforce" or "monitor"; it is ignored.`);
  }

  function global(): GlobalPolicyMode {
    if (override) return override;
    const mode = config.load().mode;
    return mode ? { mode, source: "config" } : { mode: "enforce", source: "default" };
  }
  return { global, forRule: (rule) => rule?.policyMode ?? global().mode };
}

/** Rule keys that carry their own policyMode of the given value. */
export function rulesWithMode(rules: Rules, mode: PolicyMode): string[] {
  return Object.keys(rules).filter((k) => rules[k].policyMode === mode);
}

export interface MonitoredOutcome {
  /** What the gateway does. When `would` is set the request is forwarded regardless of this. */
  decision: PolicyDecision;
  /** Set when the request is forwarded although the policy would have stopped it. */
  would: { status: "WOULD_BLOCK" | "WOULD_REQUIRE_APPROVAL"; shadow: ShadowVerdict } | null;
  /** Extra audit text: what the policy said about a request the emergency switch is holding. */
  note: string | null;
}

/**
 * Turns the final policy decision into what happens in monitor mode. `floor` is the emergency
 * switch (operatingMode.emergencyFloor): it is enforced even here. In particular a write whose
 * rule says BLOCK is HELD in approval-only mode, not forwarded; otherwise the writes the rules
 * consider worst would be the only ones to slip past the switch.
 */
export function applyMonitor(monitored: boolean, decision: PolicyDecision, floor: PolicyDecision | null): MonitoredOutcome {
  if (!monitored) return { decision, would: null, note: null };
  if (floor) {
    if (floor.mode === "BLOCK" || decision.mode !== "BLOCK") {
      const keep = floor.mode !== "BLOCK" && decision.mode === "REQUIRE_APPROVAL";
      return { decision: keep ? decision : floor, would: null, note: null };
    }
    return { decision: floor, would: null, note: `monitor: the rules would have blocked it, ${decision.matched}` };
  }
  if (decision.mode === "BLOCK") return { decision, would: { status: "WOULD_BLOCK", shadow: "BLOCK" }, note: null };
  if (decision.mode === "REQUIRE_APPROVAL") return { decision, would: { status: "WOULD_REQUIRE_APPROVAL", shadow: "APPROVAL" }, note: null };
  return { decision, would: null, note: null };
}

/** Startup warning, or null when everything is enforced. */
export function monitorBanner(global: GlobalPolicyMode, monitoredRules: string[], enforcedRules: string[]): string | null {
  const bar = "!".repeat(72);
  const list = (keys: string[]): string => `${keys.slice(0, 10).join(", ")}${keys.length > 10 ? `, +${keys.length - 10} more` : ""}`;
  if (global.mode === "monitor") {
    const from = { option: "--monitor / mode option", env: "MONT_MODE", config: 'config.json "mode"', default: "default" }[global.source];
    return [
      "",
      bar,
      "  MONITOR MODE (DRY RUN): policies are NOT being enforced",
      `  Set by: ${from}`,
      "  Default-deny and rule blocks are BYPASSED: unlisted endpoints and tools, BLOCK",
      "  rules, approvals, budgets, rate limits and MCP tool quarantine are only logged",
      "  (WOULD_BLOCK / WOULD_REQUIRE_APPROVAL), and the request is forwarded.",
      "  Still enforced: lockdown, approval-only mode, blocked callers, agent keys.",
      ...(enforcedRules.length ? [`  Rules that opt out and are still enforced: ${list(enforcedRules)}`] : []),
      bar,
      "",
    ].join("\n");
  }
  if (monitoredRules.length) {
    return `[agent-gateway] MONITOR MODE (DRY RUN) for ${monitoredRules.length} rule(s), whose blocks and approvals are bypassed and only logged: ${list(monitoredRules)}`;
  }
  return null;
}
