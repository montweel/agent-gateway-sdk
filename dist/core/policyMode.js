"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.isPolicyMode = isPolicyMode;
exports.createPolicyModeResolver = createPolicyModeResolver;
exports.rulesWithMode = rulesWithMode;
exports.applyMonitor = applyMonitor;
exports.monitorBanner = monitorBanner;
function isPolicyMode(v) {
    return v === "enforce" || v === "monitor";
}
function createPolicyModeResolver(config, option, env) {
    let override = null;
    const envValue = env?.trim().toLowerCase();
    if (envValue) {
        if (isPolicyMode(envValue))
            override = { mode: envValue, source: "env" };
        else
            console.error(`[agent-gateway] MONT_MODE="${env}" is not "enforce" or "monitor"; it is ignored.`);
    }
    if (option !== undefined) {
        if (isPolicyMode(option))
            override = { mode: option, source: "option" };
        else
            console.error(`[agent-gateway] The mode option must be "enforce" or "monitor"; it is ignored.`);
    }
    function global() {
        if (override)
            return override;
        const mode = config.load().mode;
        return mode ? { mode, source: "config" } : { mode: "enforce", source: "default" };
    }
    return { global, forRule: (rule) => rule?.policyMode ?? global().mode };
}
/** Rule keys that carry their own policyMode of the given value. */
function rulesWithMode(rules, mode) {
    return Object.keys(rules).filter((k) => rules[k].policyMode === mode);
}
/**
 * Turns the final policy decision into what happens in monitor mode. `floor` is the emergency
 * switch (operatingMode.emergencyFloor): it is enforced even here. In particular a write whose
 * rule says BLOCK is HELD in approval-only mode, not forwarded; otherwise the writes the rules
 * consider worst would be the only ones to slip past the switch.
 */
function applyMonitor(monitored, decision, floor) {
    if (!monitored)
        return { decision, would: null, note: null };
    if (floor) {
        if (floor.mode === "BLOCK" || decision.mode !== "BLOCK") {
            const keep = floor.mode !== "BLOCK" && decision.mode === "REQUIRE_APPROVAL";
            return { decision: keep ? decision : floor, would: null, note: null };
        }
        return { decision: floor, would: null, note: `monitor: the rules would have blocked it, ${decision.matched}` };
    }
    if (decision.mode === "BLOCK")
        return { decision, would: { status: "WOULD_BLOCK", shadow: "BLOCK" }, note: null };
    if (decision.mode === "REQUIRE_APPROVAL")
        return { decision, would: { status: "WOULD_REQUIRE_APPROVAL", shadow: "APPROVAL" }, note: null };
    return { decision, would: null, note: null };
}
/** Startup warning, or null when everything is enforced. */
function monitorBanner(global, monitoredRules, enforcedRules) {
    const bar = "!".repeat(72);
    const list = (keys) => `${keys.slice(0, 10).join(", ")}${keys.length > 10 ? `, +${keys.length - 10} more` : ""}`;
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
