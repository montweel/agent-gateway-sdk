"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.WATCHED_SETTINGS = void 0;
exports.describeStatement = describeStatement;
exports.topicOf = topicOf;
const TABLES = {
    tool_schema_pins: "pins",
    workspaces: "workspaces",
    blocked_callers: "blocklist",
    agent_keys: "keys",
    pending_actions: "pending",
};
/** system_settings also holds alert timers, leases and the chain head, which change all the time. */
exports.WATCHED_SETTINGS = {
    emergency_state: "emergency",
    gateway_settings_v1: "settings",
    approval_signing_secret: "settings",
};
const seen = new Map();
/** What a writing statement touches. Remembered per statement text (the code uses a fixed set of them). */
function describeStatement(sql) {
    let s = seen.get(sql);
    if (!s) {
        const table = /^\s*(?:INSERT(?:\s+OR\s+\w+)?\s+INTO|REPLACE\s+INTO|UPDATE|DELETE\s+FROM)\s+(\w+)/i.exec(sql)?.[1].toLowerCase() ?? "";
        let topic = TABLES[table] ?? null;
        if (topic === "keys" && /SET last_used_at/i.test(sql))
            topic = null;
        if (topic === "pending" && !/SET status/i.test(sql))
            topic = null;
        const columns = /^\s*INSERT INTO agent_logs \(([^)]*)\)/i.exec(sql)?.[1].split(",").map((c) => c.trim()) ?? [];
        s = { table, topic, pendingParam: columns.indexOf("response_pending") };
        if (seen.size < 1000)
            seen.set(sql, s);
    }
    return s;
}
/** The topic a finished write belongs to, or null when no worker needs to know. */
function topicOf(sql, params) {
    const s = describeStatement(sql);
    return s.table === "system_settings" ? (exports.WATCHED_SETTINGS[String(params?.[0])] ?? null) : s.topic;
}
