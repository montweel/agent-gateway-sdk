"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.TOOLS_USAGE = void 0;
exports.toolsCommand = toolsCommand;
/**
 * `agent-gateway-sdk tools list | diff | approve`: review MCP tool definitions from a terminal.
 *
 * Opens logs.db next to a gateway that may be running, so it deliberately does NOT call db.init():
 * that is the start-up path and would, among other things, mark the live gateway's in-flight
 * approvals as failed. Approvals apply to the gateway's very next call (it reads pins from SQLite).
 */
const fs_1 = __importDefault(require("fs"));
const os_1 = __importDefault(require("os"));
const path_1 = __importDefault(require("path"));
const util_1 = require("util");
const db_1 = require("./core/db");
const auditLedger_1 = require("./core/auditLedger");
const redactor_1 = require("./core/redactor");
const approvals_1 = require("./core/approvals");
const constants_1 = require("./core/constants");
const toolPins_1 = require("./core/toolPins");
const toolScanner_1 = require("./core/toolScanner");
exports.TOOLS_USAGE = "Usage: agent-gateway-sdk tools list | tools diff <server-id> <tool> | tools approve <server-id> <tool> --hash <hash>   [--data-dir <dir>]";
function osUser() {
    try {
        return os_1.default.userInfo().username;
    }
    catch {
        return "unknown";
    }
}
function printFindings(row, indent) {
    for (const f of (0, toolPins_1.findingsOf)(row).items)
        console.log(`${indent}${f.severity === "high" ? "!!" : " ?"} ${f.rule} at ${f.path}: ${f.excerpt}`);
}
function printDiff(row) {
    console.log(`${(0, toolScanner_1.visible)(row.tool_name)}  [${row.server_id}]`);
    console.log(`status:   ${row.status}${row.approved_by ? ` (pinned definition trusted by ${row.approved_by})` : " (never approved)"}`);
    console.log(`pinned:   ${row.schema_hash}`);
    console.log(`offered:  ${row.observed_hash}`);
    const changes = row.pending_descriptor === null ? (row.approved_by === null ? (0, toolPins_1.diffJson)({}, JSON.parse(row.raw_descriptor)) : []) : (0, toolPins_1.diffPin)(row);
    console.log(changes.length ? "" : "\nNo difference from the pinned definition.");
    for (const c of changes) {
        console.log(`@ ${c.path} (${c.kind})`);
        if (c.before !== null)
            console.log(`  - ${c.before}`);
        if (c.after !== null)
            console.log(`  + ${c.after}`);
    }
    if ((0, toolPins_1.findingsOf)(row).items.length) {
        console.log("\nSuspicious text in the offered definition:");
        printFindings(row, "  ");
    }
    if (row.status !== "approved" || row.pending_hash !== null) {
        console.log(`\nTo trust the offered definition:\n  agent-gateway-sdk tools approve "${row.server_id}" "${(0, toolScanner_1.visible)(row.tool_name)}" --hash ${row.observed_hash}`);
    }
}
async function open(dataDir) {
    const dbPath = path_1.default.join(dataDir, "logs.db");
    if (!fs_1.default.existsSync(dbPath))
        throw new Error(`No logs.db in ${dataDir}. Point --data-dir at the gateway's data folder.`);
    const db = (0, db_1.createDatabase)(dbPath);
    await db.run("PRAGMA busy_timeout = 5000");
    if (!(await db.get("SELECT 1 AS x FROM sqlite_master WHERE type = 'table' AND name = 'tool_schema_pins' LIMIT 1"))) {
        await db.close();
        throw new Error("This database has no tool pins yet. Start the gateway once with this version first.");
    }
    return db;
}
/** Returns the process exit code. */
async function toolsCommand(argv) {
    const { values, positionals } = (0, util_1.parseArgs)({
        args: argv,
        options: { "data-dir": { type: "string" }, hash: { type: "string" } },
        allowPositionals: true,
        strict: true,
    });
    const [action, serverId, toolName, ...extra] = positionals;
    const needsTool = action === "diff" || action === "approve";
    if (extra.length || (needsTool ? !serverId || !toolName : action !== "list" || serverId !== undefined) || (action === "approve") !== (values.hash !== undefined)) {
        console.error(exports.TOOLS_USAGE);
        return 1;
    }
    const db = await open(path_1.default.resolve(values["data-dir"] ?? process.cwd()));
    try {
        if (action === "list") {
            const rows = await (0, toolPins_1.listPins)(db);
            if (rows.length === 0)
                console.log("No MCP tools recorded yet. They are pinned when a client first lists them.");
            for (const r of rows) {
                console.log(`${r.status.toUpperCase().padEnd(12)}${(0, toolScanner_1.visible)(r.tool_name)}  [${r.server_id}]  ${r.observed_hash.slice(0, 12)}${r.pending_hash ? `  (pinned ${r.schema_hash.slice(0, 12)})` : ""}`);
                if (r.status !== "approved")
                    printFindings(r, "            ");
            }
            return 0;
        }
        if (action === "diff") {
            const row = await (0, toolPins_1.getPin)(db, serverId, toolName);
            if (!row) {
                console.error("No such tool. See: agent-gateway-sdk tools list");
                return 1;
            }
            printDiff(row);
            return 0;
        }
        const ledger = (0, auditLedger_1.createAuditLedger)(db);
        const actor = `cli:${osUser()}`;
        const redactor = (0, redactor_1.createRedactor)(() => ({ redactEmails: true, redactPhones: true }));
        const out = await (0, toolPins_1.approvePin)({ db, ledger, redactor, dbTimeoutMs: constants_1.DB_OPERATION_TIMEOUT_MS }, serverId, toolName, values.hash, actor, (0, approvals_1.approverLabel)(actor));
        await ledger.sealPending().catch(() => undefined); // a running gateway seals it otherwise
        ledger.stop();
        if (!out.ok) {
            console.error(out.message);
            return 1;
        }
        console.log(`Approved ${(0, toolScanner_1.visible)(toolName)} (${out.row.schema_hash}). Clients see it the next time they list tools; some need to reconnect.`);
        return 0;
    }
    finally {
        await db.close();
    }
}
