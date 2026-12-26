"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.MAX_AUTO_WORKERS = exports.MAX_WORKERS = void 0;
exports.autoWorkers = autoWorkers;
exports.requestedWorkers = requestedWorkers;
exports.stdioWorkers = stdioWorkers;
exports.requireClusterLicense = requireClusterLicense;
/** How many workers to run (--workers, MONT_WORKERS, config.json "workers"), and who may. */
const os_1 = __importDefault(require("os"));
const config_1 = require("../core/config");
exports.MAX_WORKERS = 64;
/** Most of the gain comes with the first few. More compete with the primary, and often the upstream, for the same cores. */
exports.MAX_AUTO_WORKERS = 4;
/**
 * Half of the logical cores, at least 2 and at most 4. More has to be asked for by number. With a single
 * core there is nothing to spread over: one process, without a cluster and on every plan.
 */
function autoWorkers(cores = os_1.default.availableParallelism()) {
    if (cores <= 1)
        return 1;
    return Math.min(Math.max(2, Math.floor(cores / 2)), exports.MAX_AUTO_WORKERS);
}
function parse(value, source) {
    const text = typeof value === "string" ? value.trim().toLowerCase() : value;
    if (text === "auto")
        return { count: autoWorkers(), auto: true, source };
    const count = typeof text === "string" && /^\d+$/.test(text) ? Number(text) : text;
    if (typeof count === "number" && Number.isInteger(count) && count >= 1 && count <= exports.MAX_WORKERS)
        return { count, auto: false, source };
    throw new Error(`${source === "config.json" ? '"workers" in config.json' : source} must be a whole number from 1 to ${exports.MAX_WORKERS}, or "auto".`);
}
/** The flag wins over the environment, which wins over config.json. The default is one process. */
function requestedWorkers(flag, configPath) {
    if (flag !== undefined)
        return parse(flag, "--workers");
    const env = process.env.MONT_WORKERS?.trim();
    if (env)
        return parse(env, "MONT_WORKERS");
    const saved = (0, config_1.createConfigStore)(configPath, {}).workersSetting();
    return saved === undefined ? { count: 1, auto: false, source: null } : parse(saved, "config.json");
}
/** mcp-stdio serves one client over one pipe. An explicit request for more is refused, a shared config.json is not. */
function stdioWorkers(flag, configPath) {
    const asked = requestedWorkers(flag, configPath);
    if (asked.count <= 1)
        return;
    const why = "mcp-stdio serves a single client over one stdin/stdout pipe, so there is nothing to spread over several processes. Cluster mode is for the network modes: start and mcp-http.";
    if (asked.source !== "config.json")
        throw new Error(`${asked.source} ${asked.auto ? "auto" : asked.count} does not apply to mcp-stdio: ${why}`);
    console.error(`[mcp-stdio] "workers" in config.json is ignored here. ${why}`);
}
/** The one place that decides who may run more than one worker. The instant trial counts as Pro, as it does everywhere. */
function requireClusterLicense(status, workers) {
    if (workers.count <= 1 || (status.valid && status.tier !== "COMMUNITY"))
        return;
    const asked = `${workers.source === "config.json" ? '"workers" in config.json:' : (workers.source ?? "--workers")} ${workers.auto ? `auto = ${workers.count} on this machine` : workers.count}`;
    throw new Error([
        `Multi-core cluster mode (${asked}) requires a Mont Pro or Agency license. This installation is on the Community plan.`,
        ...(status.reason ? [status.reason] : []),
        "To start now, use --workers 1: one process, free on every plan and never throttled.",
        "To use more cores, set MONT_LICENSE_KEY or activate a key in the admin console (Settings). Plans: https://montweel.com",
    ].join("\n"));
}
