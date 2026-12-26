"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.workerServices = workerServices;
/**
 * Multi-core cluster mode, worker process: the entry file that primary.ts forks.
 *
 * It serves agents on the shared port with the ordinary interceptor and MCP guard, and never opens
 * logs.db. Whatever must exist once per installation is asked of the primary, and every such call that
 * decides about a request runs under the same time limit as a database operation: no answer in time, or
 * no primary at all, means 503 and nothing is forwarded.
 */
const cluster_1 = __importDefault(require("cluster"));
const http_1 = __importDefault(require("http"));
const core_1 = require("../core");
const toolPins_1 = require("../core/toolPins");
const utils_1 = require("../core/utils");
const listeners_1 = require("../listeners");
const peer_1 = require("./peer");
/** The primary says when a file has changed. This is only a safety net. */
const FILE_RECHECK_MS = 1000;
const REFRESH_MS = 2000;
/** Requests still running after this long are cut off when the gateway stops. */
const DRAIN_MS = 4000;
const MAX_STATEMENTS = 500;
const MAX_CACHED_PINS = 10000;
/** The primary's database connection. Rows and results come back exactly as from the local one. */
function remoteDb(peer) {
    // The statements are long and few: each is sent once, then named by number.
    const ids = new Map();
    const ref = (sql) => {
        const id = ids.get(sql);
        if (id !== undefined)
            return id;
        if (ids.size >= MAX_STATEMENTS)
            return sql;
        ids.set(sql, ids.size + 1);
        return [ids.size, sql];
    };
    const all = (sql, params = []) => peer.call("all", ref(sql), params);
    return {
        run: (sql, params = []) => peer.call("run", ref(sql), params),
        all,
        get: async (sql, params) => (await all(sql, params))[0],
        init: async () => undefined,
        close: async () => undefined,
    };
}
function primaryOnly() {
    throw new Error("Only the gateway's primary process can do this.");
}
function workerServices(peer, init) {
    const db = remoteDb(peer);
    const timeoutMs = init.options.dbOperationTimeoutMs;
    let license = init.license;
    let pins = new Map();
    async function cachedPin(serverId, toolName) {
        const key = JSON.stringify([serverId, toolName]);
        const cache = pins;
        const hit = cache.get(key);
        if (hit)
            return hit;
        const found = await (0, toolPins_1.readPin)(db, serverId, toolName);
        if (cache.size >= MAX_CACHED_PINS)
            cache.clear();
        cache.set(key, found); // into the map it began with: forgetPins() meanwhile leaves this answer behind
        return found;
    }
    async function open(input) {
        const asked = peer.call("guardOpen", input);
        const release = (id) => peer.notify("guardRelease", id);
        let s;
        try {
            s = await (0, utils_1.withTimeout)(asked, timeoutMs, "budget check");
        }
        catch (err) {
            // Granted after we gave up: hand the lock back.
            asked.then((late) => release(late.id), () => undefined);
            throw err;
        }
        let released = false;
        return {
            decision: s.decision,
            reason: s.reason,
            commit: (actionId) => (0, utils_1.withTimeout)(peer.call("guardCommit", s.id, actionId), timeoutMs, "budget record"),
            release: () => {
                if (released)
                    return;
                released = true;
                release(s.id);
            },
        };
    }
    return {
        services: {
            db,
            shared: {
                checkRateLimit: (ip, limit, scope) => peer.call("rate", ip, limit, scope ?? null),
                checkLoginLockout: (key, max) => peer.call("lockout", key, max ?? null),
                recordLoginFailure: (key) => peer.notify("loginFailure", key),
            },
            license: {
                current: () => license,
                resolveLicenseStatus: async () => license,
                refresh: async () => license,
                isPro: async () => license.tier !== "COMMUNITY",
                start: () => undefined,
                stop: () => undefined,
                restoreState: async () => undefined,
                saveLicenseKey: primaryOnly,
                removeLicenseKey: primaryOnly,
                simulateTrial: primaryOnly,
            },
            // The primary seals: it sees every audit write.
            ledger: { kick: () => undefined, sealPending: async () => 0, verify: primaryOnly, prune: primaryOnly, head: primaryOnly, start: () => undefined, stop: () => undefined },
            notifier: {
                notifyPending: async (notice) => {
                    peer.notify("notifyPending", notice);
                    return [];
                },
                sendTest: primaryOnly,
                sendAlert: primaryOnly,
            },
            alerts: {
                event: (kind, key, title, lines) => peer.notify("alert", kind, key, title, lines),
                start: () => undefined,
                stop: () => undefined,
                checkNow: primaryOnly,
                sendDigest: primaryOnly,
            },
            // An approved request may take as long as its upstream: no time limit here.
            approvals: {
                expireStale: () => peer.call("expireStale"),
                decide: (id, decision, actor, edits) => peer.call("decide", id, decision, actor, edits ?? null),
                previewEdit: (id, edits) => peer.call("previewEdit", id, edits),
                revoke: (id, options, actor) => peer.call("revoke", id, options, actor),
            },
            guards: { open },
            readPin: cachedPin,
            config: { recheckMs: FILE_RECHECK_MS, replayEncryptionKey: init.replayEncryptionKey },
            replaySecret: init.replaySecret,
        },
        setLicense: (s) => {
            license = s;
        },
        forgetPins: () => {
            pins = new Map();
        },
    };
}
function runWorker() {
    let ctx = null;
    let gateway = null;
    let server = null;
    let stopping = false;
    let onRelay = null;
    let setLicense = () => undefined;
    let forgetPins = () => undefined;
    // Reloads of one kind run one after the other, so an older answer never replaces a newer one.
    const lanes = new Map();
    const reload = {
        pins: () => forgetPins(),
        workspaces: () => ctx.workspaces.refresh(),
        blocklist: () => ctx.blocklist.load(),
        keys: () => ctx.agentKeys.invalidate(),
        emergency: () => ctx.emergency.load(),
        settings: () => ctx.settings.load(),
        files: () => {
            ctx.rules.invalidate();
            ctx.config.invalidate();
        },
        pending: () => {
            for (const w of [...ctx.mcpWaiters.values()])
                w.look();
        },
    };
    function changed(topic) {
        const next = (lanes.get(topic) ?? Promise.resolve())
            .then(() => reload[topic]())
            .then(() => undefined, (err) => {
            if (stopping)
                return;
            console.error(`[agent-gateway] A worker could not reload "${topic}", trying again:`, err instanceof Error ? err.message : err);
            setTimeout(() => void changed(topic), 1000).unref();
        });
        lanes.set(topic, next);
        return next;
    }
    const peer = (0, peer_1.createPeer)((batch) => {
        if (process.connected)
            process.send(batch, undefined, undefined, () => undefined);
    }, {
        init: async (init) => {
            const made = workerServices(peer, init);
            ({ setLicense, forgetPins } = made);
            const built = (0, core_1.buildGateway)(init.options, { worker: made.services });
            await built.gateway.ready;
            ({ ctx, gateway } = built);
            // A change announced while we were loading may have been missed.
            await Promise.all(["workspaces", "blocklist", "emergency", "settings", "files"].map(changed));
            const app = init.mcp
                ? (0, listeners_1.createMcpApp)(gateway, {
                    ...init.mcp,
                    sessionRelay: {
                        tag: init.tag,
                        forward: (post, tag) => (0, utils_1.withTimeout)(peer.call("relay", tag, post), init.options.dbOperationTimeoutMs, "MCP session relay"),
                        onPost: (deliver) => {
                            onRelay = deliver;
                        },
                    },
                })
                : (0, listeners_1.createProxyApp)(gateway);
            const s = http_1.default.createServer(app);
            s.prependListener("request", (_req, res) => {
                if (stopping)
                    res.shouldKeepAlive = false;
            });
            await new Promise((resolve, reject) => {
                s.once("error", reject);
                s.listen(init.options.port, init.host, () => {
                    s.off("error", reject);
                    resolve();
                });
            });
            server = s;
            setInterval(() => {
                void changed("emergency");
                void changed("workspaces");
            }, REFRESH_MS).unref();
            return ctx.instanceId;
        },
        changed: async (topics) => {
            if (ctx)
                await Promise.all(topics.map(changed));
        },
        license: (s) => setLicense(s),
        relay: (post) => onRelay?.(post) ?? false,
        stop: () => void stop(),
    });
    /** Finish what is running, make sure the primary has every audit record, leave. */
    async function stop() {
        if (stopping)
            return;
        stopping = true;
        const s = server;
        if (s) {
            const closed = new Promise((resolve) => s.close(() => resolve()));
            const idle = setInterval(() => s.closeIdleConnections(), 50);
            const cut = setTimeout(() => s.closeAllConnections(), DRAIN_MS);
            await closed;
            clearInterval(idle);
            clearTimeout(cut);
        }
        await gateway?.close().catch(() => undefined);
        // Responses are recorded just after they are sent.
        const end = Date.now() + 1500;
        do {
            await new Promise((r) => setTimeout(r, 10));
        } while (peer.open > 0 && Date.now() < end);
        process.exit(0);
    }
    // Ctrl+C and service managers signal the whole group. The primary decides when workers stop.
    process.on("SIGINT", () => undefined);
    process.on("SIGTERM", () => undefined);
    process.on("unhandledRejection", (reason) => console.error("Unhandled promise rejection:", reason));
    // Without the primary nothing can be audited. By default Node ends a worker on the spot; this way
    // the requests in progress still get their 503.
    cluster_1.default.worker.exitedAfterDisconnect = true;
    process.on("disconnect", () => {
        peer.close(new Error("The gateway's primary process is gone."));
        if (stopping)
            process.exit(0);
        stopping = true;
        server?.close();
        setTimeout(() => process.exit(1), 1000);
    });
    process.on("message", (batch) => peer.receive(batch));
    process.channel?.ref(); // keep running until told otherwise
    peer.notify("hello");
}
if (cluster_1.default.isWorker)
    runWorker();
