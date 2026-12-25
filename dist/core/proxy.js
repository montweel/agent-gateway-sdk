"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.ClientAbortedError = exports.UpstreamTooLargeError = void 0;
exports.isTimeoutError = isTimeoutError;
exports.readCapped = readCapped;
exports.proxyToTarget = proxyToTarget;
const constants_1 = require("./constants");
const utils_1 = require("./utils");
const SKIP_RESPONSE_HEADERS = new Set([
    ...constants_1.HOP_BY_HOP,
    "content-encoding",
    "content-length",
    "set-cookie",
]);
class UpstreamTooLargeError extends Error {
    constructor() {
        super(`The upstream response is larger than ${constants_1.MAX_UPSTREAM_BYTES / (1024 * 1024)} MB.`);
        this.name = "UpstreamTooLargeError";
    }
}
exports.UpstreamTooLargeError = UpstreamTooLargeError;
/** Raised when the agent's own connection closes before the upstream answered. */
class ClientAbortedError extends Error {
    constructor() {
        super("The client disconnected before the upstream responded.");
        this.name = "ClientAbortedError";
    }
}
exports.ClientAbortedError = ClientAbortedError;
function isTimeoutError(err) {
    const name = err?.name;
    return name === "TimeoutError" || name === "AbortError";
}
/** Reads an upstream body, giving up (and cancelling the transfer) once it exceeds `max` bytes. */
async function readCapped(upstream, max = constants_1.MAX_UPSTREAM_BYTES) {
    const declared = Number(upstream.headers.get("content-length"));
    if (Number.isFinite(declared) && declared > max) {
        await upstream.body?.cancel().catch(() => undefined);
        throw new UpstreamTooLargeError();
    }
    if (!upstream.body)
        return Buffer.alloc(0);
    const reader = upstream.body.getReader();
    const chunks = [];
    let total = 0;
    for (;;) {
        const { done, value } = await reader.read();
        if (done)
            break;
        total += value.byteLength;
        if (total > max) {
            await reader.cancel().catch(() => undefined);
            throw new UpstreamTooLargeError();
        }
        chunks.push(value);
    }
    return Buffer.concat(chunks);
}
/**
 * Forwards an ALLOWED request to targetUrl.
 *
 * Fail-closed behaviour:
 *   - Nothing is sent upstream if the client has already disconnected.
 *   - If the client disconnects while the upstream call is in flight, the upstream call is aborted.
 *   - The whole upstream response is read (and size-capped) BEFORE any status or header is
 *     written, so an upstream that dies mid-response becomes a clean 502/504, never a
 *     truncated 200 that an agent could mistake for success. That is also what lets the
 *     response guard inspect it.
 */
async function proxyToTarget(req, res, targetUrl, config, options = {}) {
    const url = targetUrl + (options.forwardUrl ?? req.originalUrl);
    const mask = options.mask ?? ((s) => s);
    // Identity headers (the standard ones plus whatever this install configured for
    // SSO) and gateway credentials are removed, so the upstream never sees a value
    // a caller could have forged or a secret that was meant for the gateway.
    const strip = new Set([...constants_1.NEVER_FORWARD, config.ssoUserHeader, config.ssoRoleHeader]);
    const headers = new Headers();
    for (const [key, value] of Object.entries(req.headers)) {
        const k = key.toLowerCase();
        if (value === undefined || constants_1.HOP_BY_HOP.has(k) || strip.has(k))
            continue;
        const v = Array.isArray(value) ? value.join(", ") : value;
        // "Authorization: Bearer agk_... / mws_..." is the gateway's own credential, not the upstream's.
        if (k === "authorization" && (v.toLowerCase().startsWith(`bearer ${constants_1.AGENT_KEY_PREFIX}`) || v.toLowerCase().startsWith(`bearer ${constants_1.WORKSPACE_KEY_PREFIX}`)))
            continue;
        headers.set(k, v);
    }
    // Loop guard: each hop through a gateway adds one; the interceptor rejects at MAX_HOPS.
    const hops = Number.parseInt(req.get(constants_1.HOPS_HEADER) ?? "0", 10);
    headers.set(constants_1.HOPS_HEADER, String((Number.isFinite(hops) && hops > 0 ? hops : 0) + 1));
    const body = options.body ?? (0, utils_1.extractBody)(req);
    // Abort the upstream call if the agent goes away mid-request.
    const clientAbort = new AbortController();
    const onClose = () => {
        if (!res.writableFinished)
            clientAbort.abort(new ClientAbortedError());
    };
    res.once("close", onClose);
    // req.destroyed is true once the body was consumed, so check the socket instead.
    const clientGone = () => Boolean(req.socket?.destroyed) || res.destroyed || res.headersSent || res.writableEnded;
    if (clientGone()) {
        res.off("close", onClose);
        return;
    }
    try {
        const upstream = await fetch(url, {
            method: req.method,
            headers,
            body: typeof body === "string" || body === null ? (body ?? undefined) : new Uint8Array(body),
            redirect: "manual",
            signal: AbortSignal.any([AbortSignal.timeout(constants_1.UPSTREAM_TIMEOUT_MS), clientAbort.signal]),
        });
        // Read (and size-check) the whole body before committing to a status, so an
        // oversized or broken response can still become a clean 502/504.
        let payload = await readCapped(upstream);
        const out = {};
        upstream.headers.forEach((value, key) => {
            const k = key.toLowerCase();
            if (!SKIP_RESPONSE_HEADERS.has(k))
                out[k] = value;
        });
        const withCookies = upstream.headers;
        const cookies = withCookies.getSetCookie?.() ?? [];
        if (cookies.length > 0)
            out["set-cookie"] = cookies;
        if (options.inspectResponse) {
            const verdict = await options.inspectResponse({ status: upstream.status, headers: { ...out }, body: payload });
            if (verdict.action === "block") {
                if (clientGone())
                    return;
                for (const [k, v] of Object.entries(verdict.headers ?? {}))
                    if (v !== null)
                        res.setHeader(k, v);
                (0, utils_1.sendError)(res, 502, "Response Policy Violation", verdict.message, { violations: verdict.violations });
                return;
            }
            if (verdict.action === "modified") {
                payload = verdict.body;
                for (const [k, v] of Object.entries(verdict.headers ?? {})) {
                    if (v === null)
                        delete out[k];
                    else
                        out[k] = v;
                }
            }
        }
        if (clientGone())
            return;
        res.status(upstream.status);
        for (const [k, v] of Object.entries(out))
            res.setHeader(k, v);
        res.send(payload);
    }
    catch (err) {
        if (clientAbort.signal.aborted) {
            console.error("Proxy aborted: the client disconnected mid-request:", mask(url));
            if (!res.headersSent)
                res.destroy();
            return;
        }
        if (res.headersSent) {
            res.destroy();
            return;
        }
        if (isTimeoutError(err)) {
            console.error("Proxy timeout:", mask(url));
            (0, utils_1.sendError)(res, 504, "Gateway Timeout", "The target server did not respond in time.");
        }
        else if (err instanceof UpstreamTooLargeError) {
            (0, utils_1.sendError)(res, 502, "Bad Gateway", err.message);
        }
        else {
            // Never the error object: "Failed to parse URL from ..." quotes the URL with its query.
            const e = err;
            console.error("Proxy error:", mask([e.message, e.cause?.code, e.cause?.message].filter(Boolean).map(String).join(": ")));
            (0, utils_1.sendError)(res, 502, "Bad Gateway", "Could not reach the target server, or it failed mid-response.");
        }
    }
    finally {
        res.off("close", onClose);
    }
}
