"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.applyHeaderEdits = applyHeaderEdits;
exports.guardHostResponse = guardHostResponse;
exports.watchHostResponse = watchHostResponse;
const constants_1 = require("./constants");
function toBuffer(chunk, encoding) {
    if (chunk === undefined || chunk === null || typeof chunk === "function")
        return null;
    if (Buffer.isBuffer(chunk))
        return chunk;
    if (chunk instanceof Uint8Array)
        return Buffer.from(chunk);
    return Buffer.from(String(chunk), typeof encoding === "string" ? encoding : "utf8");
}
const callbackOf = (...args) => args.find((a) => typeof a === "function");
/** The headers argument of writeHead: an object, [name, value, ...] or [[name, value], ...]. */
function headerEntries(headers) {
    if (typeof headers !== "object" || headers === null)
        return [];
    const text = (v) => (Array.isArray(v) ? v.map(String) : String(v));
    if (!Array.isArray(headers))
        return Object.entries(headers).filter(([, v]) => v !== undefined).map(([k, v]) => [k, text(v)]);
    const flat = headers.length > 0 && Array.isArray(headers[0]) ? headers.flat(1) : headers;
    const byName = new Map();
    for (let i = 0; i + 1 < flat.length; i += 2) {
        const name = String(flat[i]);
        const old = byName.get(name.toLowerCase());
        byName.set(name.toLowerCase(), old ? [old[0], [old[1], text(flat[i + 1])].flat()] : [name, text(flat[i + 1])]);
    }
    return [...byName.values()];
}
function headersOf(res) {
    const out = {};
    for (const [k, v] of Object.entries(res.getHeaders()))
        if (v !== undefined)
            out[k.toLowerCase()] = Array.isArray(v) ? v.map(String) : String(v);
    return out;
}
function applyHeaderEdits(res, edits) {
    for (const [k, v] of Object.entries(edits ?? {})) {
        if (v === null)
            res.removeHeader(k);
        else
            res.setHeader(k, v);
    }
}
function guardHostResponse(res, method, inspect, plan) {
    const original = {
        write: res.write.bind(res),
        end: res.end.bind(res),
        writeHead: res.writeHead,
        flushHeaders: res.flushHeaders,
    };
    const chunks = [];
    let size = 0;
    let overflow = false;
    let chosen;
    let started = false;
    let ended = false;
    const release = () => {
        res.write = original.write;
        res.end = original.end;
        res.writeHead = original.writeHead;
        res.flushHeaders = original.flushHeaders;
        delete res.headersSent;
    };
    // An app that already wrote something must see headersSent = true, or its error handler would append
    // a second response to the first.
    Object.defineProperty(res, "headersSent", { configurable: true, get: () => started });
    /** Sends the body (null: none was written) and the headers that go with it. */
    const finish = (body, callback) => {
        release();
        if (res.destroyed)
            return;
        const bodyless = method === "HEAD" || res.statusCode === 204 || res.statusCode === 304;
        res.removeHeader("transfer-encoding");
        res.removeHeader("trailer");
        // A HEAD or 304 response describes a body it does not have: its Content-Length stays.
        if (body.length > 0 || !bodyless)
            res.setHeader("content-length", String(body.length));
        original.end(body, callback);
    };
    const refuse = (message, extra = {}, callback) => {
        for (const k of ["etag", "content-encoding", "content-md5", "digest", "content-digest", "repr-digest", "content-range", "accept-ranges", "last-modified", "content-disposition"])
            res.removeHeader(k);
        applyHeaderEdits(res, extra.headers);
        res.setHeader("content-type", "application/json; charset=utf-8");
        res.statusCode = 502;
        res.statusMessage = "";
        finish(Buffer.from(JSON.stringify({ error: "Response Policy Violation", message, ...(extra.violations ? { violations: extra.violations } : {}) })), callback);
    };
    /** Called once, right before the first byte (or the headers alone) would go out. */
    const choose = () => {
        started = true;
        if (chosen)
            return chosen;
        chosen = plan(headersOf(res));
        if (chosen.mode === "pass") {
            release();
            applyHeaderEdits(res, chosen.edits);
        }
        else if (chosen.mode === "events") {
            applyHeaderEdits(res, chosen.edits);
            res.removeHeader("content-length");
            runEvents(chosen.filter);
        }
        else if (chosen.mode === "refuse") {
            ended = true;
            const { message, violations, headers } = chosen.outcome;
            refuse(message, { violations, headers });
            ignoreRest();
        }
        return chosen;
    };
    /** The response is over, but the app does not know: whatever it still writes goes nowhere. */
    const ignoreRest = () => {
        res.write = ((...a) => {
            const cb = callbackOf(...a);
            if (cb)
                process.nextTick(cb);
            return true;
        });
        res.end = ((...a) => {
            const cb = callbackOf(...a);
            if (cb)
                process.nextTick(cb);
            return res;
        });
    };
    const runEvents = (filter) => {
        release();
        const send = (r, callback) => {
            if (r.stop) {
                original.end(r.out, callback);
                ignoreRest();
                return true;
            }
            if (r.out)
                return original.write(r.out, callback);
            if (callback)
                process.nextTick(callback);
            return true;
        };
        res.write = ((chunk, encoding, cb) => {
            const b = toBuffer(chunk, encoding);
            return send(b ? filter.push(b) : { out: "", stop: false }, callbackOf(encoding, cb));
        });
        res.end = ((chunk, encoding, cb) => {
            const b = toBuffer(chunk, encoding);
            const first = b ? filter.push(b) : { out: "", stop: false };
            const last = first.stop ? { out: "", stop: true } : filter.end();
            send({ out: first.out + last.out, stop: true }, callbackOf(chunk, encoding, cb));
            return res;
        });
    };
    const take = (chunk, encoding) => {
        const b = toBuffer(chunk, encoding);
        if (!b)
            return;
        size += b.length;
        if (size > constants_1.MAX_UPSTREAM_BYTES) {
            overflow = true;
            chunks.length = 0;
        }
        else
            chunks.push(Buffer.from(b)); // a copy: the app may reuse its buffer
    };
    res.writeHead = ((status, ...rest) => {
        if (started)
            return res;
        res.statusCode = status;
        if (typeof rest[0] === "string")
            res.statusMessage = rest[0];
        for (const [k, v] of headerEntries(typeof rest[0] === "string" ? rest[1] : (rest[0] ?? rest[1])))
            res.setHeader(k, v);
        started = true;
        return res;
    });
    res.flushHeaders = (() => {
        const mode = choose().mode;
        if (mode === "pass" || mode === "events")
            original.flushHeaders.call(res);
    });
    res.write = ((chunk, encoding, cb) => {
        if (!ended && choose().mode !== "buffer")
            return res.write(chunk, encoding, cb);
        if (!ended)
            take(chunk, encoding);
        const callback = callbackOf(encoding, cb);
        if (callback)
            process.nextTick(callback);
        return true;
    });
    res.end = ((chunk, encoding, cb) => {
        if (ended)
            return res;
        if (choose().mode !== "buffer")
            return res.end(chunk, encoding, cb);
        ended = true;
        take(chunk, encoding);
        const callback = callbackOf(chunk, encoding, cb);
        if (overflow) {
            refuse("The response was too large for the gateway to inspect, so it was withheld.", {}, callback);
            return res;
        }
        const body = Buffer.concat(chunks);
        inspect({ status: res.statusCode, headers: headersOf(res), body }).then((outcome) => {
            if (outcome.action === "block")
                return refuse(outcome.message, outcome, callback);
            if (outcome.action === "modified")
                applyHeaderEdits(res, outcome.headers);
            finish(outcome.action === "modified" ? outcome.body : body, callback);
        }).catch((err) => {
            console.error("[agent-gateway] FAIL-CLOSED (response inspection):", err instanceof Error ? err.name : "error");
            if (res.writableEnded || res.destroyed)
                return;
            refuse("The response could not be inspected, so it was withheld.", {}, callback);
        });
        return res;
    });
}
/** Copies the response while it is sent, and reports it once it is over. `body` is cut at the inspection limit. */
function watchHostResponse(res, wanted, done) {
    const write = res.write.bind(res);
    const end = res.end.bind(res);
    const writeHead = res.writeHead.bind(res);
    const passed = {};
    const headers = () => ({ ...headersOf(res), ...passed });
    const chunks = [];
    let size = 0;
    let keep;
    const copy = (chunk, encoding) => {
        const b = toBuffer(chunk, encoding);
        if (!b)
            return;
        keep ?? (keep = wanted(headers()));
        if (keep && size < constants_1.MAX_UPSTREAM_BYTES)
            chunks.push(Buffer.from(b.subarray(0, constants_1.MAX_UPSTREAM_BYTES - size)));
        size += b.length;
    };
    res.writeHead = ((...a) => {
        // Headers given only here are not visible through getHeaders().
        for (const [k, v] of headerEntries(typeof a[1] === "string" ? a[2] : (a[1] ?? a[2])))
            passed[k.toLowerCase()] = v;
        return writeHead(...a);
    });
    res.write = ((chunk, encoding, cb) => {
        copy(chunk, encoding);
        return write(chunk, encoding, cb);
    });
    res.end = ((chunk, encoding, cb) => {
        copy(chunk, encoding);
        return end(chunk, encoding, cb);
    });
    res.once("close", () => setImmediate(() => done({ headers: headers(), body: Buffer.concat(chunks), cut: size > constants_1.MAX_UPSTREAM_BYTES })));
}
