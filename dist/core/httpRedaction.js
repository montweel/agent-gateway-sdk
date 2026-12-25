"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.withheldMessage = void 0;
exports.restoreBody = restoreBody;
exports.readRawBody = readRawBody;
exports.scanRequest = scanRequest;
exports.logInbound = logInbound;
exports.createResponseInspector = createResponseInspector;
exports.guardHost = guardHost;
const stream_1 = require("stream");
const string_decoder_1 = require("string_decoder");
const constants_1 = require("./constants");
const hostResponse_1 = require("./hostResponse");
const responseGuard_1 = require("./responseGuard");
const wireDlp_1 = require("./wireDlp");
const wireRedactor_1 = require("./wireRedactor");
/** In-flight redaction for HTTP, both proxy and middleware mode. The rules it follows are in wireDlp.ts. */
/** Same limit as JSON bodies. */
const MAX_RAW_BODY_BYTES = 1024 * 1024;
/** Longest single event of an event stream. */
const MAX_EVENT_CHARS = 1024 * 1024;
function readStream(req, limit) {
    return new Promise((resolve, reject) => {
        const chunks = [];
        let size = 0;
        const stop = () => {
            req.off("data", onData).off("end", onEnd).off("error", onError).off("close", onClose);
        };
        const fail = (status, message) => {
            stop();
            req.on("error", () => undefined);
            req.resume(); // discard the rest
            reject(Object.assign(new Error(message), { status }));
        };
        const onData = (c) => {
            size += c.length;
            if (size > limit)
                fail(413, "request entity too large");
            else
                chunks.push(c);
        };
        const onEnd = () => {
            stop();
            // The stream destroys itself right after "end": restoreBody must not run before that.
            setImmediate(() => resolve(Buffer.concat(chunks)));
        };
        const onError = () => fail(400, "the request body could not be read");
        const onClose = () => fail(400, "request aborted");
        req.on("data", onData).on("end", onEnd).on("error", onError).on("close", onClose);
    });
}
/** Makes a request body that was already read readable again, so the host app's own body parsers work. */
function restoreBody(req, bytes) {
    stream_1.Readable.call(req, { read: () => undefined });
    if (bytes.length > 0)
        req.push(bytes);
    req.push(null);
}
/** Reads a body that is not JSON. In monitor mode it is only read when that cannot affect the request. */
async function readRawBody(req, monitored) {
    const type = req.headers["content-type"];
    if (/^\s*multipart\//i.test(type ?? ""))
        return { kind: "opaque", reason: "multipart uploads cannot be scanned", bytes: null };
    if ((0, wireDlp_1.isBinaryType)(type))
        return { kind: "opaque", reason: "binary bodies cannot be scanned", bytes: null };
    const declared = Number(req.headers["content-length"] ?? Number.NaN);
    if (monitored && !(declared <= MAX_RAW_BODY_BYTES))
        return { kind: "opaque", reason: "the body is too large to scan, or its size is not known", bytes: null };
    const bytes = await readStream(req, MAX_RAW_BODY_BYTES);
    if (bytes.length === 0)
        return { kind: "opaque", reason: "", bytes };
    try {
        const decoded = (0, wireDlp_1.decodeText)(type, await (0, wireDlp_1.decompress)(bytes, req.headers["content-encoding"], MAX_RAW_BODY_BYTES));
        // Without a declared charset, bytes that are not UTF-8 are more likely a file than text.
        if (!decoded || (!/charset/i.test(type ?? "") && decoded.text !== "" && decoded.encode("\u00e9").length === 1))
            return { kind: "opaque", reason: "binary bodies cannot be scanned", bytes };
        return { kind: "text", bytes, ...decoded };
    }
    catch (err) {
        if (err instanceof wireRedactor_1.WireScanError)
            return { kind: "opaque", reason: err.message, bytes };
        throw err;
    }
}
/** Never scanned: they frame the message, or stay inside the gateway. */
const STRUCTURAL = new Set(["host", "connection", "content-length", "content-type", "content-encoding", "transfer-encoding", ...constants_1.HOP_BY_HOP]);
function scanHeaders(dlp, headers, skip) {
    const pairs = [];
    const lists = new Set();
    for (const [k, v] of Object.entries(headers)) {
        const name = k.toLowerCase();
        if (v === undefined || STRUCTURAL.has(name) || dlp.exemptHeaders.has(name) || skip(name))
            continue;
        if (Array.isArray(v))
            lists.add(name);
        for (const one of Array.isArray(v) ? v : [v])
            pairs.push([name, one]);
    }
    if (pairs.length === 0)
        return { edits: {}, findings: [] };
    // Names are not scanned: they could not be changed without changing what the header is.
    const r = (0, wireDlp_1.scanPairs)(dlp.scanner, pairs, "header", false);
    const edits = {};
    if (r.changed) {
        const touched = new Set(pairs.filter(([, v], i) => r.values[i] !== v).map(([k]) => k));
        for (const name of touched) {
            const values = pairs.flatMap(([k, v], i) => (k !== name ? [] : [r.values[i] === v ? v : (0, wireDlp_1.headerSafe)(r.values[i])]));
            edits[name] = lists.has(name) ? values : values.join(", ");
        }
    }
    return { edits, findings: r.findings };
}
/** Scans everything the agent sends: body, query values, headers and (without changing it) the path. */
function scanRequest(ctx, dlp, req, cleanPath, forwardUrl, raw) {
    const lists = [];
    let problem = null;
    let unsupported = false;
    const part = (scan) => {
        const r = (0, wireDlp_1.attempt)(scan);
        if (r.problem !== null)
            problem ?? (problem = r.problem);
        else
            lists.push(r.value.findings);
        return r.value;
    };
    let json = null;
    let rawText = null;
    if (raw.kind === "text") {
        const form = /x-www-form-urlencoded/i.test(req.headers["content-type"] ?? "");
        rawText = form
            ? (part(() => (0, wireDlp_1.redactFormText)(dlp.scanner, raw.text, "form"))?.text ?? null)
            : (part(() => dlp.scanner.text(raw.text, "$"))?.value ?? null);
    }
    else if (raw.kind === "opaque" && raw.reason) {
        problem = raw.reason;
        unsupported = true;
    }
    else if (typeof req.body === "object" && req.body !== null) {
        json = part(() => dlp.scanner.json(req.body, "$"));
    }
    const url = part(() => (0, wireDlp_1.redactUrlQuery)(dlp.scanner, forwardUrl));
    const cfg = ctx.config.load();
    const headers = part(() => scanHeaders(dlp, req.headers, (k) => constants_1.NEVER_FORWARD.has(k) || k === cfg.ssoUserHeader || k === cfg.ssoRoleHeader));
    part(() => {
        let found = dlp.scanner.text(cleanPath, "path").findings;
        for (const decoded of (0, wireDlp_1.decodedForms)(cleanPath)) {
            if (found.length > 0)
                break;
            found = dlp.scanner.text(decoded, "path").findings;
        }
        return { findings: found.map((f) => ({ ...f, path: "path (logged masked, sent unchanged)" })) };
    });
    const apply = () => {
        if (json?.changed)
            req.body = json.value;
        if (raw.kind === "text" && rawText !== null && rawText !== raw.text) {
            raw.bytes = raw.encode(rawText);
            raw.text = rawText;
            delete req.headers["content-encoding"];
            delete req.headers["transfer-encoding"];
            req.headers["content-length"] = String(raw.bytes.length);
        }
        for (const [name, value] of Object.entries(headers?.edits ?? {})) {
            req.headers[name] = value;
            // A repeated header is one joined value in req.headers, but several raw ones. Their number must
            // stay the same: Node keeps count of them for headersDistinct.
            const at = [];
            for (let i = 0; i + 1 < req.rawHeaders.length; i += 2)
                if (req.rawHeaders[i].toLowerCase() === name)
                    at.push(i + 1);
            const joined = [value].flat().join(", ");
            const each = at.map((i) => (0, wireDlp_1.headerSafe)(dlp.scanner.text(req.rawHeaders[i], "").value));
            // A match that spans several of them: everything goes into the first.
            const whole = each.join(", ") !== joined;
            at.forEach((i, k) => (req.rawHeaders[i] = whole ? (k === 0 ? joined : "") : each[k]));
        }
        if (url && url.url !== forwardUrl) {
            // Express parses req.query from req.url each time it is read.
            req.url = (0, wireDlp_1.redactUrlQuery)(dlp.scanner, req.url).url;
            req.originalUrl = (0, wireDlp_1.redactUrlQuery)(dlp.scanner, req.originalUrl).url;
        }
    };
    return { verdict: (0, wireDlp_1.judge)(dlp, "outbound", (0, wireRedactor_1.mergeFindings)(lists), problem), unsupported, forwardUrl: url?.url ?? forwardUrl, apply };
}
/** Validators and digests computed over the original bytes. */
const STALE_HEADERS = ["etag", "content-md5", "digest", "content-digest", "repr-digest", "accept-ranges"];
const one = (v) => (v === undefined ? null : String(v));
const isEventStream = (h) => /event-stream/i.test(one(h["content-type"]) ?? "");
const isEncoded = (h) => !/^\s*(?:identity\s*)?$/i.test(one(h["content-encoding"]) ?? "");
const withheldMessage = (v) => v.findings.length > 0
    ? `Response Policy Violation: the response contained sensitive data (${(0, wireDlp_1.describeWireFindings)(v.findings)}), so it was withheld.`
    : "Response Policy Violation: the response could not be scanned for sensitive data, so it was withheld.";
exports.withheldMessage = withheldMessage;
async function logInbound(audit, meta, v) {
    if (v.act === "pass")
        return;
    await audit.logRefusal({
        ...meta,
        status: v.status ?? (v.act === "block" ? "RESPONSE_BLOCKED" : "RESPONSE_SCRUBBED"),
        detail: v.detail,
        redaction: v.record,
        shadow: v.status === "WOULD_BLOCK" ? "BLOCK" : null,
    });
}
/** Response guard first, then in-flight redaction, on a complete response. */
function createResponseInspector(ctx, audit, meta, dlp) {
    return async ({ headers, body: received }) => {
        const type = one(headers["content-type"]);
        const edits = {};
        const blockedBy = (name) => ({ [name]: "blocked" });
        let body = received;
        let decoded = false;
        let problem = null;
        if (dlp && received.length > 0 && !(0, wireDlp_1.isBinaryType)(type) && isEncoded(headers)) {
            try {
                body = await (0, wireDlp_1.decompress)(received, one(headers["content-encoding"]));
                decoded = true;
            }
            catch (err) {
                if (!(err instanceof wireRedactor_1.WireScanError))
                    throw err;
                problem = err.message;
            }
        }
        let changed = false;
        const settings = ctx.settings.peek().responseGuard;
        // In monitor mode the guard sees what it always saw.
        const guard = (0, responseGuard_1.inspectResponseBody)(type, dlp?.monitored ? received : body, settings);
        if (guard.action !== "pass") {
            const summary = (0, responseGuard_1.describeFindings)(guard.findings);
            const row = { ...meta, policyMode: null };
            if (guard.action === "block") {
                await audit.logRefusal({ ...row, status: "RESPONSE_BLOCKED", detail: `response withheld: ${summary}` });
                return {
                    action: "block",
                    message: `Response Policy Violation: the upstream response contained ${summary}, so it was withheld.`,
                    violations: guard.findings,
                    headers: blockedBy("x-mont-response-guard"),
                };
            }
            await audit.logRefusal({ ...row, status: "RESPONSE_SCRUBBED", detail: `response scrubbed: ${summary}` });
            body = guard.body;
            changed = true;
            edits["x-mont-response-guard"] = "scrubbed";
        }
        if (dlp) {
            const scan = problem === null ? (0, wireDlp_1.attempt)(() => (0, wireDlp_1.scanBodyBytes)(dlp.scanner, type, body)) : { value: null, problem };
            const head = (0, wireDlp_1.attempt)(() => scanHeaders(dlp, headers, () => false));
            const verdict = (0, wireDlp_1.judge)(dlp, "inbound", (0, wireRedactor_1.mergeFindings)([scan.value?.findings ?? [], head.value?.findings ?? []]), scan.problem ?? head.problem);
            await logInbound(audit, meta, verdict);
            if (verdict.act === "block") {
                return { action: "block", message: (0, exports.withheldMessage)(verdict), violations: verdict.findings, headers: { ...clearedHeaders(head.value?.edits), ...blockedBy("x-mont-redaction") } };
            }
            if (verdict.act === "redact") {
                if (scan.value && scan.value.body !== body) {
                    body = scan.value.body;
                    changed = true;
                }
                Object.assign(edits, head.value?.edits, { "x-mont-redaction": "redacted" });
            }
        }
        if (Object.keys(edits).length === 0)
            return { action: "pass" };
        if (!changed)
            return { action: "modified", body: received, headers: edits };
        for (const h of STALE_HEADERS)
            edits[h] = null;
        if (decoded)
            edits["content-encoding"] = null;
        return { action: "modified", body, headers: edits };
    };
}
/** A withheld response must not carry the headers that were the reason for it. */
const clearedHeaders = (edits) => Object.fromEntries(Object.keys(edits ?? {}).map((k) => [k, null]));
/** Masks a running event stream one complete event at a time. Logs the first hit at once, the others in one row at the end. */
function eventFilter(res, dlp, log) {
    const decoder = new string_decoder_1.StringDecoder("utf8");
    let pending = "";
    let logged = false;
    let later = [];
    res.once("close", () => log((0, wireDlp_1.judge)(dlp, "inbound", later)));
    const scan = (events, tooLong) => {
        if (events === "" && !tooLong)
            return { out: "", stop: false };
        const r = (0, wireDlp_1.attempt)(() => {
            if (tooLong)
                throw new wireRedactor_1.WireScanError("an event is too large to scan");
            return dlp.scanner.sse(events, "$");
        });
        const verdict = (0, wireDlp_1.judge)(dlp, "inbound", r.value?.findings ?? [], r.problem);
        if (verdict.act === "block") {
            log(verdict);
            return { out: `event: error\ndata: ${JSON.stringify({ error: "Response Policy Violation", message: (0, exports.withheldMessage)(verdict) })}\n\n`, stop: true };
        }
        if (verdict.act === "redact") {
            if (logged)
                later = (0, wireRedactor_1.mergeFindings)([later, verdict.findings]);
            else
                log(verdict);
            logged = true;
        }
        return { out: r.value?.value ?? "", stop: false };
    };
    return {
        push(chunk) {
            const from = Math.max(0, pending.length - 4);
            const { events, rest } = (0, wireRedactor_1.takeSseEvents)(pending + decoder.write(chunk), from);
            pending = rest;
            return scan(events, rest.length > MAX_EVENT_CHARS);
        },
        end() {
            const rest = pending + decoder.end();
            pending = "";
            return scan(rest, false);
        },
    };
}
/** Middleware mode: installs what the response guard and redaction need on the host app's response. */
function guardHost(ctx, audit, res, meta, dlp) {
    const guardOn = ctx.settings.peek().responseGuard.enabled;
    const active = dlp?.inbound ? dlp : null;
    if (!guardOn && !active)
        return;
    const report = (v) => void logInbound(audit, meta, v).catch(() => undefined);
    if (active?.monitored && !guardOn) {
        (0, hostResponse_1.watchHostResponse)(res, (h) => !(0, wireDlp_1.isBinaryType)(one(h["content-type"])), ({ headers, body, cut }) => {
            void (async () => {
                const complete = res.writableFinished && !cut;
                let plain = body;
                let problem = cut && !isEventStream(headers) ? "the response is too large to scan" : null;
                try {
                    plain = await (0, wireDlp_1.decompress)(body, one(headers["content-encoding"]));
                }
                catch {
                    plain = Buffer.alloc(0);
                    if (complete)
                        problem = "the compressed body could not be decoded";
                }
                const scan = (0, wireDlp_1.attempt)(() => (0, wireDlp_1.scanBodyBytes)(active.scanner, one(headers["content-type"]), plain));
                const head = (0, wireDlp_1.attempt)(() => scanHeaders(active, headers, () => false));
                await logInbound(audit, meta, (0, wireDlp_1.judge)(active, "inbound", (0, wireRedactor_1.mergeFindings)([scan.value?.findings ?? [], head.value?.findings ?? []]), problem ?? scan.problem ?? head.problem));
            })().catch(() => undefined);
        });
        return;
    }
    const plan = (headers) => {
        const stream = isEventStream(headers);
        if (!active || active.monitored)
            return stream ? { mode: "pass" } : { mode: "buffer" };
        if (!stream && (guardOn || !(0, wireDlp_1.isBinaryType)(one(headers["content-type"]))))
            return { mode: "buffer" };
        // The body is not held back, so the headers are checked on their own.
        const head = (0, wireDlp_1.attempt)(() => scanHeaders(active, headers, () => false));
        const verdict = (0, wireDlp_1.judge)(active, "inbound", head.value?.findings ?? [], head.problem ?? (stream && isEncoded(headers) ? "compressed event streams cannot be scanned" : null));
        report(verdict);
        if (verdict.act === "block") {
            return { mode: "refuse", outcome: { action: "block", message: (0, exports.withheldMessage)(verdict), violations: verdict.findings, headers: { ...clearedHeaders(head.value?.edits), "x-mont-redaction": "blocked" } } };
        }
        const edits = verdict.act === "redact" ? { ...head.value?.edits, "x-mont-redaction": "redacted" } : undefined;
        return stream ? { mode: "events", edits, filter: eventFilter(res, active, report) } : { mode: "pass", edits };
    };
    (0, hostResponse_1.guardHostResponse)(res, meta.method, createResponseInspector(ctx, audit, meta, active), plan);
}
