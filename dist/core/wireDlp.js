"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.isBinaryType = exports.headerSafe = exports.percentDecode = exports.isInboundFinding = exports.INBOUND_FINDING_SQL = void 0;
exports.createWireDlp = createWireDlp;
exports.describeWireFindings = describeWireFindings;
exports.judge = judge;
exports.attempt = attempt;
exports.decodedForms = decodedForms;
exports.storageRedactor = storageRedactor;
exports.scanPairs = scanPairs;
exports.redactFormText = redactFormText;
exports.redactUrlQuery = redactUrlQuery;
exports.decodeText = decodeText;
exports.decompress = decompress;
exports.scanBodyBytes = scanBodyBytes;
const util_1 = require("util");
const zlib_1 = __importDefault(require("zlib"));
const constants_1 = require("./constants");
const redactor_1 = require("./redactor");
const wireRedactor_1 = require("./wireRedactor");
const STORAGE_REFRESH_MS = 1000;
function createWireDlp(config, policyMode) {
    let source;
    let scanner;
    let exemptHeaders = new Set();
    let checkedAt = 0;
    function refresh() {
        checkedAt = Date.now();
        const cfg = config.load().redaction;
        if (cfg !== source) {
            scanner = cfg.enabled ? (0, wireRedactor_1.createWireScanner)(cfg) : undefined;
            exemptHeaders = new Set(cfg.exemptHeaders);
            source = cfg;
        }
        return cfg;
    }
    // Runs many times per request. Every request refreshes first (forRule), so a stored copy is never
    // masked with older settings than the traffic itself.
    const storage = () => {
        if (!source || Date.now() - checkedAt >= STORAGE_REFRESH_MS)
            refresh();
        return scanner ?? null;
    };
    return {
        forRule(rule) {
            const cfg = refresh();
            if (!cfg.enabled || !scanner)
                return null;
            return {
                ...cfg.directions,
                monitored: cfg.action === "monitor" || policyMode.forRule(rule) === "monitor",
                blocks: cfg.action === "block",
                scanner,
                exemptHeaders,
            };
        },
        storage,
        identity(text) {
            const s = storage();
            return s ? maskText(s.secretsOnly(), text) : text;
        },
    };
}
const PASS = { act: "pass", status: null, record: null, detail: null, findings: [] };
function describeWireFindings(findings) {
    const shown = findings.slice(0, 5).map((f) => `${f.count} ${f.detector} at ${f.path}`);
    return `${shown.join(", ")}${findings.length > shown.length ? `, +${findings.length - shown.length} more` : ""}`;
}
/** `problem`: why something could not be scanned. It is treated like a hit under action "block". */
function judge(run, direction, findings, problem = null) {
    if (findings.length === 0 && problem === null)
        return PASS;
    const stops = run.blocks || problem !== null;
    const act = run.monitored ? "would" : stops ? "block" : "redact";
    const action = run.monitored ? (stops ? "would_block" : "would_redact") : stops ? "blocked" : "redacted";
    const what = [findings.length > 0 ? describeWireFindings(findings) : "", problem ? `not scannable: ${problem}` : ""].filter(Boolean).join("; ");
    return {
        act,
        status: run.monitored ? (stops ? "WOULD_BLOCK" : "WOULD_REDACT") : null,
        // "direction" comes first: INBOUND_FINDING_SQL looks for it.
        record: JSON.stringify({ direction, action, findings, ...(problem ? { problem } : {}) }),
        detail: `redaction ${action.replace("_", " ")} (${direction}): ${what}`,
        findings,
    };
}
/**
 * SQL condition: the row reports a finding in a response. Such a row comes on top of the request's own
 * row, so it must not be counted as another request.
 */
exports.INBOUND_FINDING_SQL = `COALESCE(redaction, '') LIKE '{"direction":"inbound"%'`;
const isInboundFinding = (redaction) => (redaction ?? "").startsWith('{"direction":"inbound"');
exports.isInboundFinding = isInboundFinding;
/** Runs a scan; what could not be scanned comes back as `problem`. Other errors are thrown. */
function attempt(scan) {
    try {
        return { value: scan(), problem: null };
    }
    catch (err) {
        if (err instanceof wireRedactor_1.WireScanError)
            return { value: null, problem: err.message };
        if (err instanceof RangeError)
            return { value: null, problem: "the payload is too complex to scan" };
        throw err;
    }
}
// ---------------------------------------------------------------------------
// Stored copies
// ---------------------------------------------------------------------------
function maskText(scanner, text) {
    return attempt(() => scanner.text(text, "$").value).value ?? redactor_1.REDACTED;
}
/** Rounds of percent-encoding looked through: a value inside a URL inside a query is encoded twice. */
const MAX_DECODE_ROUNDS = 4;
/**
 * Undoes one round of percent-encoding, "+" as space. Never gives up on the whole text because of one
 * broken escape, as decodeURIComponent does: servers that are less strict would still read the rest.
 */
const percentDecode = (s) => s.replace(/\+/g, " ").replace(/(?:%[0-9a-f]{2})+/gi, (run) => Buffer.from(run.replace(/%/g, ""), "hex").toString("utf8"));
exports.percentDecode = percentDecode;
/** The text after each further round of decoding, up to MAX_DECODE_ROUNDS. */
function* decodedForms(text) {
    let now = text;
    for (let i = 0; i < MAX_DECODE_ROUNDS && /%[0-9a-f]{2}/i.test(now); i++)
        yield (now = (0, exports.percentDecode)(now));
}
/** The audit redactor, preceded by the wire detectors while redaction is enabled. */
function storageRedactor(base, scanner) {
    /** Masks a value that is percent-encoded, as often as it is. Other text comes back as it is. */
    function encoded(s, value) {
        let out = value;
        // A path or URL can hold a value percent-encoded. If it does, the decoded form is what gets stored.
        let now = value;
        for (let round = 0; round < MAX_DECODE_ROUNDS && /%[0-9a-f]{2}/i.test(now); round++) {
            const decoded = (0, exports.percentDecode)(now);
            now = maskText(s, decoded);
            if (now !== decoded)
                out = now.replace(/[\u0000-\u001f\u007f]/g, "");
        }
        return out;
    }
    /** encoded() for every string in a JSON value, such as query parameters that Express decoded only once. */
    function encodedIn(s, value) {
        if (typeof value === "string")
            return encoded(s, value);
        if (Array.isArray(value))
            return value.map((v) => encodedIn(s, v));
        if (typeof value !== "object" || value === null)
            return value;
        return Object.fromEntries(Object.entries(value).map(([k, v]) => [encoded(s, k), encodedIn(s, v)]));
    }
    function text(value) {
        const s = scanner();
        return base.text(s ? encoded(s, maskText(s, value)) : value);
    }
    function json(value) {
        const s = scanner();
        if (!s)
            return base.json(value);
        const r = attempt(() => {
            const masked = s.json(value, "$").value;
            return /%[0-9a-f]{2}/i.test(JSON.stringify(masked) ?? "") ? encodedIn(s, masked) : masked;
        });
        return r.problem === null ? base.json(r.value) : redactor_1.REDACTED;
    }
    return {
        text,
        json,
        headers(headers) {
            const s = scanner();
            if (!s)
                return base.headers(headers);
            return base.headers(Object.fromEntries(Object.entries(headers).map(([k, v]) => [k, v === undefined ? v : text(Array.isArray(v) ? v.join(", ") : v)])));
        },
        jsonText(value) {
            if (value === null || !scanner())
                return base.jsonText(value);
            let parsed;
            try {
                parsed = JSON.parse(value);
            }
            catch {
                return text(value);
            }
            return JSON.stringify(json(parsed));
        },
    };
}
/** Scans "name: value" pairs in one go. Findings are reported as "<label>.<name>". */
function scanPairs(scanner, pairs, label, scanNames = true) {
    const r = scanner.json(scanNames ? pairs : pairs.map(([, v]) => ["", v]), "");
    const out = r.value.map(([n, v], i) => [scanNames ? n : pairs[i][0], v]);
    const findings = r.findings.map((f) => {
        const m = /^\[(\d+)\]\[[01]\](.*)$/.exec(f.path);
        return m ? { ...f, path: `${label}.${out[Number(m[1])][0].replace(/[\u0000-\u001f\u007f]/g, "").slice(0, 64)}${m[2]}` } : f;
    });
    return { names: out.map((p) => p[0]), values: out.map((p) => p[1]), changed: r.changed, findings: (0, wireRedactor_1.mergeFindings)([findings]) };
}
/** "a=1&b=2": query strings and form bodies. Pairs without a finding keep their exact spelling. */
function redactFormText(scanner, text, label) {
    if (text === "")
        return { text, findings: [] };
    const raw = text.split("&");
    const pairs = raw.map((p) => {
        const eq = p.indexOf("=");
        return eq === -1 ? [(0, exports.percentDecode)(p), ""] : [(0, exports.percentDecode)(p.slice(0, eq)), (0, exports.percentDecode)(p.slice(eq + 1))];
    });
    const r = scanPairs(scanner, pairs, label);
    // Values that are still encoded, such as a URL with a query of its own. They are only replaced (by
    // their decoded, masked form) when something is found.
    let deeper = r.names.map((n, i) => [n, r.values[i]]);
    for (let round = 0; round < MAX_DECODE_ROUNDS; round++) {
        const at = deeper.flatMap((p, i) => (/%[0-9a-f]{2}/i.test(p[0] + " " + p[1]) ? [i] : []));
        if (at.length === 0)
            break;
        const next = at.map((i) => [(0, exports.percentDecode)(deeper[i][0]), (0, exports.percentDecode)(deeper[i][1])]);
        const d = scanPairs(scanner, next, label);
        const forward = deeper.map(() => ["", ""]);
        at.forEach((i, k) => {
            if (d.names[k] !== next[k][0])
                r.names[i] = d.names[k];
            if (d.values[k] !== next[k][1])
                r.values[i] = d.values[k];
            forward[i] = [d.names[k], d.values[k]];
        });
        if (d.changed) {
            r.changed = true;
            r.findings = (0, wireRedactor_1.mergeFindings)([r.findings, d.findings]);
        }
        deeper = forward;
    }
    if (!r.changed)
        return { text, findings: r.findings };
    const next = raw.map((p, i) => {
        if (r.names[i] === pairs[i][0] && r.values[i] === pairs[i][1])
            return p;
        return encodeURIComponent(r.names[i]) + (p.includes("=") ? `=${encodeURIComponent(r.values[i])}` : "");
    });
    return { text: next.join("&"), findings: r.findings };
}
/** The URL with its query values masked. The path is never changed: it says what the request is. */
function redactUrlQuery(scanner, url) {
    const q = url.indexOf("?");
    if (q === -1)
        return { url, findings: [] };
    const r = redactFormText(scanner, url.slice(q + 1), "query");
    return { url: url.slice(0, q + 1) + r.text, findings: r.findings };
}
/** A masked header value is still a valid header value. */
const headerSafe = (v) => v.replace(/[^\t\x20-\x7e\x80-\xff]/g, "?");
exports.headerSafe = headerSafe;
const BINARY_TYPE = /^(?:image|audio|video|font|model)\/|^application\/(?:octet-stream|pdf|zip|gzip|x-gzip|x-tar|x-7z-compressed|x-rar-compressed|vnd\.rar|x-bzip2?|zstd|java-archive|wasm|msword|vnd\.ms-|vnd\.openxmlformats|vnd\.oasis\.opendocument|x-protobuf|protobuf|grpc|cbor|msgpack|x-msgpack|vnd\.apache\.)/i;
/** Types whose bytes are not text. Bodies of these types are never read or changed. */
const isBinaryType = (contentType) => BINARY_TYPE.test((contentType ?? "").trim());
exports.isBinaryType = isBinaryType;
/** Body bytes as text that encodes back to the same bytes, or null when they are not text. */
function decodeText(contentType, body) {
    const charset = /charset\s*=\s*"?([^\s;"]+)/i.exec(contentType ?? "")?.[1].toLowerCase() ?? "";
    const bom = body.length >= 2 ? body.readUInt16BE(0) : 0;
    if (/^utf-?16|^ucs-?2/.test(charset) || bom === 0xfffe || bom === 0xfeff) {
        if (body.length % 2 !== 0)
            return null;
        if (/be$/.test(charset) || bom === 0xfeff)
            return { text: Buffer.from(body).swap16().toString("utf16le"), encode: (t) => Buffer.from(t, "utf16le").swap16() };
        return { text: body.toString("utf16le"), encode: (t) => Buffer.from(t, "utf16le") };
    }
    if (body.includes(0))
        return null;
    const utf8 = body.toString("utf8");
    if (Buffer.from(utf8, "utf8").equals(body))
        return { text: utf8, encode: (t) => Buffer.from(t, "utf8") };
    // Any other charset in use is a superset of ASCII, which is all the detectors look for.
    return { text: body.toString("latin1"), encode: (t) => Buffer.from(t, "latin1") };
}
const gunzip = (0, util_1.promisify)(zlib_1.default.gunzip);
const inflate = (0, util_1.promisify)(zlib_1.default.inflate);
const inflateRaw = (0, util_1.promisify)(zlib_1.default.inflateRaw);
const unbrotli = (0, util_1.promisify)(zlib_1.default.brotliDecompress);
const zstdDecompress = zlib_1.default.zstdDecompress; // Node 22.15 and later
/** Undoes Content-Encoding, up to `max` bytes. Throws WireScanError when it cannot. */
async function decompress(body, contentEncoding, max = constants_1.MAX_UPSTREAM_BYTES) {
    let out = body;
    const codings = (contentEncoding ?? "").toLowerCase().split(",").map((c) => c.trim()).filter((c) => c !== "" && c !== "identity");
    if (codings.length > 3)
        throw new wireRedactor_1.WireScanError("the body has too many content encodings");
    const options = { maxOutputLength: max };
    for (const coding of codings.reverse()) {
        try {
            if (coding === "gzip" || coding === "x-gzip")
                out = await gunzip(out, options);
            else if (coding === "br")
                out = await unbrotli(out, options);
            // "deflate" is zlib data by the standard, raw deflate data from some servers.
            else if (coding === "deflate")
                out = (out[0] & 0x0f) === 8 && out.length > 1 && out.readUInt16BE(0) % 31 === 0 ? await inflate(out, options) : await inflateRaw(out, options);
            else if (coding === "zstd" && typeof zstdDecompress === "function")
                out = await (0, util_1.promisify)(zstdDecompress)(out, options);
            else
                throw new wireRedactor_1.WireScanError("the body has a content encoding the gateway cannot decode");
        }
        catch (err) {
            if (err instanceof wireRedactor_1.WireScanError)
                throw err;
            if (err.code === "ERR_BUFFER_TOO_LARGE")
                throw new wireRedactor_1.WireScanError("the decompressed body is too large to scan");
            throw new wireRedactor_1.WireScanError("the compressed body could not be decoded");
        }
    }
    return out;
}
/** Scans decompressed body bytes. `body` in the result is the input itself when nothing was found. */
function scanBodyBytes(scanner, contentType, body) {
    if (body.length === 0 || (0, exports.isBinaryType)(contentType))
        return { body, findings: [] };
    const decoded = decodeText(contentType, body);
    const type = (contentType ?? "").toLowerCase();
    if (!decoded) {
        if (/^text\/|json|xml|javascript|x-www-form-urlencoded/.test(type))
            throw new wireRedactor_1.WireScanError("the body claims to be text but is not");
        return { body, findings: [] };
    }
    if (type.includes("x-www-form-urlencoded")) {
        const r = redactFormText(scanner, decoded.text, "form");
        return { body: r.text === decoded.text ? body : decoded.encode(r.text), findings: r.findings };
    }
    const r = type.includes("event-stream") ? scanner.sse(decoded.text, "$") : scanner.text(decoded.text, "$");
    return { body: r.changed ? decoded.encode(r.value) : body, findings: r.findings };
}
