"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.cleanPatternName = exports.DETECTOR_IDS = exports.WireScanError = exports.MAX_ALLOWLIST_PATTERNS = exports.MAX_CUSTOM_PATTERNS = exports.MAX_SCAN_DEPTH = exports.MAX_SCAN_CHARS = void 0;
exports.cardNetwork = cardNetwork;
exports.mergeFindings = mergeFindings;
exports.takeSseEvents = takeSseEvents;
exports.createWireScanner = createWireScanner;
const vm_1 = __importDefault(require("vm"));
const redactor_1 = require("./redactor");
/**
 * Detection and masking for in-flight redaction (config.json "redaction"). Pure: no I/O, no logging.
 * wireDlp.ts decides when it runs and what happens with a hit.
 *
 * How one payload is scanned:
 *   1. every string in it is collected, at any depth. Object keys count, and so does JSON encoded
 *      inside a string (MCP tools usually return their data that way).
 *   2. detectors report spans of each string. Overlapping spans become one replacement that covers
 *      all of them, so nothing between two matches is left over.
 *   3. the payload is rebuilt with the spans replaced. Untouched payloads are returned as they came.
 *
 * Findings hold the detector's name, a path and a count. Never the value, nor a part of it: keys that
 * appear in a path are masked as well.
 *
 * Every built-in pattern starts at a fixed prefix or at the edge of a run of characters, so scanning is
 * linear in the size of the input. Patterns from config.json cannot be trusted to be: they run under a
 * time limit. Whatever cannot be scanned completely throws WireScanError, and the caller withholds it.
 */
/** Characters scanned per payload. */
exports.MAX_SCAN_CHARS = 10 * 1024 * 1024;
/** Nesting levels, those of JSON inside strings included. */
exports.MAX_SCAN_DEPTH = 100;
const MAX_JSON_IN_STRING = 8;
const MAX_MATCHES = 100000;
const MAX_FINDINGS = 50;
/** Time limit for the patterns from config.json, per payload. Large payloads get a little more. */
const PATTERN_MS = 100;
exports.MAX_CUSTOM_PATTERNS = 50;
exports.MAX_ALLOWLIST_PATTERNS = 100;
/** The payload could not be scanned completely. The message never contains payload content. */
class WireScanError extends Error {
    constructor(reason) {
        super(reason);
        this.name = "WireScanError";
    }
}
exports.WireScanError = WireScanError;
/** Reports every match. Capture group 1, when a pattern has one, is context that is kept. */
function patterns(...list) {
    return (text, report) => {
        for (const re of list) {
            re.lastIndex = 0;
            for (let m = re.exec(text); m; m = re.exec(text)) {
                if (m[0] === "")
                    re.lastIndex++;
                else
                    report(m.index + (m[1]?.length ?? 0), m.index + m[0].length);
            }
        }
    };
}
// Where a token may start: not inside a longer word, but also right after an escaped line break, as in
// JSON that does not parse. The edge is what keeps the patterns linear.
const EDGE = "(?<=^|[^A-Za-z0-9_-]|\\\\[nrt])";
const token = (body, flags = "g") => new RegExp(EDGE + body, flags);
const SECRET_NAME = "(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|client[_-]?secret|(?:secret|private|access)[_-]?(?:access[_-]?)?key)";
// A value that is already masked is left alone.
const NOT_MASKED = "(?!\\[REDACTED(?::[A-Za-z0-9_ \\u2022-]{1,64})?\\](?:[\\s\"'&;,<>]|$))";
const isDigit = (code) => code >= 48 && code <= 57;
/** Digits that a card network issues, in a length it uses. Luhn is checked separately. */
function cardNetwork(d) {
    const n = d.length;
    const p2 = Number(d.slice(0, 2));
    const p3 = Number(d.slice(0, 3));
    const p4 = Number(d.slice(0, 4));
    if (d[0] === "4")
        return n === 13 || n === 16 || n === 19; // Visa
    if ((p2 >= 51 && p2 <= 55) || (p4 >= 2221 && p4 <= 2720))
        return n === 16; // Mastercard
    if (p2 === 34 || p2 === 37)
        return n === 15; // American Express
    if ((p3 >= 300 && p3 <= 305) || p2 === 36 || p2 === 38 || p2 === 39)
        return n >= 14 && n <= 19; // Diners Club
    if (p4 === 6011 || (p3 >= 644 && p3 <= 649) || p2 === 65 || p2 === 62 || (p4 >= 3528 && p4 <= 3589))
        return n >= 16 && n <= 19; // Discover, UnionPay, JCB
    return false;
}
/** Card numbers written as one run, or in groups of 3-6 digits with one space or dash between them. */
function findCards(text, report) {
    const groups = [];
    const check = () => {
        for (let i = 0; i < groups.length; i++) {
            let digits = "";
            let best = -1;
            for (let j = i; j < groups.length && digits.length < 19; j++) {
                const len = groups[j].end - groups[j].start;
                if (digits.length + len > 19 || (j > i && (len < 3 || len > 6 || groups[i].end - groups[i].start < 3 || groups[i].end - groups[i].start > 6)))
                    break;
                digits += text.slice(groups[j].start, groups[j].end);
                if (cardNetwork(digits) && (0, redactor_1.luhnValid)(digits))
                    best = j;
            }
            if (best !== -1) {
                report(groups[i].start, groups[best].end);
                i = best;
            }
        }
        groups.length = 0;
    };
    const run = /\d+/g;
    for (let m = run.exec(text); m; m = run.exec(text)) {
        const start = m.index;
        const end = start + m[0].length;
        // Part of a decimal number: never a card.
        const decimal = (text[start - 1] === "." && isDigit(text.charCodeAt(start - 2))) || (text[end] === "." && isDigit(text.charCodeAt(end + 1)));
        const last = groups[groups.length - 1];
        if (last && !(start === last.end + 1 && (text[last.end] === " " || text[last.end] === "-")))
            check();
        if (decimal)
            check();
        else
            groups.push({ start, end });
    }
    check();
}
/** Most specific first: where spans overlap, the first one names the replacement. */
const DETECTORS = [
    {
        id: "privateKey",
        name: "PRIVATE_KEY",
        hint: /PRIVATE KEY/,
        // Without its END line (cut off, or split over fields) everything after BEGIN is taken.
        find: patterns(/-----BEGIN (?:[A-Z0-9]{1,20} ){0,4}PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END (?:[A-Z0-9]{1,20} ){0,4}PRIVATE KEY(?: BLOCK)?-----|$)/g),
    },
    { id: "anthropicKey", name: "ANTHROPIC_KEY", hint: /sk-ant-/, find: patterns(token("sk-ant-[A-Za-z0-9_-]{16,}")) },
    {
        id: "openaiKey",
        name: "OPENAI_KEY",
        hint: /sk-/,
        // Real keys mix in digits or capitals; "sk-some-long-css-class-name" does not.
        find: patterns(token("sk-(?!ant-)(?=[a-z_-]*[A-Z0-9])[A-Za-z0-9_-]{20,}")),
    },
    { id: "stripeKey", name: "STRIPE_KEY", hint: /_live_|_test_|whsec_/, find: patterns(token("(?:(?:sk|rk)_(?:live|test)|pk_live)_[A-Za-z0-9]{8,}"), token("whsec_[A-Za-z0-9+/]{16,}=*")) },
    { id: "githubToken", name: "GITHUB_TOKEN", hint: /gh[pousr]_|github_pat_/, find: patterns(token("(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})")) },
    {
        id: "slackToken",
        name: "SLACK_TOKEN",
        hint: /xox|xapp-|hooks\.slack\.com/i,
        find: patterns(token("(?:xox[abeoprs]|xapp)-[A-Za-z0-9-]{10,}"), /https?:\/\/hooks\.slack\.com\/(?:services|workflows|triggers)\/[A-Za-z0-9/_-]+/gi),
    },
    { id: "awsAccessKey", name: "AWS_ACCESS_KEY", hint: /AKIA/, find: patterns(/(?<![A-Z0-9])AKIA[0-9A-Z]{16}(?![0-9A-Z])/g) },
    { id: "jwt", name: "JWT", hint: /eyJ/, find: patterns(token("eyJ[A-Za-z0-9_-]{5,}\\.[A-Za-z0-9_-]{5,}\\.[A-Za-z0-9_-]{5,}")) },
    {
        id: "bearerToken",
        name: "BEARER_TOKEN",
        hint: /bearer/i,
        find: patterns(token("(Bearer[ \\t]{1,8})(?=[A-Za-z._~+/-]*[0-9])[A-Za-z0-9._~+/-]{16,}=*", "gi")),
    },
    {
        id: "credentialAssignment",
        name: "CREDENTIAL",
        hint: new RegExp(SECRET_NAME, "i"),
        find: patterns(
        // password=hunter2, password="two words", "api_key": "abc123"
        new RegExp(`(${SECRET_NAME}["']?[ \\t]{0,4}=[ \\t]{0,4})${NOT_MASKED}[^\\s"'&;<>]{4,}`, "gi"), new RegExp(`(${SECRET_NAME}["']?[ \\t]{0,4}[:=][ \\t]{0,4}")${NOT_MASKED}[^"\\r\\n]{4,}`, "gi"), new RegExp(`(${SECRET_NAME}["']?[ \\t]{0,4}[:=][ \\t]{0,4}')${NOT_MASKED}[^'\\r\\n]{4,}`, "gi"), 
        // "password: hunter2" needs a digit, or "password: required" would match.
        new RegExp(`(${SECRET_NAME}["']?[ \\t]{0,4}:[ \\t]{0,4})${NOT_MASKED}(?=[^\\s"'&;<>,]{0,256}[0-9])[^\\s"'&;<>,]{8,}`, "gi")),
    },
    { id: "creditCard", name: "CREDIT_CARD", hint: /\d{3}/, find: findCards },
    { id: "ssn", name: "SSN", hint: /\d-\d\d-\d/, find: patterns(/(?<![\d-])(?!000|666|9\d\d)\d{3}-(?!00)\d\d-(?!0000)\d{4}(?![\d-])/g) },
    { id: "email", name: "EMAIL", hint: /@/, find: patterns(/(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}/g) },
    {
        id: "phone",
        name: "PHONE",
        hint: /\d{3}/,
        find: patterns(/(?<![\w+])\+\d(?:[\s().-]{0,2}\d){7,14}(?!\d)/g, /(?<![\w.-])(?:\(\d{3}\)[ ]?|\d{3}[-. ])\d{3}[-. ]\d{4}(?![\w-])/g),
    },
];
exports.DETECTOR_IDS = DETECTORS.map((d) => d.id);
const placeholder = (name) => `[REDACTED:${name}]`;
/** A custom pattern's name as it appears in placeholders and audit rows. */
const cleanPatternName = (name) => name.trim().replace(/[^A-Za-z0-9_-]+/g, "_").slice(0, 64);
exports.cleanPatternName = cleanPatternName;
// ---------------------------------------------------------------------------
// Patterns from config.json, under a time limit
// ---------------------------------------------------------------------------
const box = vm_1.default.createContext(Object.create(null));
const RUN = new vm_1.default.Script("run()");
/** Runs `work` (regular expressions included) for at most `ms`. */
function limited(work, ms) {
    box.run = work;
    try {
        RUN.runInContext(box, { timeout: ms });
    }
    catch (err) {
        if (err.code === "ERR_SCRIPT_EXECUTION_TIMEOUT")
            throw new WireScanError("a pattern from config.json took too long");
        throw err;
    }
    finally {
        box.run = undefined;
    }
}
class Findings {
    constructor() {
        this.byKey = new Map();
    }
    add(detector, path, count) {
        const key = `${detector}\n${path}`;
        const old = this.byKey.get(key);
        if (old)
            old.count += count;
        // Beyond the limit only the totals grow, under one entry per detector.
        else if (this.byKey.size < MAX_FINDINGS)
            this.byKey.set(key, { detector, path, count });
        else if (path !== "(more)")
            this.add(detector, "(more)", count);
        else
            this.byKey.set(key, { detector, path, count });
    }
    list() {
        return [...this.byKey.values()];
    }
}
function mergeFindings(lists) {
    const all = new Findings();
    for (const l of lists)
        for (const f of l)
            all.add(f.detector, f.path, f.count);
    return all.list();
}
const isJson = (s) => {
    try {
        JSON.parse(s);
        return true;
    }
    catch {
        return false;
    }
};
const EOL = "(?:\\r\\n|\\r(?!\\n)|\\n)";
const BLANK_LINE = new RegExp(`(${EOL}${EOL}+)`);
/** The complete events at the start of a stream buffer, and what is left. */
function takeSseEvents(buffer, from = 0) {
    let at = 0;
    const re = new RegExp(BLANK_LINE.source, "g");
    re.lastIndex = from; // everything before it is known to hold no blank line
    while (re.exec(buffer))
        at = re.lastIndex;
    return { events: buffer.slice(0, at), rest: buffer.slice(at) };
}
const isObject = (v) => typeof v === "object" && v !== null && !Array.isArray(v);
function createWireScanner(cfg) {
    const active = DETECTORS.filter((d) => cfg.detectors[d.id]);
    // Custom patterns come first: whoever wrote one expects its replacement. They were validated by config.ts.
    const custom = cfg.customPatterns.map((c) => ({ name: (0, exports.cleanPatternName)(c.name), re: new RegExp(c.regex, "g"), replacement: c.replacement ?? placeholder((0, exports.cleanPatternName)(c.name)) }));
    const allow = cfg.allowlistPatterns.map((p) => new RegExp(`^(?:${p})$`));
    const names = [...custom.map((c) => c.name), ...active.map((d) => d.name)];
    const replacements = [...custom.map((c) => c.replacement), ...active.map((d) => placeholder(d.name))];
    // Text the gateway itself put there. Exact matches only, so "[REDACTED:<a real key>]" hides nothing.
    const own = [...new Set([...replacements, ...DETECTORS.map((d) => placeholder(d.name)), redactor_1.REDACTED, redactor_1.REDACTED_CARD, redactor_1.REDACTED_SECRET])].filter((s) => s.length >= 3);
    /** Finds and masks everything in each string. Strings without a hit are not in the result. */
    function mask(strings) {
        const spans = new Map();
        let matches = 0;
        let chars = 0;
        const reporter = (text, rank) => (start, end) => {
            if (++matches > MAX_MATCHES)
                throw new WireScanError("the payload has too many matches");
            const list = spans.get(text);
            if (list)
                list.push({ start, end, rank });
            else
                spans.set(text, [{ start, end, rank }]);
        };
        const list = [...strings];
        for (const text of list) {
            chars += text.length;
            if (chars > exports.MAX_SCAN_CHARS)
                throw new WireScanError("the payload is too large to scan");
            active.forEach((d, i) => {
                if (d.hint.test(text))
                    d.find(text, reporter(text, custom.length + i));
            });
        }
        const budget = PATTERN_MS + Math.floor(chars / 20000);
        if (custom.length > 0) {
            const finders = custom.map((c) => patterns(c.re));
            limited(() => {
                for (const text of list)
                    finders.forEach((find, i) => find(text, reporter(text, i)));
            }, budget);
        }
        if (spans.size === 0)
            return new Map();
        if (allow.length > 0) {
            limited(() => {
                for (const [text, found] of spans)
                    spans.set(text, found.filter((s) => !allow.some((re) => re.test(text.slice(s.start, s.end)))));
            }, budget);
        }
        const out = new Map();
        for (const [text, found] of spans) {
            const kept = withoutOwn(text, found).sort((a, b) => a.start - b.start || b.end - a.end);
            if (kept.length === 0)
                continue;
            const hits = new Map();
            let result = "";
            let at = 0;
            let whole = false;
            for (let i = 0; i < kept.length;) {
                const { start } = kept[i];
                let { end, rank } = kept[i];
                for (i++; i < kept.length && kept[i].start < end; i++) {
                    end = Math.max(end, kept[i].end);
                    rank = Math.min(rank, kept[i].rank);
                }
                result += text.slice(at, start) + replacements[rank];
                hits.set(names[rank], (hits.get(names[rank]) ?? 0) + 1);
                whole = start === 0 && end === text.length;
                at = end;
            }
            out.set(text, { text: result + text.slice(at), hits, whole });
        }
        return out;
    }
    /** Drops spans that lie inside a placeholder, so masking twice gives the same text as masking once. */
    function withoutOwn(text, found) {
        const inside = [];
        for (const p of own)
            for (let i = text.indexOf(p); i !== -1; i = text.indexOf(p, i + p.length))
                inside.push([i, i + p.length]);
        return inside.length === 0 ? found : found.filter((s) => !inside.some(([a, b]) => s.start >= a && s.end <= b));
    }
    function scan(root, rootPath, mcp) {
        const embeddedCache = new Map();
        /** What a string holds: JSON, one JSON value per line, or (null) just text. */
        const embedded = (s, level) => {
            if (level >= MAX_JSON_IN_STRING || !/^[\uFEFF\s]*[[{]/.test(s))
                return null;
            const known = embeddedCache.get(s);
            if (known !== undefined)
                return known;
            let found = null;
            try {
                found = { kind: "json", value: JSON.parse(s.replace(/^\uFEFF/, "")) };
            }
            catch {
                // Only when every line is JSON: a private key must not be cut into lines.
                const lines = /[\r\n]/.test(s) ? s.split(/(\r\n|\r|\n)/) : [];
                if (lines.length > 0 && lines.every((l) => l.trim() === "" || isJson(l)))
                    found = { kind: "lines", lines };
            }
            embeddedCache.set(s, found);
            return found;
        };
        const binary = (o, key) => mcp && ((key === "data" && (o.type === "image" || o.type === "audio")) || (key === "blob" && typeof o.uri === "string"));
        const tooDeep = (depth) => {
            if (depth > exports.MAX_SCAN_DEPTH)
                throw new WireScanError("the payload is nested too deeply to scan");
        };
        // 1. Collect.
        const strings = new Set();
        let size = 0;
        const note = (s) => {
            size += s.length;
            if (size > exports.MAX_SCAN_CHARS)
                throw new WireScanError("the payload is too large to scan");
            if (s !== "")
                strings.add(s);
        };
        const numeric = (n) => custom.length > 0 || (Number.isSafeInteger(n) && Math.abs(n) >= 1e12);
        const collect = (v, depth, level) => {
            tooDeep(depth);
            if (typeof v === "string") {
                const e = embedded(v, level);
                if (e?.kind === "json") {
                    collect(e.value, depth + 1, level + 1);
                    note(v); // the raw text too: see hiddenByDuplicateKey
                }
                else if (e)
                    for (const line of e.lines)
                        collect(line, depth + 1, level + 1);
                else
                    note(v);
            }
            else if (typeof v === "number") {
                if (numeric(v))
                    note(String(Math.abs(v)));
            }
            else if (Array.isArray(v))
                for (const x of v)
                    collect(x, depth + 1, level);
            else if (isObject(v)) {
                for (const [k, x] of Object.entries(v)) {
                    note(k);
                    if (!(typeof x === "string" && binary(v, k)))
                        collect(x, depth + 1, level);
                }
            }
        };
        collect(root, 0, 0);
        const masked = mask(strings);
        if (masked.size === 0)
            return { value: root, changed: false, findings: [] };
        // 2. Rebuild.
        const findings = new Findings();
        const record = (m, path) => m.hits.forEach((count, name) => findings.add(name, path, count));
        const step = (path, key) => {
            const shown = (masked.get(key)?.text ?? key).replace(/[\u0000-\u001f\u007f]/g, "").slice(0, 64);
            return path.length > 200 ? path : `${path}.${shown}`;
        };
        const total = (m) => (m ? [...m.hits.values()].reduce((a, b) => a + b, 0) : 0);
        /**
         * {"a": "<secret>", "a": "x"} parses to "x", but the raw text still has the secret. More hits in the
         * text than in what it parses to: send the parsed form instead.
         */
        const hiddenByDuplicateKey = (raw, value, path) => {
            const hits = masked.get(raw);
            if (!hits)
                return null;
            const again = JSON.stringify(value);
            if (total(mask([again]).get(again)) >= total(hits))
                return null;
            record(hits, path);
            return again;
        };
        const rebuild = (v, path, level) => {
            if (typeof v === "string") {
                const e = embedded(v, level);
                if (e?.kind === "json") {
                    const next = rebuild(e.value, path, level + 1);
                    return next === e.value ? (hiddenByDuplicateKey(v, e.value, path) ?? v) : JSON.stringify(next);
                }
                if (e) {
                    const lines = e.lines.map((line) => rebuild(line, path, level + 1));
                    return lines.some((l, i) => l !== e.lines[i]) ? lines.join("") : v;
                }
                const m = masked.get(v);
                if (!m)
                    return v;
                record(m, path);
                return m.text;
            }
            if (typeof v === "number") {
                // A number can only be replaced as a whole. It becomes a string.
                const m = numeric(v) ? masked.get(String(Math.abs(v))) : undefined;
                if (!m?.whole)
                    return v;
                record(m, path);
                return m.text;
            }
            if (Array.isArray(v)) {
                let changed = false;
                const next = v.map((x, i) => {
                    const n = rebuild(x, `${path}[${i}]`, level);
                    if (n !== x)
                        changed = true;
                    return n;
                });
                return changed ? next : v;
            }
            if (isObject(v)) {
                let changed = false;
                const used = new Set();
                const entries = Object.entries(v).map(([k, x]) => {
                    const m = masked.get(k);
                    let key = k;
                    if (m) {
                        changed = true;
                        record(m, `${path}.${m.text.slice(0, 64)} (key)`);
                        key = m.text;
                        for (let n = 2; used.has(key) || (key !== k && Object.prototype.hasOwnProperty.call(v, key)); n++)
                            key = `${m.text}#${n}`;
                    }
                    used.add(key);
                    const next = typeof x === "string" && binary(v, k) ? x : rebuild(x, step(path, k), level);
                    if (next !== x)
                        changed = true;
                    return [key, next];
                });
                return changed ? Object.fromEntries(entries) : v; // fromEntries keeps a "__proto__" key a plain key
            }
            return v;
        };
        const value = rebuild(root, rootPath, 0);
        return { value, changed: value !== root, findings: findings.list() };
    }
    function sse(value, path) {
        const lists = [];
        let changed = false;
        // Blocks and the blank lines between them, alternating.
        const parts = value.split(BLANK_LINE);
        const out = parts.map((block, i) => {
            if (i % 2 === 1 || block === "")
                return block;
            const lines = block.replace(/^\uFEFF/, "").split(/\r\n|\r|\n/);
            const data = lines.filter((l) => /^data(?::|$)/.test(l)).map((l) => l.slice(5).replace(/^ /, ""));
            const body = scan(data.join("\n"), path, false);
            let other = false;
            const rest = lines.filter((l) => !/^data(?::|$)/.test(l)).map((l) => {
                const r = scan(l, path, false);
                if (r.changed)
                    other = true;
                lists.push(r.findings);
                return r.value;
            });
            lists.push(body.findings);
            if (!body.changed && !other)
                return block;
            changed = true;
            return [...rest.filter((l) => l !== ""), ...(data.length > 0 ? body.value.split("\n").map((l) => `data: ${l}`) : [])].join("\n");
        });
        return { value: changed ? out.join("") : value, changed, findings: mergeFindings(lists) };
    }
    let secrets;
    return {
        json: (value, path, opts) => scan(value, path, opts?.mcp === true),
        text: (value, path) => scan(value, path, false),
        sse,
        secretsOnly: () => (secrets ?? (secrets = createWireScanner({ ...cfg, detectors: { ...cfg.detectors, email: false, phone: false }, customPatterns: [] }))),
    };
}
