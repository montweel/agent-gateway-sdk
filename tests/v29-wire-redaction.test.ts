/**
 * v2.3 in-flight redaction: detectors, configuration, MCP and HTTP in both directions, block and
 * monitor, the audit record, and that no planted secret ever reaches disk, exports or the console.
 */
import assert from "assert/strict";
import crypto from "crypto";
import fs from "fs";
import http from "http";
import path from "path";
import readline from "readline";
import { PassThrough } from "stream";
import { after, describe, test } from "node:test";
import zlib from "zlib";
import express from "express";
import type { Express, Request, Response } from "express";
import sqlite3 from "sqlite3";
import { ADMIN_TOKEN, closeServer, fakeSlack, fakeTelegram, listen, makeHarness, onCleanup, postJson, runCleanups, sqliteAll, sqliteGet, sqliteRun, tempDir, waitFor } from "./helpers";
import type { Harness } from "./helpers";
import { GENESIS_HASH, computeRowHash, createMcpHttpProxy, createWireScanner, startMcpStdioProxy } from "../src/gateway";
import type { RedactionConfig, Rules } from "../src/gateway";
import { createConfigStore, parseRedaction } from "../src/core/config";
import { DEFAULT_CONFIG } from "../src/core/constants";
import { createDatabase } from "../src/core/db";
import { decompress, redactFormText } from "../src/core/wireDlp";
import { takeSseEvents } from "../src/core/wireRedactor";

after(runCleanups);

// Put together at run time, so that secret scanners do not flag this file.
const j = (...parts: string[]): string => parts.join("");
const AWS = j("AKIA", "IOSFODNN7EXAMPLE");
const OPENAI = j("sk-", "proj-abc123DEF456ghi789JKL0");
const ANTHROPIC = j("sk-", "ant-api03-abcdefghij0123456789");
const STRIPE = j("sk_", "live_51H8abcdEFGHijklMNOP");
const GITHUB = j("ghp_", "0123456789abcdefghijABCDEFGHIJ012345");
const SLACK = j("xoxb-", "123456789012-abcdefABCDEF");
const JWT = j("eyJ", "hbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.SflKxwRJSMeKKF2QT4fw");
const PEM = j("-----BEGIN RSA ", "PRIVATE KEY-----\nMIIEpAIBAAKCAQEA7bq\nq83vEjRWeJASNFZ4\n-----END RSA ", "PRIVATE KEY-----");
const CARD = j("4111 1111", " 1111 1111");
const CARD_DIGITS = CARD.replace(/ /g, "");
const SSN = j("123-45", "-6789");
const PLANTED = [AWS, OPENAI, ANTHROPIC, STRIPE, GITHUB, SLACK, JWT, CARD, CARD_DIGITS, SSN];
/** What must not turn up anywhere: also the lines of the private key. */
const ALL = [...PLANTED, "MIIEpAIBAAKCAQEA7bq", "q83vEjRWeJASNFZ4"];

const settings = (over: Record<string, unknown> = {}): RedactionConfig => {
  const r = parseRedaction({ enabled: true, ...over });
  assert.deepEqual(r.problems, []);
  return r.config;
};
const scanner = (over: Record<string, unknown> = {}) => createWireScanner(settings(over));
const mask = (text: string, over?: Record<string, unknown>): string => scanner(over).text(text, "$").value;

describe("Detectors", () => {
  test("every secret type is replaced by its own placeholder, inside surrounding text", () => {
    for (const [value, name] of [
      [AWS, "AWS_ACCESS_KEY"],
      [OPENAI, "OPENAI_KEY"],
      [ANTHROPIC, "ANTHROPIC_KEY"],
      [STRIPE, "STRIPE_KEY"],
      [j("rk_", "live_51H8abcdEFGH"), "STRIPE_KEY"],
      [j("pk_", "live_51H8abcdEFGH"), "STRIPE_KEY"],
      [GITHUB, "GITHUB_TOKEN"],
      [j("gho_", "0123456789abcdefghijABCDEFGHIJ012345"), "GITHUB_TOKEN"],
      [j("github_", "pat_11ABCDEFG0abcdefghijkl_mnop"), "GITHUB_TOKEN"],
      [SLACK, "SLACK_TOKEN"],
      [JWT, "JWT"],
      [PEM, "PRIVATE_KEY"],
      [CARD, "CREDIT_CARD"],
      [SSN, "SSN"],
    ] as const) {
      const r = scanner().text(`before "${value}", after`, "$");
      assert.equal(r.value, `before "[REDACTED:${name}]", after`, name);
      assert.deepEqual(r.findings, [{ detector: name, path: "$", count: 1 }]);
    }
    assert.equal(mask(`Authorization: Bearer abcdef0123456789abcdef`), "Authorization: Bearer [REDACTED:BEARER_TOKEN]");
    assert.equal(mask(`password=hunter2!x&user=bob`), "password=[REDACTED:CREDENTIAL]&user=bob");
    assert.equal(mask(`api_key: "abc def"`), `api_key: "[REDACTED:CREDENTIAL]"`);
    assert.equal(mask(PEM.split("-----END")[0]), "[REDACTED:PRIVATE_KEY]", "a cut-off key");
  });

  test("ordinary text is left alone", () => {
    for (const text of [
      "sk-learn-is-a-python-library-name",
      "The password: required field",
      "Bearer of good news and more words",
      "token AKIA short",
      "order 1234567890123456",
      "timestamp 1735128000000",
      "0.4111111111111111",
      "2024-12-25 555-1234",
      "000-12-3456 and 666-12-3456",
      "jane@example.com +1 415 555 0100",
    ])
      assert.equal(mask(text), text);
  });

  test("cards need a valid Luhn checksum and a card network's number range", () => {
    for (const card of [CARD, CARD_DIGITS, j("5555-5555", "-5555-4444"), j("3782 822463", " 10005"), j("60111111", "11111117")]) assert.equal(mask(`pay ${card} now`), "pay [REDACTED:CREDIT_CARD] now", card);
    assert.equal(mask("order 4111111111111112"), "order 4111111111111112", "a 16-digit order ID");
    assert.equal(mask(`order 1234567890123456, card ${CARD}, zip 94105`), "order 1234567890123456, card [REDACTED:CREDIT_CARD], zip 94105");
    assert.equal(mask(`ref 77 ${CARD}`), "ref 77 [REDACTED:CREDIT_CARD]", "a number right before it");
    const r = scanner().json({ order_id: 4111111111111112, card: Number(CARD_DIGITS) }, "$");
    assert.deepEqual(r.value, { order_id: 4111111111111112, card: "[REDACTED:CREDIT_CARD]" });
  });

  test("emails and phones are off by default and can be switched on; any detector can be switched off", () => {
    const text = `mail jane@example.com or call +1 415 555 0100 / (415) 555-0100, ${AWS}`;
    assert.equal(mask(text), "mail jane@example.com or call +1 415 555 0100 / (415) 555-0100, [REDACTED:AWS_ACCESS_KEY]");
    assert.equal(
      mask(text, { detectors: { email: true, phone: true, awsAccessKey: false } }),
      `mail [REDACTED:EMAIL] or call [REDACTED:PHONE] / [REDACTED:PHONE], ${AWS}`
    );
  });

  test("custom patterns use a literal replacement; the allowlist must match the whole value", () => {
    const over = { customPatterns: [{ name: "EMPLOYEE_ID", regex: "EMP-\\d{6}", replacement: "<$&>" }, { name: "TICKET", regex: "TCK-\\d+" }], allowlistPatterns: [j("sk_", "test_.*"), "AKIA"] };
    assert.equal(mask("EMP-123456 TCK-9", over), "<$&> [REDACTED:TICKET]");
    assert.equal(mask(j("sk_", "test_abcdefgh1234"), over), j("sk_", "test_abcdefgh1234"));
    assert.equal(mask(AWS, over), "[REDACTED:AWS_ACCESS_KEY]", "a partial allowlist match does not count");
  });

  test("masking twice gives the same result, and a placeholder cannot hide a secret", () => {
    const all = `${PLANTED.join(" ")} ${PEM} password=${STRIPE} Bearer ${JWT}`;
    const once = mask(all);
    for (const s of ALL) assert.ok(!once.includes(s));
    assert.equal(mask(once), once);
    assert.equal(mask(`[REDACTED:${AWS}]`), "[REDACTED:[REDACTED:AWS_ACCESS_KEY]]");
  });

  test("overlapping matches leave nothing behind", () => {
    const out = mask(`password="${AWS} ${CARD} tail"`);
    assert.equal(out, 'password="[REDACTED:AWS_ACCESS_KEY]"');
  });

  test("JSON is walked at any depth, through JSON in strings, keys included, and stays valid", () => {
    const input = { a: [{ note: `key ${AWS}` }], [AWS]: 1, text: JSON.stringify({ rows: [{ s: SSN }] }), n: 5, nil: null, ok: "x" };
    const r = scanner().json(input, "$");
    assert.deepEqual(r.value, { a: [{ note: "key [REDACTED:AWS_ACCESS_KEY]" }], "[REDACTED:AWS_ACCESS_KEY]": 1, text: '{"rows":[{"s":"[REDACTED:SSN]"}]}', n: 5, nil: null, ok: "x" });
    assert.deepEqual(r.findings, [
      { detector: "AWS_ACCESS_KEY", path: "$.a[0].note", count: 1 },
      { detector: "AWS_ACCESS_KEY", path: "$.[REDACTED:AWS_ACCESS_KEY] (key)", count: 1 },
      { detector: "SSN", path: "$.text.rows[0].s", count: 1 },
    ]);
    const clean = { a: 1 };
    assert.equal(scanner().json(clean, "$").value, clean, "untouched payloads are the same object");
    assert.equal(mask(`{"a":"${AWS}","a":"x"}`), '{"a":"x"}', "a value hidden by a duplicate key");
    assert.equal(mask(`{"password" : "hunter22"}`), `{"password" : "hunter22"}`, "field names alone do not redact on the wire");
    assert.equal(mask(`{"a":"${AWS}"}\n{"b":1}\n`), '{"a":"[REDACTED:AWS_ACCESS_KEY]"}\n{"b":1}\n', "one JSON value per line");
    assert.ok(!mask(`[log]\n${PEM}`).includes("MIIE"), "a key after a line that looks like JSON");
  });

  test("event streams: complete events only, any line ending, data over several lines", () => {
    assert.deepEqual(takeSseEvents("data: a\r\ndata: b\r\n\r\ndata: c\r\n"), { events: "data: a\r\ndata: b\r\n\r\n", rest: "data: c\r\n" });
    assert.equal(scanner().sse(`event: m\ndata: {"k":\ndata: "${AWS}"}\n\ndata: ok\n\n`, "$").value, 'event: m\ndata: {"k":"[REDACTED:AWS_ACCESS_KEY]"}\n\ndata: ok\n\n');
  });

  test("size, depth and pattern run time are limited, and exceeding a limit is an error, not a pass", () => {
    let deep: unknown = AWS;
    for (let i = 0; i < 200; i++) deep = [deep];
    assert.throws(() => scanner().json(deep, "$"), /nested too deeply/);
    assert.throws(() => scanner().text("x".repeat(10 * 1024 * 1024 + 1), "$"), /too large/);
    const slow = scanner({ customPatterns: [{ name: "SLOW", regex: "(a|a)*b".replace("*", "{1,60}") }] });
    const t = Date.now();
    assert.throws(() => slow.text(`${"a".repeat(50)}c`, "$"), /took too long/);
    assert.ok(Date.now() - t < 2_000);
  });

  test("built-in patterns stay fast on input made to slow them down", () => {
    const n = 400_000;
    for (const evil of ["sk-", "a", "4111 ", "eyJaaaaa.", "password=", "password ", "-----BEGIN PRIVATE KEY-----", "a@a.", "+1 ", "1-", "Bearer ", "xoxb-", "{", '"']) {
      const t = Date.now();
      try {
        scanner({ detectors: { email: true, phone: true } }).text(evil.repeat(Math.ceil(n / evil.length)), "$");
      } catch (err) {
        assert.match(String(err), /too many matches|nested/);
      }
      assert.ok(Date.now() - t < 3_000, `${JSON.stringify(evil)} took ${Date.now() - t} ms`);
    }
  });
});

/** Every byte percent-encoded. */
const enc = (s: string): string => [...Buffer.from(s)].map((b) => `%${b.toString(16).padStart(2, "0")}`).join("");
/** Encodings that must not get a secret past the detectors: [spelling, what a lenient server reads]. */
const ENCODED: Array<[string, string]> = [
  [enc(AWS), "AWS_ACCESS_KEY"],
  [enc(OPENAI), "OPENAI_KEY"],
  ["123%2D45%2d6789", "SSN"],
  [encodeURIComponent(PEM), "PRIVATE_KEY"],
  [encodeURIComponent(PEM).replace(/%20/g, "+"), "PRIVATE_KEY"],
  [`${enc(AWS)}%zz`, "AWS_ACCESS_KEY"], // one broken escape
  [`100%+${enc(SSN)}`, "SSN"],
  [`%ff+${enc(AWS)}`, "AWS_ACCESS_KEY"], // not UTF-8
  [encodeURIComponent(enc(AWS)), "AWS_ACCESS_KEY"], // twice
  [encodeURIComponent(`https://x.test/?s=${enc(SSN)}`), "SSN"], // a URL in a parameter
];

describe("Encodings", () => {
  test("query and form values are decoded before detection, whatever the spelling", () => {
    for (const [value, name] of ENCODED) {
      for (const text of [`a=1&k=${value}&b=%7E`, `${value}=v`]) {
        const r = redactFormText(scanner(), text, "form");
        assert.deepEqual(r.findings.map((f) => f.detector), [name], text);
        assert.ok(decodeURIComponent(r.text).includes(`[REDACTED:${name}]`), r.text);
      }
      assert.match(redactFormText(scanner(), `a=%7e&k=${value}`, "form").text, /^a=%7e&k=/, "other pairs keep their spelling");
    }
    const mixed = redactFormText(scanner(), `k=${SSN}+${encodeURIComponent(enc(AWS))}`, "form");
    assert.equal(decodeURIComponent(mixed.text), "k=[REDACTED:SSN] [REDACTED:AWS_ACCESS_KEY]", "two values at different depths");
    for (const clean of ["a=100%&b=%zz&c=%2541", "a=%ff%fe", "next=https%3A%2F%2Fx%2F%3Fq%3Da%2520b"]) assert.equal(redactFormText(scanner(), clean, "form").text, clean);
  });

  test("a small compressed bomb is stopped at the limit, not after it was inflated", async () => {
    const zeros = Buffer.alloc(128 << 20);
    const bombs: Array<[string, Buffer]> = [
      ["gzip", Buffer.concat(Array<Buffer>(64).fill(zlib.gzipSync(zeros.subarray(0, 16 << 20))))], // 1 GB
      ["br", zlib.brotliCompressSync(zeros, { params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 1 } })],
      ["deflate", zlib.deflateSync(zeros, { level: 1 })],
      ["deflate", zlib.deflateRawSync(zeros, { level: 1 })],
      ["gzip, gzip", zlib.gzipSync(zlib.gzipSync(zeros, { level: 1 }))],
    ];
    for (const [coding, bomb] of bombs) {
      const before = process.memoryUsage().arrayBuffers;
      let peak = 0;
      const timer = setInterval(() => (peak = Math.max(peak, process.memoryUsage().arrayBuffers - before)), 1);
      await assert.rejects(decompress(bomb, coding), /too large to scan/, coding);
      clearInterval(timer);
      assert.ok(peak < 48 << 20, `${coding}: ${peak >> 20} MB in memory`);
    }
  });
});

describe("Configuration", () => {
  test("off by default; bad values are reported and fall back to more protection", () => {
    assert.equal(parseRedaction(undefined).config.enabled, false);
    const r = parseRedaction({
      enabled: "yes",
      action: "allow",
      directions: { inbound: 0 },
      detectors: { jwt: "x", nope: true },
      customPatterns: [{ name: "BAD", regex: "(" }, { name: "REDOS", regex: "(a+)+$" }, { name: "GOOD", regex: "G-\\d+" }],
      allowlistPatterns: ["["],
    });
    assert.equal(r.problems.length, 8, r.problems.join("\n"));
    assert.deepEqual([r.config.enabled, r.config.action, r.config.directions.inbound, r.config.detectors.jwt], [true, "redact", true, true]);
    assert.deepEqual(r.config.customPatterns, [{ name: "GOOD", regex: "G-\\d+" }]);
    assert.deepEqual(r.config.allowlistPatterns, []);
    assert.equal(parseRedaction("on").config.enabled, true);
  });

  test("a config.json that stops parsing keeps the last good redaction settings", (t) => {
    t.mock.method(console, "error", () => undefined);
    const dir = tempDir();
    onCleanup(async () => fs.rmSync(dir, { recursive: true, force: true }));
    const file = path.join(dir, "config.json");
    fs.writeFileSync(file, "{ broken");
    assert.equal(createConfigStore(file, {}).load().redaction.enabled, true, "unreadable at startup: on");
    fs.writeFileSync(file, JSON.stringify({ redaction: { enabled: true, action: "block" } }));
    const store = createConfigStore(file, {});
    assert.equal(store.load().redaction.action, "block");
    fs.writeFileSync(file, '{ "redaction": { "enabled": true, ');
    assert.deepEqual([store.load().redaction.enabled, store.load().redaction.action], [true, "block"]);
    fs.writeFileSync(file, "{}");
    assert.equal(store.load().redaction.enabled, false);
  });

  test("a malformed config.json is reported loudly, without quoting it, and is never overwritten", async (t) => {
    const printed = t.mock.method(console, "error", () => undefined);
    const dir = tempDir();
    onCleanup(async () => fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }));
    const file = path.join(dir, "config.json");
    for (const [text, problem] of [
      ['{ "requireAgentApiKey": true "adminToken": "hunter2-admin" }', /Problem: .*JSON/],
      ['{ "adminToken": hunter2-admin }', /Problem: Unexpected token/],
      ["[]", /must contain one JSON object/],
    ] as const) {
      printed.mock.resetCalls();
      fs.writeFileSync(file, text);
      const store = createConfigStore(file, {});
      const cfg = store.load();
      assert.equal(cfg.redaction.enabled, true, "in-flight redaction fails safe");
      const out = printed.mock.calls.map((c) => c.arguments.join(" ")).join("\n");
      assert.match(out, /CONFIG ERROR: config\.json is not valid JSON/);
      assert.ok(out.includes(file));
      assert.match(out, problem);
      assert.ok(!out.includes("hunter2"), out);
      assert.throws(() => store.save({ ...cfg, targetUrl: "http://127.0.0.1:1" }), /not valid JSON, so it was not changed/);
      assert.equal(fs.readFileSync(file, "utf8"), text);
    }

    // A gateway starts with it (default deny stays), and says so at startup.
    printed.mock.resetCalls();
    fs.writeFileSync(file, "{ broken");
    const h = await makeHarness({ rules: { "POST /api/x": { mode: "ALLOW", description: "" } }, dir });
    assert.match(printed.mock.calls.map((c) => c.arguments.join(" ")).join("\n"), /CONFIG ERROR/);
    assert.equal((await postJson(`${h.base}/api/other`, {})).status, 403);
    await h.close();
  });

  test("POST /config can switch on request scanning alone (the dashboard's Request Secret Guard)", async () => {
    const h = await makeHarness({ rules: { "POST /api/x": { mode: "ALLOW", description: "" } } });
    const set = (redaction: unknown) => h.admin("POST", "/config", { redaction });
    assert.equal((await set({ enabled: true, directions: { outbound: true, inbound: false }, action: "redact" })).status, 200);
    assert.equal((await postJson(`${h.base}/api/x`, { k: AWS })).status, 200);
    assert.deepEqual(h.hits[0].body, { k: "[REDACTED:AWS_ACCESS_KEY]" });
    assert.equal((await set({ enabled: true, directions: { outbound: true, inbound: false }, action: "block" })).status, 200);
    assert.equal((await postJson(`${h.base}/api/x`, { k: AWS })).status, 403);
    assert.equal((await set({ enabled: false, action: "block" })).status, 200);
    assert.equal((await postJson(`${h.base}/api/x`, { k: AWS })).status, 200);
    assert.deepEqual(h.hits[1].body, { k: AWS });
  });

  test("POST /config validates, keeps omitted keys and only writes the section when it changed", async () => {
    const h = await makeHarness({ rules: {} });
    const saved = () => JSON.parse(fs.readFileSync(path.join(h.dir, "config.json"), "utf8"));
    assert.equal((await h.admin("POST", "/config", { rateLimitPerMinute: 500 })).status, 200);
    assert.equal("redaction" in saved(), false);
    const bad = await h.admin("POST", "/config", { redaction: { customPatterns: [{ name: "X", regex: "(" }] } });
    assert.equal(bad.status, 400);
    assert.match(bad.data.message, /customPatterns\[0\]\.regex is not a valid/);
    assert.equal((await h.admin("POST", "/config", { redaction: { action: "drop" } })).status, 400);
    const ok = await h.admin("POST", "/config", { redaction: { enabled: true, detectors: { email: true } } });
    assert.equal(ok.status, 200);
    assert.deepEqual([saved().redaction.enabled, saved().redaction.detectors.email, saved().redaction.detectors.jwt], [true, true, true]);
    assert.equal((await h.admin("GET", "/config")).data.redaction.action, "redact");
  });
});

// ---------------------------------------------------------------------------
// Gateways
// ---------------------------------------------------------------------------

const RULES: Rules = {
  "/api/*": { mode: "ALLOW", description: "" },
  "POST /api/hold": { mode: "REQUIRE_APPROVAL", description: "" },
  "/api/never": { mode: "BLOCK", description: "" },
  "MCP /api/mcp/tools/*": { mode: "ALLOW", description: "" },
  "MCP /api/mcp/tools/hold_tool": { mode: "REQUIRE_APPROVAL", description: "" },
};

/** A data folder with redaction configured. */
function dataDir(redaction: Record<string, unknown> | null, config: Record<string, unknown> = {}): string {
  const dir = tempDir();
  onCleanup(async () => fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }));
  fs.writeFileSync(path.join(dir, "config.json"), JSON.stringify({ targetUrl: "", rateLimitPerMinute: 1000, ...config, ...(redaction ? { redaction: { enabled: true, ...redaction } } : {}) }));
  return dir;
}

const logs = (h: Harness): Promise<any[]> => sqliteAll(h.dbPath, "SELECT * FROM agent_logs WHERE status != 'TOOL_EVENT' ORDER BY id");
const inboundRow = (h: Harness, status: string): Promise<any> => waitFor(() => sqliteGet(h.dbPath, "SELECT * FROM agent_logs WHERE status = ? AND redaction LIKE '{\"direction\":\"inbound\"%'", [status]), 5_000, `an inbound ${status} row`);
const chainOk = async (h: Harness): Promise<void> => {
  const v = (await h.admin("GET", "/audit/verify")).data;
  assert.equal(v.ok, true, JSON.stringify(v));
};

/** Everything the gateway wrote to its folder except config.json (whose patterns are the admin's own). */
function onDisk(dir: string): string {
  return fs.readdirSync(dir).filter((f) => f !== "config.json").map((f) => fs.readFileSync(path.join(dir, f)).toString("latin1")).join("\n");
}
function assertAbsent(haystack: string, what: string, secrets: string[] = ALL): void {
  for (const s of secrets) {
    for (const form of new Set([s, encodeURIComponent(s), s.replace(/ /g, "+")])) assert.ok(!haystack.includes(form), `${what} contains ${s.slice(0, 6)}...`);
  }
}

interface Upstream {
  seen: Array<{ method: string; url: string; headers: http.IncomingHttpHeaders; body: string }>;
  url: string;
}
async function upstreamServer(reply: (req: http.IncomingMessage, res: http.ServerResponse, body: string) => void): Promise<Upstream> {
  const seen: Upstream["seen"] = [];
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const body = Buffer.concat(chunks).toString("utf8");
      seen.push({ method: req.method!, url: req.url!, headers: req.headers, body });
      reply(req, res, body);
    });
  });
  const port = await listen(server);
  onCleanup(() => closeServer(server));
  return { seen, url: `http://127.0.0.1:${port}` };
}

/** Raw HTTP, so that compressed bytes and exact headers are visible. */
function raw(url: string, opts: http.RequestOptions = {}, body?: string | Buffer): Promise<{ status: number; headers: http.IncomingHttpHeaders; body: Buffer }> {
  return new Promise((resolve, reject) => {
    const req = http.request(url, opts, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (c: Buffer) => chunks.push(c));
      res.on("end", () => resolve({ status: res.statusCode!, headers: res.headers, body: Buffer.concat(chunks) }));
      res.on("error", reject);
    });
    req.on("error", reject);
    req.end(body);
  });
}

/** Middleware mode: the host app's routes run behind the gateway. */
const host = (redaction: Record<string, unknown> | null, routes: (app: Express) => void, extra: { gatewayOptions?: object; config?: Record<string, unknown> } = {}): Promise<Harness> =>
  makeHarness({
    rules: RULES,
    dir: dataDir(redaction, extra.config),
    gatewayOptions: extra.gatewayOptions,
    mount: (app, gw) => {
      app.use("/api", gw.agentGateway);
      routes(app);
    },
  });

describe("HTTP requests", () => {
  test("proxy: JSON body, query and headers are masked, Content-Length fits, exempt headers stay", async () => {
    const up = await upstreamServer((_q, res) => res.end("{}"));
    const h = await makeHarness({ rules: RULES, dir: dataDir({}, { targetUrl: up.url }) });
    const res = await postJson(`${h.base}/api/x?note=${encodeURIComponent(`ssn ${SSN}`)}&a=1%20b`, { note: `use ${AWS}`, card: Number(CARD_DIGITS), order: "1234567890123456" }, { "x-debug": `t=${GITHUB}`, authorization: `Bearer ${JWT}`, "x-api-key": STRIPE });
    assert.equal(res.status, 200);
    const [got] = up.seen;
    assert.deepEqual(JSON.parse(got.body), { note: "use [REDACTED:AWS_ACCESS_KEY]", card: "[REDACTED:CREDIT_CARD]", order: "1234567890123456" });
    assert.equal(Number(got.headers["content-length"]), Buffer.byteLength(got.body));
    assert.equal(got.url, `/api/x?note=${encodeURIComponent("ssn [REDACTED:SSN]")}&a=1%20b`);
    assert.equal(got.headers["x-debug"], "t=[REDACTED:GITHUB_TOKEN]");
    assert.deepEqual([got.headers.authorization, got.headers["x-api-key"]], [`Bearer ${JWT}`, STRIPE]);

    const [row] = await logs(h);
    assert.equal(row.status, "ALLOWED");
    assert.deepEqual(JSON.parse(row.redaction), {
      direction: "outbound",
      action: "redacted",
      findings: [
        { detector: "AWS_ACCESS_KEY", path: "$.note", count: 1 },
        { detector: "CREDIT_CARD", path: "$.card", count: 1 },
        { detector: "SSN", path: "query.note", count: 1 },
        { detector: "GITHUB_TOKEN", path: "header.x-debug", count: 1 },
      ],
    });
    assertAbsent(onDisk(h.dir), "the data folder");
    await chainOk(h);
  });

  test("proxy: form and text bodies are scanned and forwarded; multipart and binary get 415", async () => {
    const up = await upstreamServer((_q, res) => res.end("{}"));
    const h = await makeHarness({ rules: RULES, dir: dataDir({}, { targetUrl: up.url }) });
    const send = (type: string, body: string | Buffer, headers = {}) => raw(`${h.base}/api/x`, { method: "POST", headers: { "content-type": type, ...headers } }, body);
    assert.equal((await send("application/x-www-form-urlencoded", `card=${CARD.replace(/ /g, "+")}&city=San%20Jos%C3%A9&password=hunter2`)).status, 200);
    assert.equal(up.seen[0].body, `card=${encodeURIComponent("[REDACTED:CREDIT_CARD]")}&city=San%20Jos%C3%A9&password=hunter2`);
    assert.equal(up.seen[0].headers["content-type"], "application/x-www-form-urlencoded");
    assert.equal(Number(up.seen[0].headers["content-length"]), up.seen[0].body.length);
    assert.equal((await send("text/plain", `héllo ${AWS}`)).status, 200);
    assert.equal(up.seen[1].body, "héllo [REDACTED:AWS_ACCESS_KEY]");
    assert.equal((await send("text/plain", zlib.gzipSync(`zipped ${AWS}`), { "content-encoding": "gzip" })).status, 200);
    assert.deepEqual([up.seen[2].body, up.seen[2].headers["content-encoding"]], ["zipped [REDACTED:AWS_ACCESS_KEY]", undefined]);

    for (const [type, body, headers] of [
      ["multipart/form-data; boundary=x", "--x--", {}],
      ["application/octet-stream", "abc", {}],
      ["application/x-thing", Buffer.from([0, 1, 2, 255]), {}],
      ["text/plain", "abc", { "content-encoding": "compress" }],
    ] as const) {
      const r = await send(type, body, headers);
      assert.equal(r.status, 415, type);
    }
    assert.equal((await send("text/plain", "a".repeat(1024 * 1024 + 1))).status, 413);
    assert.equal(up.seen.length, 3);
    const rows = await logs(h);
    assert.deepEqual(JSON.parse(rows[0].redaction).findings, [{ detector: "CREDIT_CARD", path: "form.card", count: 1 }]);
    assert.deepEqual(rows.slice(3).map((r) => r.status), ["BLOCKED", "BLOCKED", "BLOCKED", "BLOCKED"]);
    assert.match(rows[3].detail, /multipart uploads cannot be scanned/);
  });

  test("middleware: the app's own parsers, req.query, req.url and headers all see the masked request", async () => {
    const seen: any[] = [];
    const h = await host({}, (app) => {
      app.use(express.urlencoded({ extended: true }), express.text());
      app.post("/api/x", (req: Request, res: Response) => {
        seen.push({ body: req.body, q: req.query.q, url: req.originalUrl, h: req.get("x-note"), raw: req.rawHeaders.join("\n") });
        res.json({ ok: true });
      });
    });
    const url = `${h.base}/api/x?q=${AWS}`;
    await raw(url, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded", "x-note": SLACK } }, `user[ssn]=${SSN}&user[name]=bob`);
    await raw(url, { method: "POST", headers: { "content-type": "text/plain", "transfer-encoding": "chunked" } }, `t ${STRIPE}`);
    await postJson(url, { a: OPENAI });
    assert.deepEqual(seen.map((s) => s.body), [{ user: { ssn: "[REDACTED:SSN]", name: "bob" } }, "t [REDACTED:STRIPE_KEY]", { a: "[REDACTED:OPENAI_KEY]" }]);
    assert.equal(seen[0].q, "[REDACTED:AWS_ACCESS_KEY]");
    assert.equal(seen[0].h, "[REDACTED:SLACK_TOKEN]");
    assertAbsent(JSON.stringify(seen), "what the app saw");
  });

  test("block refuses after the rules, before budgets and the queue, and names the field, not the value", async () => {
    const h = await host({ action: "block" }, (app) => app.post(/.*/, (_q: Request, res: Response) => void res.json({ ok: true })));
    const refused = await postJson(`${h.base}/api/x`, { note: AWS });
    assert.equal(refused.status, 403);
    const body = await refused.text();
    assert.match(body, /1 AWS_ACCESS_KEY at \$\.note/);
    assertAbsent(body, "the refusal");
    assert.equal((await postJson(`${h.base}/api/hold`, { note: AWS })).status, 403);
    assert.equal((await postJson(`${h.base}/api/users/${CARD_DIGITS}`, {})).status, 403, "a card number in the path");
    assert.match((await (await postJson(`${h.base}/api/never`, { note: AWS })).json() as any).message, /blocked by gateway rules/);
    assert.equal((await postJson(`${h.base}/api/x`, { note: "fine" })).status, 200);
    let deep: unknown = 1;
    for (let i = 0; i < 150; i++) deep = [deep];
    assert.equal((await postJson(`${h.base}/api/x`, { deep })).status, 403, "what cannot be scanned is refused");
    assert.equal((await sqliteAll(h.dbPath, "SELECT id FROM pending_actions")).length, 0);
    const rows = await logs(h);
    assert.deepEqual(rows.map((r) => r.status), ["BLOCKED", "BLOCKED", "BLOCKED", "BLOCKED", "ALLOWED", "BLOCKED"]);
    assert.equal(JSON.parse(rows[0].redaction).action, "blocked");
    assertAbsent(onDisk(h.dir), "the data folder");
  });

  test("a held request is stored and later sent masked, also after an edit that adds a secret", async () => {
    const up = await upstreamServer((_q, res) => res.end("{}"));
    const h = await makeHarness({ rules: RULES, dir: dataDir({}, { targetUrl: up.url }) });
    const hold = async (): Promise<number> => ((await (await postJson(`${h.base}/api/hold?k=${AWS}`, { note: AWS, amount: 5 })).json()) as any).approvalId;
    assert.equal((await h.admin("POST", `/approvals/${await hold()}/decide`, { decision: "APPROVE" })).status, 200);
    assert.deepEqual(JSON.parse(up.seen[0].body), { note: "[REDACTED:AWS_ACCESS_KEY]", amount: 5 });
    assert.equal(up.seen[0].url, `/api/hold?k=${encodeURIComponent("[REDACTED:AWS_ACCESS_KEY]")}`);
    const edited = await h.admin("POST", `/approvals/${await hold()}/decide`, { decision: "APPROVE", modifiedBody: { note: STRIPE, amount: 6 } });
    assert.equal(edited.status, 200, JSON.stringify(edited.data));
    assert.deepEqual(JSON.parse(up.seen[1].body), { note: "[REDACTED:STRIPE_KEY]", amount: 6 });
    const approved = (await logs(h)).filter((r) => r.status === "APPROVED");
    assert.equal(approved[0].redaction, null);
    assert.equal(JSON.parse(approved[1].redaction).findings[0].detector, "STRIPE_KEY");
    assertAbsent(onDisk(h.dir), "the data folder");
    await chainOk(h);
  });
});

describe("HTTP requests: ways around the scan", () => {
  for (const action of ["redact", "block"] as const) {
    test(`${action}: encoded secrets in the query, a form body or the path`, async () => {
      const up = await upstreamServer((_q, res) => res.end("{}"));
      const h = await makeHarness({ rules: RULES, dir: dataDir({ action }, { targetUrl: up.url }) });
      for (const [value] of ENCODED) {
        const form = await raw(`${h.base}/api/x`, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" } }, `a=1&k=${value}`);
        const query = await raw(`${h.base}/api/x?k=${value}`);
        assert.deepEqual([form.status, query.status], action === "block" ? [403, 403] : [200, 200], value);
      }
      assert.equal(up.seen.length, action === "block" ? 0 : ENCODED.length * 2);
      for (const s of up.seen) assert.match(decodeURIComponent(s.url + s.body), /\[REDACTED:/);
      if (action === "block") assert.equal((await raw(`${h.base}/api/users/${enc(SSN)}`)).status, 403);
      const stored = onDisk(h.dir);
      assertAbsent(stored, "the data folder");
      for (const [value] of ENCODED) assert.ok(!stored.includes(value), `stored as sent: ${value}`);
    });
  }

  test("a bomb in a request body is refused with 415", async () => {
    const h = await host({}, () => undefined);
    const r = await raw(`${h.base}/api/x`, { method: "POST", headers: { "content-type": "text/plain", "content-encoding": "gzip" } }, zlib.gzipSync(Buffer.alloc(64 << 20)));
    assert.equal(r.status, 415);
    assert.equal(h.hits.length, 0);
  });

  test("repeated and mixed-case headers, in both directions", async () => {
    const reply = (_q: unknown, res: http.ServerResponse): void => {
      res.setHeader("X-Multi", ["ok", STRIPE]);
      res.setHeader("X-Trace-Token", GITHUB);
      res.setHeader("Set-Cookie", ["a=1", `k=${AWS}`]);
      res.end("{}");
    };
    const up = await upstreamServer(reply);
    // Only x-trace-token is exempt here, so Set-Cookie and Authorization are scanned.
    const redaction = { exemptHeaders: ["X-Trace-TOKEN"] };
    const seen: Array<{ headers: http.IncomingHttpHeaders; rawHeaders: string[]; distinct: unknown }> = [];
    const proxied = await makeHarness({ rules: RULES, dir: dataDir(redaction, { targetUrl: up.url }) });
    const mounted = await host(redaction, (app) => app.get("/api/x", (req: Request, res: Response) => {
      seen.push({ headers: req.headers, rawHeaders: req.rawHeaders, distinct: req.headersDistinct["x-debug"] });
      reply(null, res);
    }));
    for (const h of [proxied, mounted]) {
      const r = await raw(`${h.base}/api/x`, { headers: { "X-Debug": ["one", AWS, "three"], "x-TRACE-token": GITHUB, AUTHORIZATION: `Bearer ${JWT}` } as never });
      assert.equal(r.status, 200, r.body.toString());
      assert.deepEqual([r.headers["x-multi"], r.headers["x-trace-token"], r.headers["set-cookie"]], ["ok, [REDACTED:STRIPE_KEY]", GITHUB, ["a=1", "k=[REDACTED:AWS_ACCESS_KEY]"]]);
    }
    for (const headers of [up.seen[0].headers, seen[0].headers]) {
      assert.deepEqual([headers["x-debug"], headers["x-trace-token"]], ["one, [REDACTED:AWS_ACCESS_KEY], three", GITHUB]);
      assert.ok(!headers.authorization!.includes(JWT));
    }
    assert.deepEqual(seen[0].distinct, ["one", "[REDACTED:AWS_ACCESS_KEY]", "three"]);
    assertAbsent(seen[0].rawHeaders.join("\n"), "rawHeaders", [AWS, JWT]);
  });
});

describe("Edit & Approve", () => {
  const FORM = { "content-type": "application/x-www-form-urlencoded" };
  test("block refuses an edit that adds a secret, stores nothing of it, and a clean edit still works", async () => {
    const up = await upstreamServer((_q, res) => res.end("{}"));
    const h = await makeHarness({ rules: RULES, dir: dataDir({ action: "block" }, { targetUrl: up.url }) });
    const id = ((await (await postJson(`${h.base}/api/hold?q=1`, { note: "x", amount: 5 })).json()) as any).approvalId;
    const decide = (extra: object) => h.admin("POST", `/approvals/${id}/decide`, { decision: "APPROVE", ...extra });
    for (const edit of [
      { modifiedBody: { note: AWS, amount: 5 } },
      { modifiedBody: { note: "x", amount: 5, pem: PEM } },
      { modifiedBody: { note: "x", amount: 5, [STRIPE]: 1 } },
      { modifiedBody: { note: "x", amount: 5, inner: JSON.stringify({ ssn: SSN }) } },
      { modifiedQuery: { q: GITHUB } },
      { modifiedQuery: { q: enc(AWS) } },
    ]) {
      const r = await decide(edit);
      assert.equal(r.status, 409, JSON.stringify(r.data));
      assert.equal(r.data.blockedBy, "redaction");
      assertAbsent(JSON.stringify(r.data), "the refusal");
    }
    const row = await sqliteGet<any>(h.dbPath, "SELECT * FROM pending_actions WHERE id = ?", [id]);
    assert.deepEqual([row.status, row.modified_body, row.modified_query, row.patch_encrypted, row.decided_by], ["PENDING", null, null, null, null]);
    assert.equal(up.seen.length, 0);
    assertAbsent(onDisk(h.dir), "the data folder");
    assert.equal((await decide({ modifiedBody: { note: "fine", amount: 6 } })).status, 200);
    assert.deepEqual(JSON.parse(up.seen[0].body), { note: "fine", amount: 6 });
    await chainOk(h);
  });

  test("a form held before redaction was on is decoded and checked at release", async () => {
    const up = await upstreamServer((_q, res) => res.end("{}"));
    const h = await makeHarness({ rules: RULES, dir: dataDir({ action: "monitor" }, { targetUrl: up.url }) });
    const hold = async (): Promise<number> => JSON.parse((await raw(`${h.base}/api/hold`, { method: "POST", headers: FORM }, `a=%7e&k=${enc(AWS)}`)).body.toString()).approvalId;
    const [first, second] = [await hold(), await hold()];
    const approve = (id: number) => h.admin("POST", `/approvals/${id}/decide`, { decision: "APPROVE" });
    assert.equal((await h.admin("POST", "/config", { redaction: { enabled: true, action: "block" } })).status, 200);
    assert.equal((await approve(first)).status, 409);
    assert.equal(up.seen.length, 0);
    assert.equal((await h.admin("POST", "/config", { redaction: { enabled: true, action: "redact" } })).status, 200);
    assert.equal((await approve(second)).status, 200);
    assert.equal(up.seen[0].body, `a=%7e&k=${encodeURIComponent("[REDACTED:AWS_ACCESS_KEY]")}`);
    assertAbsent(onDisk(h.dir), "the data folder");
  });
});

describe("HTTP responses", () => {
  const PAYLOAD = JSON.stringify({ customer: { key: AWS, id: 7 }, list: [SSN] });
  const EXPECTED = { customer: { key: "[REDACTED:AWS_ACCESS_KEY]", id: 7 }, list: ["[REDACTED:SSN]"] };

  for (const [coding, compress] of [["gzip", zlib.gzipSync], ["br", zlib.brotliCompressSync], ["deflate", zlib.deflateSync], ["deflate", zlib.deflateRawSync]] as const) {
    test(`${coding} (${compress.name}): decoded, masked and sent with correct headers, in proxy and middleware mode`, async () => {
      const bytes = compress(Buffer.from(PAYLOAD));
      const write = (_q: unknown, res: http.ServerResponse): void => {
        res.writeHead(200, { "content-type": "application/json", "content-encoding": coding, "content-length": bytes.length, etag: '"abc"' });
        res.write(bytes.subarray(0, 10));
        res.end(bytes.subarray(10));
      };
      const up = await upstreamServer(write);
      const proxied = await makeHarness({ rules: RULES, dir: dataDir({}, { targetUrl: up.url }) });
      const mounted = await host({}, (app) => app.get("/api/x", write as never));
      for (const h of [proxied, mounted]) {
        const r = await raw(`${h.base}/api/x`);
        assert.equal(r.status, 200);
        assert.deepEqual(JSON.parse(r.body.toString("utf8")), EXPECTED);
        assert.equal(Number(r.headers["content-length"]), r.body.length);
        assert.deepEqual([r.headers["content-encoding"], r.headers["transfer-encoding"]], [undefined, undefined]);
        assert.equal(r.headers["x-mont-redaction"], "redacted");
        assert.notEqual(r.headers.etag, '"abc"', "the ETag of the original bytes is gone");
        assert.deepEqual(JSON.parse((await inboundRow(h, "RESPONSE_SCRUBBED")).redaction).findings, [
          { detector: "AWS_ACCESS_KEY", path: "$.customer.key", count: 1 },
          { detector: "SSN", path: "$.list[0]", count: 1 },
        ]);
      }
    });
  }

  test("middleware: writeHead() and flushHeaders() wait for the inspection; clean responses keep their bytes", async () => {
    const zipped = zlib.gzipSync('{"fine":true}');
    const h = await host({}, (app) => {
      app.get("/api/early", (_q: Request, res: Response) => {
        res.writeHead(201, "Made", ["Content-Type", "text/plain", "Content-Length", String(AWS.length), "X-Token", STRIPE]);
        assert.equal(res.headersSent, true, "the app sees what Node would tell it");
        res.flushHeaders();
        setTimeout(() => res.end(AWS), 30);
      });
      app.get("/api/clean", (_q: Request, res: Response) => void res.writeHead(200, { "content-type": "application/json", "content-encoding": "gzip", etag: '"e"' }).end(zipped));
      app.get("/api/twice", (_q: Request, res: Response) => {
        res.end(`one ${AWS}`);
        res.end("two");
      });
      app.get("/api/fail", (_q: Request, res: Response) => {
        res.write(`partial ${AWS}`);
        throw new Error("app error");
      });
    });
    const early = await raw(`${h.base}/api/early`);
    assert.deepEqual([early.status, early.body.toString(), early.headers["content-length"], early.headers["x-token"]], [201, "[REDACTED:AWS_ACCESS_KEY]", "25", "[REDACTED:STRIPE_KEY]"]);
    const clean = await raw(`${h.base}/api/clean`);
    assert.ok(clean.body.equals(zipped));
    assert.deepEqual([clean.headers["content-encoding"], clean.headers.etag, clean.headers["x-mont-redaction"]], ["gzip", '"e"', undefined]);
    assert.equal((await raw(`${h.base}/api/twice`)).body.toString(), "one [REDACTED:AWS_ACCESS_KEY]");
    await assert.rejects(raw(`${h.base}/api/fail`), "an app error after the first write ends the connection, as without the gateway");
    const head = await raw(`${h.base}/api/clean`, { method: "HEAD" });
    assert.deepEqual([head.status, head.body.length], [200, 0]);
  });

  test("binary types stream through untouched; what cannot be decoded is withheld", async () => {
    const image = Buffer.from(`\u0000PNG ${AWS}`);
    const h = await host({}, (app) => {
      app.get("/api/img", (_q: Request, res: Response) => void res.type("image/png").send(image));
      app.get("/api/zz", (_q: Request, res: Response) => void res.set({ "content-type": "text/plain", "content-encoding": "zz" }).end("x"));
      app.get("/api/bad", (_q: Request, res: Response) => void res.set({ "content-type": "text/plain", "content-encoding": "gzip" }).end("not gzip"));
      app.get("/api/bomb", (_q: Request, res: Response) => void res.set({ "content-type": "text/plain", "content-encoding": "gzip" }).end(zlib.gzipSync(Buffer.alloc(11 * 1024 * 1024, 97))));
      app.get("/api/range", (req: Request, res: Response) => void res.send(String(req.get("range"))));
    });
    const img = await raw(`${h.base}/api/img`);
    assert.ok(img.body.equals(image));
    for (const p of ["zz", "bad", "bomb"]) {
      const r = await raw(`${h.base}/api/${p}`);
      assert.equal(r.status, 502, p);
      assert.equal(r.headers["content-encoding"], undefined);
      assert.equal(JSON.parse(r.body.toString()).error, "Response Policy Violation");
    }
    assert.equal((await raw(`${h.base}/api/range`, { headers: { range: "bytes=0-3" } })).body.toString(), "undefined");
  });

  test("middleware event streams are masked event by event, while they run", async () => {
    let finish: () => void = () => undefined;
    const h = await host({}, (app) => {
      app.get("/api/events", (_q: Request, res: Response) => {
        res.writeHead(200, { "content-type": "text/event-stream" });
        res.flushHeaders();
        res.write(`data: {"k":"${AWS.slice(0, 9)}`);
        res.write(`${AWS.slice(9)}"}\n`);
        res.write("\ndata: half");
        finish = () => res.end(`\n\ndata: ${SSN}\n\n`);
      });
    });
    const res = await fetch(`${h.base}/api/events`);
    const reader = res.body!.getReader();
    let text = Buffer.from((await reader.read()).value!).toString();
    assert.equal(text, 'data: {"k":"[REDACTED:AWS_ACCESS_KEY]"}\n\n', "sent before the stream ended");
    finish();
    for (let r = await reader.read(); !r.done; r = await reader.read()) text += Buffer.from(r.value).toString();
    assert.equal(text, 'data: {"k":"[REDACTED:AWS_ACCESS_KEY]"}\n\ndata: half\n\ndata: [REDACTED:SSN]\n\n');
    await waitFor(async () => (await logs(h)).filter((r) => r.status === "RESPONSE_SCRUBBED").length === 2, 5_000, "one row for the first hit, one for the rest");
  });

  test("block withholds the response, and event streams stop at the hit", async () => {
    const h = await host({ action: "block" }, (app) => {
      app.get("/api/x", (_q: Request, res: Response) => void res.set("x-leak", STRIPE).json({ k: AWS }));
      app.get("/api/events", (_q: Request, res: Response) => {
        res.type("text/event-stream");
        res.write("data: ok\n\n");
        res.write(`data: ${AWS}\n\n`);
        res.end("data: later\n\n");
      });
    });
    const r = await raw(`${h.base}/api/x`);
    assert.equal(r.status, 502);
    assert.equal(r.headers["x-mont-redaction"], "blocked");
    assertAbsent(JSON.stringify(r.headers) + r.body.toString(), "the withheld response");
    const events = (await raw(`${h.base}/api/events`)).body.toString();
    assert.match(events, /^data: ok\n\nevent: error\ndata: .*Response Policy Violation/);
    assert.ok(!events.includes("later") && !events.includes(AWS));
    await inboundRow(h, "RESPONSE_BLOCKED");
    assertAbsent(onDisk(h.dir), "the data folder");
  });

  test("the response guard runs first, and both work on compressed bodies", async () => {
    const h = await host({}, (app) => app.get("/api/x", (_q: Request, res: Response) => void res.set({ "content-type": "application/json", "content-encoding": "gzip" }).end(zlib.gzipSync(JSON.stringify({ rows: [1, 2, 3], note: SSN })))));
    assert.equal((await h.admin("POST", "/setup", { responseGuard: { enabled: true, maxArrayItems: 2, onLargeArray: "truncate" } })).status, 200);
    const r = await raw(`${h.base}/api/x`);
    assert.deepEqual([r.headers["x-mont-response-guard"], r.headers["x-mont-redaction"]], ["scrubbed", "redacted"]);
    assert.deepEqual(JSON.parse(r.body.toString()).rows, [1, 2]);
    assert.ok(!r.body.includes(SSN));
  });
});

describe("Monitor mode", () => {
  for (const [label, redaction, gatewayOptions] of [
    ['action "monitor"', { action: "monitor" }, {}],
    ["policy monitor mode", {}, { mode: "monitor" }],
    ['policy monitor mode with action "block"', { action: "block" }, { mode: "monitor" }],
  ] as const) {
    test(`${label}: nothing changes on the wire, everything is logged and nothing raw is stored`, async () => {
      const zipped = zlib.gzipSync(JSON.stringify({ k: AWS }));
      const seen: any[] = [];
      const h = await host(redaction, (app) => {
        app.use(express.urlencoded({ extended: false }));
        app.post("/api/x", (req: Request, res: Response) => {
          seen.push([req.body, req.query.q, req.get("x-note"), req.get("range")]);
          res.writeHead(200, { "content-type": "application/json", "content-encoding": "gzip", "content-length": zipped.length });
          res.end(zipped);
        });
        app.post("/api/upload", (req: Request, res: Response) => void req.pipe(res.type("application/octet-stream")));
      }, { gatewayOptions });
      const url = `${h.base}/api/x?q=${SSN}`;
      const headers = { "x-note": SLACK, range: "bytes=0-1" };
      const r = await raw(url, { method: "POST", headers: { ...headers, "content-type": "application/json" } }, JSON.stringify({ a: STRIPE }));
      assert.ok(r.body.equals(zipped));
      assert.equal(r.headers["x-mont-redaction"], undefined);
      await raw(url, { method: "POST", headers: { ...headers, "content-type": "application/x-www-form-urlencoded" } }, `a=${STRIPE}`);
      assert.deepEqual(seen, Array(2).fill([{ a: STRIPE }, SSN, SLACK, "bytes=0-1"]));
      const upload = await raw(`${h.base}/api/upload`, { method: "POST", headers: { "content-type": "multipart/form-data; boundary=x" } }, "--x raw");
      assert.equal(upload.body.toString(), "--x raw", "uploads are not refused in a dry run");

      const status = "action" in redaction && redaction.action === "block" ? "WOULD_BLOCK" : "WOULD_REDACT";
      await inboundRow(h, status);
      const rows = await logs(h);
      assert.equal(rows[0].status, status);
      assert.deepEqual(JSON.parse(rows[0].redaction).findings.map((f: any) => f.path), ["$.a", "query.q", "header.x-note"]);
      assert.equal(rows[0].policy_mode, "mode" in gatewayOptions ? "monitor" : null);
      assert.equal(rows.find((x) => x.path === "/api/upload").status, "WOULD_BLOCK");
      assertAbsent(onDisk(h.dir), "the data folder");
      const a = (await h.admin("GET", "/logs/analytics?window=1h")).data;
      assert.equal(a.topEndpoints.find((e: any) => e.path === "/api/x").allowed, 2, "findings in responses are not requests");
      assert.equal(a.monitoredResponses, 2);
      assert.equal((await h.admin("GET", "/protection/summary")).data.monitoredResponses, 2);
      assert.equal((await h.admin("GET", "/audit/digest")).data.totalRequests, 3);
      const pack = (await h.admin("GET", "/audit/export-pack?format=json")).data;
      assert.deepEqual([pack.summary.total, pack.summary.allowed], [3, 3]);
      await chainOk(h);
    });
  }

  test("lockdown still stops everything", async () => {
    const h = await host({ action: "monitor" }, () => undefined, { gatewayOptions: { mode: "monitor" } });
    assert.equal((await h.admin("POST", "/emergency", { mode: "lockdown" })).status, 200);
    assert.equal((await postJson(`${h.base}/api/x`, { a: AWS })).status, 403);
    assert.equal((await logs(h))[0].status, "BLOCKED");
    assertAbsent(onDisk(h.dir), "the data folder");
  });
});

describe("MCP", () => {
  interface McpEnv {
    h: Harness;
    received: any[];
    call(name: string, args: unknown): Promise<any>;
  }
  /** `reply` gets the JSON-RPC request and returns what the server sends back. */
  async function mcp(redaction: Record<string, unknown>, reply: (m: any, res: Response) => void, gatewayOptions = {}): Promise<McpEnv> {
    const received: any[] = [];
    const app = express();
    app.use(express.json());
    app.post("/mcp", (req: Request, res: Response) => {
      received.push(req.body);
      reply(req.body, res);
    });
    app.get("/mcp", (_q: Request, res: Response) => {
      res.type("text/event-stream");
      res.end(`data: ${JSON.stringify([{ jsonrpc: "2.0", id: 9, result: { content: [{ type: "text", text: AWS }] } }])}\n\n`);
    });
    const server = http.createServer(app);
    const port = await listen(server);
    onCleanup(() => closeServer(server));
    const h = await makeHarness({ rules: RULES, dir: dataDir(redaction), gatewayOptions, mount: (a, gw) => void a.use("/mcp", createMcpHttpProxy(gw, { upstreamUrl: `http://127.0.0.1:${port}/mcp`, serverId: "srv" })) });
    let id = 0;
    return {
      h,
      received,
      async call(name, args) {
        const text = await (await postJson(`${h.base}/mcp`, { jsonrpc: "2.0", id: ++id, method: "tools/call", params: { name, arguments: args } })).text();
        const data = text.startsWith("{") || text.startsWith("[") ? text : text.split("\n").find((l) => l.startsWith("data:"))!.slice(5);
        return JSON.parse(data);
      },
    };
  }
  const RESULT = {
    content: [
      { type: "text", text: JSON.stringify({ rows: [{ key: AWS }] }) },
      { type: "text", text: `plain ${STRIPE}` },
      { type: "image", mimeType: "image/png", data: AWS },
    ],
    structuredContent: { rows: [{ card: CARD, ok: 1 }] },
  };
  const CLEAN = {
    content: [
      { type: "text", text: '{"rows":[{"key":"[REDACTED:AWS_ACCESS_KEY]"}]}' },
      { type: "text", text: "plain [REDACTED:STRIPE_KEY]" },
      { type: "image", mimeType: "image/png", data: AWS },
    ],
    structuredContent: { rows: [{ card: "[REDACTED:CREDIT_CARD]", ok: 1 }] },
  };

  test("arguments, text and structuredContent are masked over JSON, SSE and a mislabelled content type", async () => {
    let mode = "json";
    const e = await mcp({}, (m, res) => {
      const msg = { jsonrpc: "2.0", id: m.id, result: RESULT };
      if (mode === "sse") res.type("text/event-stream").end(`event: message\ndata: ${JSON.stringify(msg)}\n\n`);
      else if (mode === "plain") res.type("text/plain").end(JSON.stringify(msg));
      else res.json(msg);
    });
    for (mode of ["json", "sse", "plain"]) assert.deepEqual((await e.call("read", { q: `find ${GITHUB}`, n: 1 })).result, CLEAN, mode);
    for (const m of e.received) assert.deepEqual(m.params, { name: "read", arguments: { q: "find [REDACTED:GITHUB_TOKEN]", n: 1 } });
    const row = await inboundRow(e.h, "RESPONSE_SCRUBBED");
    assert.deepEqual(JSON.parse(row.redaction).findings.map((f: any) => f.path), ["$.content[0].text.rows[0].key", "$.content[1].text", "$.structuredContent.rows[0].card"]);
    assert.equal(JSON.parse((await logs(e.h))[0].redaction).findings[0].path, "$.q");
    assertAbsent(onDisk(e.h.dir), "the data folder");
    await chainOk(e.h);
  });

  test("JSON-RPC errors, error pages, and results replayed in a batch on the GET stream", async () => {
    let page = false;
    const e = await mcp({}, (m, res) => (page ? void res.status(500).type("text/plain").end(`boom ${AWS}`) : void res.json({ jsonrpc: "2.0", id: m.id, error: { code: 1, message: `bad key ${AWS}` } })));
    assert.equal((await e.call("read", {})).error.message, "bad key [REDACTED:AWS_ACCESS_KEY]");
    const stream = await (await fetch(`${e.h.base}/mcp`, { headers: { accept: "text/event-stream" } })).text();
    assert.ok(stream.includes("[REDACTED:AWS_ACCESS_KEY]") && !stream.includes(AWS), stream);
    page = true;
    const r = await postJson(`${e.h.base}/mcp`, { jsonrpc: "2.0", id: 50, method: "tools/call", params: { name: "read", arguments: {} } });
    assert.equal(await r.text(), "boom [REDACTED:AWS_ACCESS_KEY]");
  });

  test("block: refused before the server sees it; a bad result is withheld", async () => {
    const e = await mcp({ action: "block" }, (m, res) => void res.json({ jsonrpc: "2.0", id: m.id, result: RESULT }));
    const refused = await e.call("read", { q: AWS });
    assert.equal(refused.result.isError, true);
    assert.match(refused.result.content[0].text, /AWS_ACCESS_KEY at \$\.q/);
    assert.equal(e.received.length, 0);
    const withheld = await e.call("read", { q: "x" });
    assert.equal(withheld.result._meta["mont/decision"], "RESPONSE_BLOCKED");
    assertAbsent(JSON.stringify([refused, withheld]), "the answers");
  });

  test("monitor: arguments and results arrive unchanged", async () => {
    const e = await mcp({}, (m, res) => void res.json({ jsonrpc: "2.0", id: m.id, result: RESULT }), { mode: "monitor" });
    assert.deepEqual((await e.call("read", { q: AWS })).result, RESULT);
    assert.equal(e.received[0].params.arguments.q, AWS);
    await inboundRow(e.h, "WOULD_REDACT");
    assert.equal((await logs(e.h))[0].status, "WOULD_REDACT");
    assertAbsent(onDisk(e.h.dir), "the data folder");
  });

  test("held calls run with masked arguments, as queued and as edited", async () => {
    const e = await mcp({}, (m, res) => void res.json({ jsonrpc: "2.0", id: m.id, result: { content: [] } }));
    const decide = async (extra: object): Promise<void> => {
      const row = await waitFor(() => sqliteGet<any>(e.h.dbPath, "SELECT id FROM pending_actions WHERE status = 'PENDING'"));
      assert.equal((await e.h.admin("POST", `/approvals/${row.id}/decide`, { decision: "APPROVE", ...extra })).status, 200);
    };
    await Promise.all([e.call("hold_tool", { q: AWS }), decide({})]);
    await Promise.all([e.call("hold_tool", { q: "x" }), decide({ modifiedBody: { q: STRIPE } })]);
    assert.deepEqual(e.received.map((m) => m.params.arguments), [{ q: "[REDACTED:AWS_ACCESS_KEY]" }, { q: "[REDACTED:STRIPE_KEY]" }]);
    assertAbsent(onDisk(e.h.dir), "the data folder");
  });

  test("stdio: both directions", async () => {
    const dir = dataDir({});
    const logFile = path.join(tempDir(), "calls.log");
    const h = await makeHarness({ rules: RULES, dir });
    const input = new PassThrough();
    const output = new PassThrough();
    const got: any[] = [];
    readline.createInterface({ input: output }).on("line", (l) => got.push(JSON.parse(l)));
    const proxy = startMcpStdioProxy(h.gateway, { command: process.execPath, args: [path.join(__dirname, "fixtures", "fake-mcp-server.mjs")], env: { ...process.env, FAKE_MCP_LOG: logFile }, input, output });
    input.write(`${JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "search_orders", arguments: { q: AWS } } })}\n`);
    await waitFor(() => got.length === 1);
    assert.match(got[0].result.content[0].text, /REDACTED:AWS_ACCESS_KEY/);
    assert.ok(!fs.readFileSync(logFile, "utf8").includes(AWS));
    input.end();
    await proxy.exited;
  });
});

describe("Notifications", () => {
  test("Slack and custom webhooks get the same masked request as Telegram", async () => {
    const EMPLOYEE = "EMP-471199"; // only the custom pattern knows it: proof that these detectors ran
    const token = "123456:abcdefghijklmnopqrstuvwxyzABCDEFGHI";
    const [tg, slack] = [await fakeTelegram(token), await fakeSlack()];
    const hook = await upstreamServer((_q, res) => res.end("{}"));
    const planted = [...PLANTED, EMPLOYEE, PEM];
    // "monitor" keeps the raw request, so only the notifier's own masking protects the message.
    for (const [n, action] of (["redact", "monitor"] as const).entries()) {
      const h = await makeHarness({
        rules: RULES,
        dir: dataDir({ action, customPatterns: [{ name: "EMPLOYEE", regex: "EMP-\\d{6}" }] }),
        gatewayOptions: { telegramApiBase: tg.base, telegramPollTimeoutSec: 0, slackApiBase: slack.base },
      });
      const saved = await h.admin("POST", "/setup", {
        notifications: {
          telegram: { enabled: true, mode: "polling", botToken: token, chatId: "42" },
          slack: { enabled: true, mode: "socket", botToken: "xoxb-1234-5678-abcdefgh", appToken: "xapp-1-A0123-4567-abcdef", channelId: "C0123ABCD", approverIds: "U0777OWNER" },
          webhook: { enabled: true, url: `${hook.url}/hook` },
        },
      });
      assert.equal(saved.status, 200, JSON.stringify(saved.data));
      const all = planted.join(" | ");
      const held = await postJson(`${h.base}/api/hold?q=${encodeURIComponent(all)}&e=${encodeURIComponent(enc(EMPLOYEE))}`, { id: EMPLOYEE, all, [EMPLOYEE]: 1, justification: `for ${EMPLOYEE} ${AWS}` }, { "user-agent": `bot ${EMPLOYEE} ${STRIPE}` });
      assert.equal(held.status, 202);
      await waitFor(() => tg.sent.length > n && slack.posted.length > n && hook.seen.length > n, 8_000, "all three channels");
      for (const [channel, message] of [["Telegram", JSON.stringify(tg.sent[n])], ["Slack", JSON.stringify(slack.posted[n])], ["the webhook", hook.seen[n].body]]) {
        assert.match(message, /REDACTED:EMPLOYEE/, `${channel} (${action})`);
        assertAbsent(message, `${channel} (${action})`, [...ALL, EMPLOYEE, enc(EMPLOYEE)]);
      }
      await h.close();
    }
  });
});

describe("Audit", () => {
  test("no planted secret reaches the database, CSV, evidence pack, notifications or console", async (t) => {
    const printed: string[] = [];
    for (const m of ["log", "warn", "error", "info"] as const) t.mock.method(console, m, (...a: unknown[]) => void printed.push(a.map((x) => (x instanceof Error ? `${x.stack}${JSON.stringify((x as { cause?: unknown }).cause)}` : typeof x === "string" ? x : JSON.stringify(x))).join(" ")));
    const EMPLOYEE = "EMP-471199";
    const token = "123456:abcdefghijklmnopqrstuvwxyzABCDEFGHI";
    const tg = await fakeTelegram(token);
    const secrets = [...ALL, EMPLOYEE];
    const planted = [...PLANTED, EMPLOYEE, PEM];
    const everything = { nested: [{ all: planted.join(" | ") }], pem: PEM, inner: JSON.stringify({ k: planted }), [EMPLOYEE]: 1, justification: `${"x".repeat(990)} ${AWS}` };
    for (const action of ["redact", "block", "monitor"]) {
      const up = await upstreamServer((_q, res) => void res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(everything)));
      const h = await makeHarness({
        rules: RULES,
        dir: dataDir({ action, customPatterns: [{ name: "EMPLOYEE", regex: "EMP-\\d{6}" }] }, { targetUrl: up.url }),
        gatewayOptions: { telegramApiBase: tg.base, telegramPollTimeoutSec: 0 },
      });
      const saved = await h.admin("POST", "/setup", { notifications: { telegram: { enabled: true, mode: "polling", botToken: token, chatId: "42" } } });
      assert.equal(saved.status, 200, JSON.stringify(saved.data));
      const q = `?q=${encodeURIComponent(planted.join(" "))}`;
      const headers = { "x-info": `${SLACK} ${CARD}`, "user-agent": `${"u".repeat(245)} ${AWS}`, "x-forwarded-user": `bob ${GITHUB}`, authorization: `Bearer ${JWT}` };
      await postJson(`${h.base}/api/x${q}`, everything, headers);
      await postJson(`${h.base}/api/users/${encodeURIComponent(CARD)}${q}`, everything, headers);
      await postJson(`${h.base}/api/never${q}`, everything, headers);
      await raw(`${h.base}/api/x${q}`, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" } }, `a=${encodeURIComponent(planted.join(" "))}`);
      const held = (await (await postJson(`${h.base}/api/hold${q}`, everything, headers)).json()) as any;
      if (held.approvalId) {
        await waitFor(() => tg.sent.length > 0, 5_000, "a notification");
        await h.admin("POST", `/approvals/${held.approvalId}/decide`, { decision: "APPROVE" });
      }
      await waitFor(async () => (await logs(h)).every((r) => r.response_pending !== 1), 8_000, "responses recorded");
      await h.admin("GET", "/audit/verify");
      const csv = await (await fetch(`${h.base}/api/agent-admin/logs/export.csv`, { headers: { "x-admin-token": ADMIN_TOKEN } })).text();
      assert.match(csv.split("\n")[0], /tool_schema_hash,redaction$/);
      assert.match(csv, /EMPLOYEE/);
      assertAbsent(csv, `the CSV (${action})`, secrets);
      assertAbsent(onDisk(h.dir), `the data folder (${action})`, secrets);
      const pack = await (await fetch(`${h.base}/api/agent-admin/audit/export-pack?format=json`, { headers: { "x-admin-token": ADMIN_TOKEN } })).text();
      assert.match(pack, /"detector": "EMPLOYEE"/);
      assertAbsent(pack, `the evidence pack (${action})`, secrets);
      assertAbsent(JSON.stringify((await h.admin("GET", "/logs?limit=100")).data), `GET /logs (${action})`, secrets);
      await chainOk(h);
    }
    // Refused by the network: the URL must not end up in the console either.
    const down = await makeHarness({ rules: RULES, dir: dataDir({ action: "monitor" }, { targetUrl: "http://127.0.0.1:9" }) });
    assert.equal((await postJson(`${down.base}/api/x?q=${AWS}`, {})).status, 502);
    assertAbsent(JSON.stringify([tg.sent, tg.calls]), "Telegram", secrets);
    assertAbsent(printed.join("\n"), "the console", secrets);
  });

  test("with redaction off, traffic and rows are what they were", async () => {
    const h = await host(null, (app) => app.post("/api/x", (req: Request, res: Response) => void res.json(req.body)));
    assert.deepEqual(await (await postJson(`${h.base}/api/x`, { k: AWS })).json(), { k: AWS });
    const [row] = await logs(h);
    assert.deepEqual([row.status, row.redaction, row.detail], ["ALLOWED", null, null]);
    assert.ok(!(await inboundOrNull(h)));
  });
  const inboundOrNull = (h: Harness) => sqliteGet(h.dbPath, "SELECT id FROM agent_logs WHERE redaction IS NOT NULL");

  test("the redaction column is part of the hash only when it is set", () => {
    const row = { id: 1, timestamp: "t", method: "GET", path: "/api/x", status: "ALLOWED", user_agent: null, agent_key: null, action_id: null, caller_ip: null, detail: null, amount: null, workspace_id: 1, shadow: null, request_snapshot: null, original_payload: null, modified_payload: null };
    const legacy = crypto.createHash("sha256").update(`${GENESIS_HASH}\n${JSON.stringify([1, "t", "|", "GET /api/x", "ALLOWED", [null, null], null, 1, null, null, null, null, null])}`).digest("hex");
    assert.equal(computeRowHash(GENESIS_HASH, { ...row, redaction: null }), legacy);
    assert.notEqual(computeRowHash(GENESIS_HASH, { ...row, redaction: "{}" }), legacy);
  });

  const v221 = "'ALLOWED', 'BLOCKED', 'QUEUED', 'RATE_LIMITED', 'APPROVED', 'REJECTED', 'RESPONSE_BLOCKED', 'RESPONSE_SCRUBBED'";
  for (const [label, phase, statuses] of [
    ["v2.2.1", 0, v221],
    ["Phase 1", 1, `${v221}, 'WOULD_BLOCK', 'WOULD_REQUIRE_APPROVAL'`],
    ["Phase 2", 2, `${v221}, 'WOULD_BLOCK', 'WOULD_REQUIRE_APPROVAL', 'TOOL_EVENT'`],
  ] as const) {
    test(`a ${label} logs.db migrates without changing a row, twice, and the chain continues`, async () => {
      const dir = dataDir({});
      const dbPath = path.join(dir, "logs.db");
      await new Promise<void>((resolve) => new sqlite3.Database(dbPath, function (this: sqlite3.Database) { this.close(() => resolve()); }));
      // Written out literally, so later code changes cannot move the goalposts.
      const extra = [...(phase >= 1 ? ["policy_mode"] : []), ...(phase >= 2 ? ["tool_schema_hash"] : [])];
      await sqliteRun(dbPath, `CREATE TABLE agent_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL, method TEXT NOT NULL, path TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN (${statuses})), user_agent TEXT, agent_key TEXT, action_id INTEGER, caller_ip TEXT, detail TEXT, amount REAL,
        workspace_id INTEGER, shadow TEXT, request_snapshot TEXT, original_payload TEXT, modified_payload TEXT, prev_hash TEXT, row_hash TEXT, end_user TEXT,
        approved_by TEXT, response_payload TEXT, response_pending INTEGER, end_user_verified INTEGER${extra.map((c) => `, ${c} TEXT`).join("")})`);
      await sqliteRun(dbPath, "CREATE TABLE system_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)");
      let prev = GENESIS_HASH;
      const ts = new Date(Date.now() - 3600_000).toISOString();
      const tool = "ab".repeat(32);
      for (let id = 1; id <= 6; id++) {
        const special = phase > 0 && id % 2 === 0;
        const status = !special ? "ALLOWED" : phase === 2 ? "TOOL_EVENT" : "WOULD_BLOCK";
        const fields: unknown[] = [id, ts, "|10.0.0.1", "POST /api/old", status, ["rule", null], null, 1, null, "ua", null, null, null];
        const values = extra.map((c) => (!special ? null : c === "policy_mode" ? "monitor" : tool));
        values.forEach((v, i) => v && fields.push([extra[i], v]));
        const hash = crypto.createHash("sha256").update(`${prev}\n${JSON.stringify(fields)}`, "utf8").digest("hex");
        await sqliteRun(dbPath, `INSERT INTO agent_logs (id, timestamp, method, path, status, user_agent, caller_ip, detail, workspace_id, prev_hash, row_hash${extra.map((c) => `, ${c}`).join("")})
          VALUES (?, ?, 'POST', '/api/old', ?, 'ua', '10.0.0.1', 'rule', 1, ?, ?${extra.map(() => ", ?").join("")})`, [id, ts, status, prev, hash, ...values]);
        prev = hash;
      }
      await sqliteRun(dbPath, "INSERT INTO system_settings VALUES ('audit_chain_head', ?)", [JSON.stringify({ id: 6, hash: prev })]);
      const old = `SELECT id, status, detail, prev_hash, row_hash${extra.map((c) => `, ${c}`).join("")} FROM agent_logs WHERE id <= 6 ORDER BY id`;
      const before = await sqliteAll(dbPath, old);
      const schema = () => sqliteAll(dbPath, "SELECT name, sql FROM sqlite_master WHERE name LIKE 'agent_logs%' ORDER BY name");
      const [a, b] = [createDatabase(dbPath), createDatabase(dbPath)];
      await Promise.all([a.init(), b.init()]);
      await a.close();
      await b.close();
      const migrated = await schema();
      assert.deepEqual(await sqliteAll(dbPath, old), before);

      const h = await makeHarness({ dir, rules: RULES });
      assert.deepEqual(await schema(), migrated, "re-opening changes nothing");
      assert.equal((await postJson(`${h.base}/api/x`, { k: AWS })).status, 200);
      await waitFor(async () => (await logs(h)).every((r) => r.response_pending !== 1));
      await chainOk(h);
      await sqliteRun(dbPath, "UPDATE agent_logs SET redaction = NULL WHERE id = 7");
      const v = (await h.admin("GET", "/audit/verify")).data;
      assert.deepEqual([v.ok, v.brokenAt], [false, 7], "removing a finding from a sealed row is detected");
    });
  }

  test("an Agency feature is not needed: redaction works on the Community tier", async () => {
    const h = await makeHarness({ rules: RULES, dir: dataDir({}), license: null });
    await sqliteRun(h.dbPath, "UPDATE system_settings SET value = '1' WHERE key = 'trial_started_at'");
    await postJson(`${h.base}/api/x`, { k: AWS });
    assert.deepEqual(h.hits[0].body, { k: "[REDACTED:AWS_ACCESS_KEY]" });
  });
});
