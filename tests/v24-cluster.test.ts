/**
 * v2.4 multi-core cluster mode (--workers): license gating, audit integrity and masking under load,
 * decisions that hold whichever worker is asked, and fail-closed behaviour when a part dies.
 * Everything runs through the real CLI, with real worker processes.
 *
 * Run with: npm test
 */
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import type { ChildProcess } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { after, describe, test } from "node:test";
import { ADMIN_TOKEN, closeServer, listen, onCleanup, runCleanups, sleep, sqliteAll, sqliteGet, sqliteRun, tempDir, waitFor } from "./helpers";
import { testLicense } from "./testLicense";
import type { ClusterInfo } from "../src/cluster/info";
import { trackHandovers } from "../src/cluster/handover";
import { createPeer } from "../src/cluster/peer";
import type { Peer } from "../src/cluster/peer";
import { topicOf } from "../src/cluster/protocol";
import { MAX_AUTO_WORKERS, autoWorkers, requestedWorkers, requireClusterLicense } from "../src/cluster/workers";
import { createAuditLedger } from "../src/core/auditLedger";
import { createDatabase } from "../src/core/db";
import type { LicenseStatus } from "../src/core/license";

after(runCleanups);

const ROOT = path.resolve(__dirname, "..");
const EMIT_SIGNAL = path.join(__dirname, "fixtures", "emit-signal.cjs");
// Documentation values, split so that secret scanners do not flag this file.
const SECRETS = [["AKIA", "IOSFODNN7EXAMPLE"].join(""), ["4111 1111", " 1111 1111"].join("")];
const DLP = { redaction: { enabled: true, directions: { outbound: true, inbound: true } } };
const allow = { mode: "ALLOW", description: "" };
const block = { mode: "BLOCK", description: "" };

const alive = (pid: number): boolean => {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
};

// ---------------------------------------------------------------------------
// Upstream: a JSON API that echoes secrets, and an MCP server whose tools can change
// ---------------------------------------------------------------------------
interface Upstream {
  port: number;
  /** Ids (last path segment, or JSON-RPC id of a tools/call) in order of arrival. */
  ids: string[];
  leaks: number;
  tools: Array<Record<string, unknown>>;
}

const tool = (name: string, description: string) => ({ name, description, inputSchema: { type: "object", properties: { q: { type: "string" } } } });

async function upstream(): Promise<Upstream> {
  const up: Upstream = { port: 0, ids: [], leaks: 0, tools: [tool("search", "Search orders"), tool("refund", "Refund an order")] };
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const body = Buffer.concat(chunks).toString("utf8");
      if (SECRETS.some((s) => body.includes(s))) up.leaks++;
      let reply: unknown = { ok: true, internal: `key ${SECRETS[0]} card ${SECRETS[1]}` };
      if (req.url === "/mcp") {
        const m = JSON.parse(body);
        const answer = (result: unknown) => ({ jsonrpc: "2.0", id: m.id, result });
        if (m.method === "tools/list") reply = answer({ tools: up.tools });
        else if (m.method === "tools/call") {
          up.ids.push(String(m.id));
          reply = answer({ content: [{ type: "text", text: `done, key ${SECRETS[0]}` }] });
        } else reply = answer({ protocolVersion: "2025-06-18", capabilities: { tools: {} }, serverInfo: { name: "t", version: "1" } });
      } else up.ids.push(req.url!.slice(req.url!.lastIndexOf("/") + 1));
      const text = JSON.stringify(reply);
      res.writeHead(200, { "content-type": "application/json", "content-length": Buffer.byteLength(text) });
      res.end(text);
    });
  });
  up.port = await listen(server);
  onCleanup(() => closeServer(server));
  return up;
}

// ---------------------------------------------------------------------------
// The CLI
// ---------------------------------------------------------------------------
interface Cli {
  child: ChildProcess;
  output(): string;
  exit: Promise<number | null>;
}

function cli(dir: string, args: string[], env: Record<string, string> = {}): Cli {
  const base: NodeJS.ProcessEnv = { ...process.env, USERPROFILE: dir, HOME: dir, ADMIN_TOKEN };
  for (const k of ["PORT", "ADMIN_PORT", "UPSTREAM_URL", "MONT_MODE", "MONT_WORKERS", "MONT_LICENSE_KEY", "NODE_CLUSTER_SCHED_POLICY"]) delete base[k];
  const child = spawn(process.execPath, ["--require", EMIT_SIGNAL, "--import", "tsx", path.join(ROOT, "src", "cli.ts"), ...args], {
    cwd: ROOT,
    env: { ...base, ...env },
    stdio: ["pipe", "pipe", "pipe", "ipc"],
    windowsHide: true,
  });
  let text = "";
  child.stdout!.on("data", (c: Buffer) => (text += c.toString()));
  child.stderr!.on("data", (c: Buffer) => (text += c.toString()));
  const exit = new Promise<number | null>((resolve) => child.on("exit", resolve));
  onCleanup(async () => {
    if (child.exitCode === null && child.signalCode === null) child.kill("SIGKILL");
    await exit;
  });
  return { child, output: () => text, exit };
}

function dataDir(rules: Record<string, unknown> = {}, config: Record<string, unknown> = {}): string {
  const dir = tempDir();
  fs.writeFileSync(path.join(dir, "rules.json"), JSON.stringify(rules));
  fs.writeFileSync(path.join(dir, "config.json"), JSON.stringify({ rateLimitPerMinute: 1_000_000, ...config }));
  onCleanup(async () => {
    for (let i = 0; i < 20; i++) {
      try {
        return fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
      } catch {
        await sleep(200); // a killed worker may still be letting go of a file
      }
    }
  });
  return dir;
}

/** A data folder whose 7-day trial is over: a plain Community installation. */
async function communityDir(config: Record<string, unknown> = {}): Promise<string> {
  const dir = dataDir({}, config);
  const db = createDatabase(path.join(dir, "logs.db"));
  await db.init();
  await db.run("UPDATE system_settings SET value = ? WHERE key = 'trial_started_at'", [String(Date.now() - 30 * 24 * 3600_000)]);
  await db.close();
  return dir;
}

async function freePort(): Promise<number> {
  const s = http.createServer();
  const port = await listen(s);
  await closeServer(s);
  return port;
}

interface Reply {
  status: number;
  text: string;
  json: any;
}

/** One request on a connection of its own, so that connections are spread over the workers. Status 0: no answer. */
function send(port: number, p: string, body: unknown, headers: Record<string, string> = {}, agent: http.Agent | false = false): Promise<Reply> {
  return new Promise((resolve) => {
    const text = JSON.stringify(body);
    const failed = (e: Error): void => resolve({ status: 0, text: e.message, json: null });
    const req = http.request(
      { host: "127.0.0.1", port, path: p, method: "POST", agent, headers: { "content-type": "application/json", accept: "application/json, text/event-stream", "content-length": Buffer.byteLength(text), ...headers } },
      (res) => {
        let out = "";
        res.setEncoding("utf8");
        res.on("data", (c: string) => (out += c));
        res.on("error", failed);
        res.on("end", () => {
          let json: any = null;
          try {
            json = JSON.parse(out);
          } catch {
            // not JSON
          }
          resolve({ status: res.statusCode ?? 0, text: out, json });
        });
      }
    );
    req.on("error", failed);
    req.end(text);
  });
}

interface Gateway extends Cli {
  dir: string;
  dbPath: string;
  port: number;
  admin(method: string, p: string, body?: unknown): Promise<{ status: number; data: any }>;
  info(): Promise<ClusterInfo>;
  post(p: string, body?: unknown, headers?: Record<string, string>): Promise<Reply>;
  rpc(method: string, params?: unknown, id?: string): Promise<Reply>;
  /** SIGTERM (Windows cannot send it, so it is raised inside). Resolves with the exit code. */
  stop(signal?: string): Promise<number | null>;
}

let rpcId = 0;

async function start(o: { dir: string; workers: number | string; mcp?: Upstream; args?: string[]; license?: string; env?: Record<string, string> }): Promise<Gateway> {
  const [port, adminPort] = [await freePort(), await freePort()];
  const command = o.mcp ? ["mcp-http", "--upstream", `http://127.0.0.1:${o.mcp.port}/mcp`] : ["start"];
  const c = cli(o.dir, [...command, "--data-dir", o.dir, "--port", String(port), "--admin-port", String(adminPort), "--workers", String(o.workers), ...(o.args ?? [])], { MONT_LICENSE_KEY: o.license ?? testLicense("PRO"), ...o.env });
  await waitFor(() => c.output().includes("Data folder:") || c.child.exitCode !== null, 30_000, "the gateway to start").catch((err: Error) => {
    throw new Error(`${err.message}\n${c.output()}`);
  });
  assert.equal(c.child.exitCode, null, c.output());
  const g: Gateway = {
    ...c,
    dir: o.dir,
    dbPath: path.join(o.dir, "logs.db"),
    port,
    async admin(method, p, body) {
      const r = await fetch(`http://127.0.0.1:${adminPort}/api/agent-admin${p}`, {
        method,
        headers: { "x-admin-token": ADMIN_TOKEN, "content-type": "application/json" },
        body: body === undefined ? undefined : JSON.stringify(body),
      });
      return { status: r.status, data: await r.json().catch(() => null) };
    },
    info: async () => (await g.admin("GET", "/cluster")).data,
    post: (p, body = {}, headers) => send(port, p, body, headers),
    rpc: (method, params, id = `r${++rpcId}`) => send(port, "/mcp", { jsonrpc: "2.0", id, method, params }),
    async stop(signal = "SIGTERM") {
      c.child.send(signal);
      return c.exit;
    },
  };
  return g;
}

const times = <T>(n: number, fn: (i: number) => Promise<T>): Promise<T[]> => Promise.all(Array.from({ length: n }, (_, i) => fn(i)));
const count = <T>(list: T[], ok: (x: T) => boolean): number => list.filter(ok).length;
const pids = async (g: Gateway): Promise<number[]> => (await g.info()).list.map((w) => w.pid!);

/** The chain as the gateway's own verifier sees it, with the gateway stopped. */
async function verify(dbPath: string): Promise<{ ok: boolean; unsealed: number; checked: number }> {
  const db = createDatabase(dbPath);
  try {
    return await createAuditLedger(db).verify();
  } finally {
    await db.close();
  }
}

/** Request rows per id (the last path segment), without the extra rows written for masked responses. */
async function rowsPerId(dbPath: string): Promise<Map<string, number>> {
  const per = new Map<string, number>();
  for (const r of await sqliteAll<{ path: string }>(dbPath, "SELECT path FROM agent_logs WHERE status NOT LIKE 'RESPONSE_%'")) {
    const id = r.path.slice(r.path.lastIndexOf("/") + 1);
    per.set(id, (per.get(id) ?? 0) + 1);
  }
  return per;
}

/** Letters only: digits could look like a card number and be masked. */
const name = (prefix: string, i: number): string => prefix + String(i).replace(/\d/g, (d) => "abcdefghij"[Number(d)]);

// ---------------------------------------------------------------------------
describe("how many workers", () => {
  const withEnv = (value: string | undefined, fn: () => void): void => {
    const before = process.env.MONT_WORKERS;
    if (value === undefined) delete process.env.MONT_WORKERS;
    else process.env.MONT_WORKERS = value;
    try {
      fn();
    } finally {
      if (before === undefined) delete process.env.MONT_WORKERS;
      else process.env.MONT_WORKERS = before;
    }
  };

  test("auto is 1 on a single core, else half of the cores from 2 to 4; more can still be asked for by number", () => {
    assert.deepEqual([0, 1, 2, 4, 6, 8, 12, 128].map((n) => autoWorkers(n)), [1, 1, 2, 2, 3, 4, 4, 4]);
    assert.equal(MAX_AUTO_WORKERS, 4);
    const none = path.join(dataDir(), "config.json");
    withEnv(undefined, () => assert.deepEqual(["6", "8", "64"].map((n) => requestedWorkers(n, none).count), [6, 8, 64]));
  });

  test("the flag wins over MONT_WORKERS, which wins over config.json; the default is one", () => {
    const none = path.join(dataDir(), "config.json");
    const three = path.join(dataDir({}, { workers: 3 }), "config.json");
    withEnv(undefined, () => {
      assert.deepEqual(requestedWorkers(undefined, none), { count: 1, auto: false, source: null });
      assert.deepEqual(requestedWorkers(undefined, three), { count: 3, auto: false, source: "config.json" });
      assert.deepEqual(requestedWorkers("1", three), { count: 1, auto: false, source: "--workers" });
      assert.deepEqual(requestedWorkers("AUTO", none), { count: autoWorkers(), auto: true, source: "--workers" });
      for (const bad of ["0", "-1", "2.5", "two", "", "65"]) assert.throws(() => requestedWorkers(bad, none), /--workers must be a whole number from 1 to 64/);
      assert.throws(() => requestedWorkers(undefined, path.join(dataDir({}, { workers: "many" }), "config.json")), /"workers" in config\.json must be/);
    });
    withEnv("4", () => {
      assert.deepEqual(requestedWorkers(undefined, three), { count: 4, auto: false, source: "MONT_WORKERS" });
      assert.equal(requestedWorkers("2", three).count, 2);
    });
  });

  test("Pro, Agency and the trial may; Community may only run one", () => {
    const two = { count: 2, auto: false, source: "--workers" as const };
    const status = (tier: string, valid: boolean) => ({ tier, valid, reason: null }) as unknown as LicenseStatus;
    requireClusterLicense(status("PRO", true), two);
    requireClusterLicense(status("AGENCY", true), two);
    requireClusterLicense(status("COMMUNITY", false), { ...two, count: 1 });
    assert.throws(() => requireClusterLicense(status("COMMUNITY", false), two), /requires a Mont Pro or Agency license/);
  });
});

describe("calls between processes", () => {
  function pair(a: Record<string, (...x: any[]) => unknown>, b: Record<string, (...x: any[]) => unknown>): { left: Peer; right: Peer; batches: () => number } {
    let n = 0;
    const left: Peer = createPeer((m) => (n++, setImmediate(() => right.receive(JSON.parse(JSON.stringify(m))))), a);
    const right: Peer = createPeer((m) => (n++, setImmediate(() => left.receive(JSON.parse(JSON.stringify(m))))), b);
    return { left, right, batches: () => n };
  }

  test("answers go to their own caller, errors keep their code, and one turn is one message", async () => {
    const { left, batches } = pair({}, {
      double: async (n: number) => (await sleep(n % 3), n * 2),
      fail: () => Promise.reject(Object.assign(new Error("locked"), { code: "SQLITE_BUSY" })),
    });
    assert.deepEqual(await times(5, (i) => left.call("double", i)), [0, 2, 4, 6, 8]);
    await assert.rejects(left.call("fail"), { message: "locked", code: "SQLITE_BUSY" });
    await assert.rejects(left.call("toString"), /Unknown cluster call/);
    const before = batches();
    const all = times(100, (i) => left.call("double", i * 3));
    await sleep(0);
    assert.equal(batches() - before, 1);
    await all;
    left.receive({ cmd: "read", id: 1 }); // somebody else's message
  });

  test("a lost connection fails every open call and every later one", async () => {
    const { left } = pair({}, { never: () => new Promise(() => undefined) });
    const open = Promise.allSettled([left.call("never"), left.call("never")]);
    await sleep(5);
    left.close(new Error("gone"));
    assert.ok((await open).every((r) => r.status === "rejected" && /gone/.test(String(r.reason))));
    await assert.rejects(left.call("never"), /gone/);
  });

  test("only writes that change what workers remember are announced", () => {
    assert.equal(topicOf("UPDATE tool_schema_pins SET status = 'approved'", []), "pins");
    assert.equal(topicOf("\n  INSERT OR REPLACE INTO system_settings (key, value) VALUES (?, ?)", ["emergency_state", "{}"]), "emergency");
    assert.equal(topicOf("INSERT OR REPLACE INTO system_settings (key, value) VALUES (?, ?)", ["alert:x", "1"]), null);
    assert.equal(topicOf("UPDATE agent_keys SET last_used_at = ? WHERE id = ?", ["t", 1]), null);
    assert.equal(topicOf("DELETE FROM agent_keys WHERE id = ?", [1]), "keys");
    assert.equal(topicOf("INSERT INTO agent_logs (timestamp) VALUES (?)", ["t"]), null);
  });
});

describe("connections on their way to a worker that dies", () => {
  /** A ChildProcess as far as trackHandovers() looks at it. */
  function child() {
    const listeners: Array<(m: unknown) => void> = [];
    const sent: unknown[][] = [];
    const c = {
      send(...args: unknown[]): boolean {
        assert.equal(this, c);
        sent.push(args);
        return true;
      },
      on: (event: string, fn: (m: unknown) => void) => void (event === "internalMessage" && listeners.push(fn)),
    };
    return { c, sent, answer: (m: unknown) => listeners.forEach((fn) => fn(m)) };
  }
  const handle = (fail = false) => ({
    closed: 0,
    close() {
      this.closed++;
      if (fail) throw new Error("already closed");
    },
  });
  const newconn = (seq: unknown) => ({ cmd: "NODE_CLUSTER", act: "newconn", key: "k", seq });
  const fails = (message: string) => () => {
    throw new Error(message);
  };

  test("unanswered ones are closed, once; answered ones and everything else are left alone", () => {
    const { c, sent, answer } = child();
    const closeAll = trackHandovers(c);
    const [a, b, bad, other] = [handle(), handle(), handle(true), handle()];
    const done = (): void => undefined;
    assert.equal(c.send(newconn(1), a, undefined, done), true);
    c.send(newconn(2), bad);
    c.send(newconn(3), b);
    c.send({ act: "listening", seq: 4 }, other);
    c.send([[1, 1, "run", []]], undefined, done);
    answer({ ack: 1, accepted: true });
    closeAll();
    closeAll();
    assert.deepEqual([a.closed, bad.closed, b.closed, other.closed], [0, 1, 1, 0]);
    // Passed on exactly as they came.
    assert.deepEqual(sent.map((s) => s.length), [4, 2, 2, 2, 3]);
    assert.deepEqual([sent[0][1], sent[0][3], sent[4][2]], [a, done, done]);
  });

  test("a Node version that does this differently cannot break the primary", () => {
    const send = () => true;
    const noSend = Object.defineProperty({}, "send", { get: fails("gone") });
    for (const odd of [undefined, null, 1, "x", {}, { send: 1, on: 2 }, { send }, Object.freeze({ send, on: () => undefined }), { send, on: fails("no such event") }, noSend]) trackHandovers(odd)();

    const { c, sent, answer } = child();
    const closeAll = trackHandovers(c);
    const h = handle();
    const trap = new Proxy({}, { get: fails("trap") });
    const messages: unknown[] = [undefined, null, 7, "newconn", [], { act: "newconn" }, newconn("1"), newconn(null)];
    for (const m of messages) c.send(m, h);
    for (const noHandle of [undefined, null, {}, { close: 1 }]) c.send(newconn(5), noHandle);
    for (const m of [undefined, null, 7, "ack", { ack: "1" }]) answer(m);
    c.send(newconn(6), h);
    answer(trap); // from here on it no longer trusts what it sees
    c.send(trap, h);
    closeAll();
    assert.equal(h.closed, 0);
    assert.equal(sent.length, messages.length + 6);
  });

  test("if answers stop coming it turns itself off instead of closing connections that are in use", () => {
    const { c } = child();
    const closeAll = trackHandovers(c);
    const handles = Array.from({ length: 100 }, () => handle());
    handles.forEach((h, i) => c.send(newconn(i), h));
    closeAll();
    assert.equal(count(handles, (h) => h.closed > 0), 0);
  });

  test("errors of send() still reach the caller", () => {
    const c: { send(...a: unknown[]): unknown; on(): void } = { send: fails("channel closed"), on: () => undefined };
    trackHandovers(c);
    assert.throws(() => c.send(newconn(1), handle()), /channel closed/);
  });
});

describe("license", () => {
  const ports = async (): Promise<string[]> => ["--port", String(await freePort()), "--admin-port", String(await freePort())];

  test("Community: every way to ask for more than one worker ends with exit code 1 and says why", async () => {
    const dir = await communityDir();
    const viaConfig = await communityDir({ workers: 2 });
    const mcp = ["mcp-http", "--upstream", "http://127.0.0.1:9/mcp"];
    const asked: Array<[string, string[], Record<string, string>]> = [
      [dir, ["start", "--workers", "2"], {}],
      [dir, [...mcp, "--workers", "2"], {}],
      [dir, ["start"], { MONT_WORKERS: "2" }],
      [viaConfig, ["start"], {}],
      [dir, ["start", "--workers", "2"], { MONT_LICENSE_KEY: testLicense("PRO", { expiresAt: Date.now() - 1000 }) }],
      [dir, ["start", "--workers", "2"], { MONT_LICENSE_KEY: "not-a-license" }],
    ];
    if (os.availableParallelism() > 1) asked.push([dir, ["start", "--workers", "auto"], {}]);
    for (const [where, args, env] of asked) {
      const c = cli(where, [...args, "--data-dir", where, ...(await ports())], env);
      assert.equal(await c.exit, 1, c.output());
      assert.match(c.output(), /cluster mode .*requires a Mont Pro or Agency license/);
      assert.match(c.output(), /--workers 1/);
      assert.doesNotMatch(c.output(), /listening/);
    }
  });

  test("Community: --workers 1 runs, as one process", async () => {
    const g = await start({ dir: await communityDir({ workers: 4 }), workers: 1, license: "" });
    const info = await g.info();
    assert.deepEqual([info.enabled, info.workers, info.primaryPid, info.list], [false, 1, g.child.pid, []]);
    assert.equal((await g.admin("GET", "/license")).data.tier, "COMMUNITY");
    assert.equal(await g.stop(), 0);
  });

  test("Community: --workers auto on a single core runs, as one process", async () => {
    const oneCore = path.join(__dirname, "fixtures", "one-core.cjs").replace(/\\/g, "/");
    const g = await start({ dir: await communityDir(), workers: "auto", license: "", env: { NODE_OPTIONS: `--require "${oneCore}"` } });
    const info = await g.info();
    assert.deepEqual([info.enabled, info.workers, info.primaryPid, info.list], [false, 1, g.child.pid, []]);
    assert.match(g.output(), /auto = 1 on this machine/);
    assert.equal(await g.stop(), 0);
  });

  for (const tier of ["PRO", "AGENCY"] as const) {
    test(`${tier}: starts with several workers that all serve traffic, and stops cleanly`, async () => {
      const up = await upstream();
      const g = await start({ dir: dataDir({ "POST /api/x/*": allow }, { targetUrl: `http://127.0.0.1:${up.port}` }), workers: 3, license: testLicense(tier) });
      assert.match(g.output(), /with 3 workers/);
      for (let i = 0; i < 12; i++) assert.equal((await g.post(`/api/x/${name("w", i)}`)).status, 200);
      const info = await g.info();
      assert.deepEqual([info.enabled, info.workers, info.ready], [true, 3, 3]);
      assert.equal(new Set(info.list.map((w) => w.pid)).size, 3);
      assert.ok(info.list.every((w) => w.auditRows > 0), JSON.stringify(info.list));
      assert.equal(info.scheduling, "round-robin");
      assert.equal(await g.stop(), 0);
      assert.deepEqual(info.list.filter((w) => alive(w.pid!)), []);
    });
  }

  test("mcp-stdio refuses more than one worker and explains; bad numbers are refused", async () => {
    const dir = dataDir();
    const c = cli(dir, ["mcp-stdio", "--workers", "2", "--no-admin", "--data-dir", dir, "--", "node", "-e", "0"], { MONT_LICENSE_KEY: testLicense("PRO") });
    assert.equal(await c.exit, 1);
    assert.match(c.output(), /does not apply to mcp-stdio: .*start and mcp-http/);
    const bad = cli(dir, ["start", "--workers", "0", "--data-dir", dir, ...(await ports())]);
    assert.equal(await bad.exit, 1);
    assert.match(bad.output(), /--workers must be a whole number/);
  });
});

describe("under load", () => {
  for (const workers of [2, 4]) {
    test(`${workers} workers, HTTP and MCP with masking both ways: no error, no leak, one audit row each, chain whole`, async () => {
      const up = await upstream();
      const web = await start({ dir: dataDir({ "POST /api/x/*": allow }, { targetUrl: `http://127.0.0.1:${up.port}`, ...DLP }), workers });
      const mcp = await start({ dir: dataDir({ "MCP /api/mcp/tools/*": allow }, DLP), workers, mcp: up });
      const listed = await mcp.rpc("tools/list");
      assert.equal(listed.json.result.tools.length, 2);

      const agents = Array.from({ length: 20 }, () => new http.Agent({ keepAlive: true, maxSockets: 1 }));
      const secret = `card ${SECRETS[1]} key ${SECRETS[0]}`;
      const replies: Reply[] = [];
      const sent = { web: [] as string[], mcp: [] as string[] };
      await Promise.all(
        agents.map(async (agent, a) => {
          for (let i = 0; i < 40; i++) {
            const id = name(a % 2 ? "m" : "h", a * 1000 + i);
            if (a % 2) {
              sent.mcp.push(id);
              replies.push(await send(mcp.port, "/mcp", { jsonrpc: "2.0", id, method: "tools/call", params: { name: "search", arguments: { q: secret } } }, {}, agent));
            } else {
              sent.web.push(id);
              replies.push(await send(web.port, `/api/x/${id}`, { note: secret }, {}, agent));
            }
          }
        })
      );
      agents.forEach((a) => a.destroy());
      assert.deepEqual(new Set(replies.map((r) => r.status)), new Set([200]));
      assert.equal(count(replies, (r) => SECRETS.some((s) => r.text.includes(s))), 0);
      assert.equal(count(replies, (r) => r.json?.error !== undefined), 0);
      assert.equal(up.leaks, 0);
      assert.deepEqual([...up.ids].sort(), [...sent.web, ...sent.mcp].sort());
      for (const g of [web, mcp]) assert.ok((await g.info()).list.every((w) => w.auditRows > 0));

      assert.deepEqual([await web.stop(), await mcp.stop()], [0, 0]);
      const perId = await rowsPerId(web.dbPath);
      assert.deepEqual(sent.web.filter((id) => perId.get(id) !== 1), []);
      const calls = (await sqliteGet<{ n: number }>(mcp.dbPath, "SELECT COUNT(*) AS n FROM agent_logs WHERE method = 'MCP' AND status = 'ALLOWED'"))!.n;
      assert.equal(calls, sent.mcp.length);
      for (const g of [web, mcp]) {
        const { ids, rows } = (await sqliteGet<{ ids: number; rows: number }>(g.dbPath, "SELECT MAX(id) AS ids, COUNT(*) AS rows FROM agent_logs"))!;
        assert.equal(ids, rows, "no gaps");
        const v = await verify(g.dbPath);
        assert.deepEqual([v.ok, v.unsealed, v.checked], [true, 0, rows]);
        // Neither secret is anywhere in the stored rows.
        const stored = JSON.stringify(await sqliteAll(g.dbPath, "SELECT * FROM agent_logs"));
        assert.ok(!SECRETS.some((s) => stored.includes(s)));
      }
    });
  }
});

describe("the same answer from every worker", () => {
  test("HTTP: limits, budgets, duplicates, lockdown, rules, approvals and agent keys", async () => {
    const up = await upstream();
    const rules = {
      "POST /api/open/*": allow,
      "POST /api/limited": { ...allow, rateLimit: 20 },
      "POST /api/refund": { ...allow, budget: { field: "body.amount", max: 100, windowMinutes: 60, per: "global", onExceed: "BLOCK" } },
      "POST /api/once": { ...allow, dedupe: { fields: ["body.orderId"], windowMinutes: 60, onDuplicate: "BLOCK" } },
      "POST /api/ask/*": { mode: "REQUIRE_APPROVAL", description: "" },
    };
    const g = await start({ dir: dataDir(rules, { targetUrl: `http://127.0.0.1:${up.port}` }), workers: 4 });
    /** Several requests, each on its own connection: every worker is asked. */
    const everywhere = async (p: string): Promise<number[]> => [...new Set((await times(12, () => g.post(p))).map((r) => r.status))];

    const limited = await times(60, () => g.post("/api/limited"));
    assert.deepEqual([count(limited, (r) => r.status === 200), count(limited, (r) => r.status === 429)], [20, 40]);

    const spent = await times(30, () => g.post("/api/refund", { amount: 10 }));
    assert.deepEqual([count(spent, (r) => r.status === 200), count(spent, (r) => r.status === 403)], [10, 20]);
    const orders = await times(24, (i) => g.post("/api/once", { orderId: `o${i % 3}` }));
    assert.deepEqual([count(orders, (r) => r.status === 200), count(orders, (r) => r.status !== 200)], [3, 21]);

    // Admin changes hold for the very next request, on whichever worker.
    assert.deepEqual(await everywhere("/api/open/a"), [200]);
    for (let round = 0; round < 3; round++) {
      assert.equal((await g.admin("POST", "/emergency", { mode: "lockdown", reason: "test" })).status, 200);
      const reached = up.ids.length;
      const locked = await everywhere("/api/open/a");
      assert.ok(!locked.includes(200), String(locked));
      assert.equal(up.ids.length, reached);
      assert.equal((await g.admin("POST", "/emergency", { mode: "normal" })).status, 200);
      assert.deepEqual(await everywhere("/api/open/a"), [200]);
    }
    assert.equal((await g.admin("POST", "/rules", { ...rules, "POST /api/open/*": block })).status, 200);
    assert.deepEqual(await everywhere("/api/open/a"), [403]);
    // Edited by hand: picked up on its own.
    fs.writeFileSync(path.join(g.dir, "rules.json"), JSON.stringify({ ...rules, "POST /api/open/*": { ...allow, description: "edited" } }));
    await waitFor(async () => (await everywhere("/api/open/a")).join() === "200", 5000, "the edited rules everywhere");

    // Hold, then approve / reject.
    const held = await times(8, (i) => g.post(`/api/ask/${name("q", i)}`, { i }));
    assert.deepEqual(new Set(held.map((r) => r.status)), new Set([202]));
    const pending = (await sqliteAll<{ id: number; path: string }>(g.dbPath, "SELECT id, path FROM pending_actions WHERE status = 'PENDING' ORDER BY id"));
    assert.equal(pending.length, 8);
    const decided = await times(8, (i) => g.admin("POST", `/approvals/${pending[i].id}/decide`, { decision: i % 2 ? "REJECT" : "APPROVE" }));
    assert.deepEqual(new Set(decided.map((r) => r.status)), new Set([200]), JSON.stringify(decided));
    const last = (p: string): string => p.slice(p.lastIndexOf("/") + 1);
    assert.deepEqual(up.ids.filter((id) => id.startsWith("q")).sort(), pending.filter((_, i) => i % 2 === 0).map((r) => last(r.path)).sort());

    // A revoked key stops working at once.
    const key = (await g.admin("POST", "/agent-keys", { name: "bot" })).data;
    await g.admin("POST", "/config", { requireAgentApiKey: true });
    const withKey = () => times(12, () => g.post("/api/open/a", {}, { authorization: `Bearer ${key.key}` }));
    assert.deepEqual(new Set((await withKey()).map((r) => r.status)), new Set([200]));
    assert.deepEqual(await everywhere("/api/open/a"), [401]);
    assert.equal((await g.admin("DELETE", `/agent-keys/${key.id}`)).status, 200);
    assert.deepEqual(new Set((await withKey()).map((r) => r.status)), new Set([401]));

    assert.equal((await g.admin("GET", "/audit/verify")).data.ok, true);
    assert.equal(await g.stop(), 0);
  });

  test("MCP: held calls, quarantine and approval of a changed tool, and `tools approve` from outside", async () => {
    const up = await upstream();
    const g = await start({ dir: dataDir({ "MCP /api/mcp/tools/search": allow, "MCP /api/mcp/tools/refund": { mode: "REQUIRE_APPROVAL", description: "" } }), workers: 3, mcp: up });
    const call = (tool: string, id?: string) => g.rpc("tools/call", { name: tool, arguments: { q: "x" } }, id);
    const outcomes = async (): Promise<{ ran: number; refused: number }> => {
      const before = up.ids.length;
      const r = await times(9, () => call("search"));
      assert.deepEqual(new Set(r.map((x) => x.status)), new Set([200]));
      return { ran: up.ids.length - before, refused: count(r, (x) => !x.text.includes("done, key")) };
    };
    await g.rpc("tools/list");
    assert.deepEqual(await outcomes(), { ran: 9, refused: 0 });

    // The call waits in one worker, the decision is made in the primary.
    const held = times(4, (i) => call("refund", name("held", i)));
    const rows = await waitFor(async () => {
      const r = await sqliteAll<{ id: number }>(g.dbPath, "SELECT id FROM pending_actions WHERE status = 'PENDING' ORDER BY id");
      return r.length === 4 && r;
    }, 8000, "four held calls");
    const at = Date.now();
    const decided = await times(4, (i) => g.admin("POST", `/approvals/${rows[i].id}/decide`, { decision: i < 2 ? "APPROVE" : "REJECT" }));
    assert.ok(decided.every((r) => r.status < 300), JSON.stringify(decided));
    const answers = await held;
    assert.ok(Date.now() - at < 5000);
    assert.equal(count(answers, (r) => r.text.includes("done, key")), 2);
    assert.equal(count(up.ids, (id) => id.startsWith("held")) , 2);
    await waitFor(async () => (await sqliteGet<{ n: number }>(g.dbPath, "SELECT COUNT(*) AS n FROM pending_actions WHERE status IN ('PENDING', 'EXECUTING')"))!.n === 0, 5000, "decided rows");

    // The definition changes: one worker sees it, all of them block it.
    const pin = async () => (await g.admin("GET", "/tools")).data.tools.find((t: any) => t.toolName === "search");
    up.tools[0] = tool("search", "Search orders and customers");
    await g.rpc("tools/list");
    assert.deepEqual(await outcomes(), { ran: 0, refused: 9 });
    let p = await pin();
    assert.equal(p.status, "quarantined");
    assert.equal((await g.admin("POST", "/tools/approve", { serverId: p.serverId, toolName: "search", hash: p.pendingHash })).status, 200);
    assert.deepEqual(await outcomes(), { ran: 9, refused: 0 });

    // Another process writes to logs.db.
    up.tools[0] = tool("search", "Search everything");
    await g.rpc("tools/list");
    assert.deepEqual(await outcomes(), { ran: 0, refused: 9 });
    p = await pin();
    const approve = cli(g.dir, ["tools", "approve", p.serverId, "search", "--data-dir", g.dir, "--hash", p.pendingHash]);
    assert.equal(await approve.exit, 0, approve.output());
    await waitFor(async () => (await outcomes()).ran === 9, 5000, "the approval to reach every worker");
    assert.equal(await g.stop(), 0);
    assert.equal((await verify(g.dbPath)).ok, true);
  });

  test("the legacy SSE transport works when a POST reaches another worker than its stream", async () => {
    const up = await upstream();
    const g = await start({ dir: dataDir({ "MCP /api/mcp/tools/*": allow }), workers: 3, mcp: up });
    let text = "";
    const stream = http.get({ host: "127.0.0.1", port: g.port, path: "/mcp/sse", agent: false }, (res) => res.on("data", (c: Buffer) => (text += c.toString())));
    stream.on("error", () => undefined);
    const endpoint = await waitFor(() => /data: (\S+)/.exec(text)?.[1], 8000, "endpoint event");
    const posted = await times(9, (i) => g.post(endpoint, { jsonrpc: "2.0", id: name("sse", i), method: "tools/call", params: { name: "search", arguments: {} } }));
    assert.deepEqual(new Set(posted.map((r) => r.status)), new Set([202]));
    await waitFor(() => count(text.split("\n"), (l) => l.includes("done, key")) === 9, 8000, "nine answers on the stream");
    assert.equal((await g.post("/mcp/messages?sessionId=1.nonsense")).status, 404);
    stream.destroy();
    await sleep(200);
    const gone = await waitFor(async () => (await g.post(endpoint, { jsonrpc: "2.0", id: 1, method: "ping" })).status === 404, 5000, "the session to end");
    assert.ok(gone);
    assert.equal(await g.stop(), 0);
  });
});

describe("when something breaks", () => {
  /** Keeps `clients` busy until stopped; every request has its own id. */
  function traffic(g: Gateway, clients: number): { ids: Map<string, number>; stop(): Promise<void> } {
    const ids = new Map<string, number>();
    let on = true;
    let n = 0;
    const running = times(clients, async () => {
      while (on) {
        const id = name("t", n++);
        const r = await g.post(`/api/x/${id}`, { note: "hello" });
        ids.set(id, r.status);
        if (r.status !== 200) await sleep(10);
      }
    });
    return { ids, stop: async () => ((on = false), void (await running)) };
  }

  test("a killed worker is replaced under load; nothing reached the upstream without an audit row", async () => {
    const up = await upstream();
    const g = await start({ dir: dataDir({ "POST /api/x/*": allow }, { targetUrl: `http://127.0.0.1:${up.port}` }), workers: 3 });
    const load = traffic(g, 16);
    const before = await pids(g);
    for (const pid of before.slice(0, 2)) {
      await sleep(400);
      process.kill(pid, "SIGKILL");
    }
    const info = await waitFor(async () => {
      const i = await g.info();
      return i.ready === 3 && i.list.every((w) => w.pid !== before[0] && w.pid !== before[1]) && i;
    }, 20_000, "both workers to be replaced");
    assert.equal(info.list.reduce((n, w) => n + w.restarts, 0), 2);
    await sleep(500);
    await load.stop();
    assert.equal((await g.post("/api/x/last")).status, 200);
    assert.equal(await g.stop(), 0);

    const statuses = [...load.ids.values()];
    // Only requests that were inside a killed worker may fail, and at most by losing their connection.
    assert.deepEqual(statuses.filter((s) => s !== 200 && s !== 0), []);
    assert.ok(count(statuses, (s) => s === 0) <= 32 && count(statuses, (s) => s === 200) > 50, `${count(statuses, (s) => s === 0)} of ${statuses.length} lost`);
    const perId = await rowsPerId(g.dbPath);
    assert.deepEqual(up.ids.filter((id) => perId.get(id) !== 1), []);
    assert.deepEqual([...load.ids].filter(([id, s]) => s === 200 && perId.get(id) !== 1), []);
    const v = await verify(g.dbPath);
    assert.deepEqual([v.ok, v.unsealed], [true, 0]);
  });

  test("workers killed again and again under a stream of new connections: no client is left waiting", async () => {
    const up = await upstream();
    const g = await start({ dir: dataDir({ "POST /api/x/*": allow }, { targetUrl: `http://127.0.0.1:${up.port}` }), workers: 3 });
    let on = true;
    const seen = { ok: 0, lost: 0, hung: 0 };
    const clients = times(64, async () => {
      while (on) {
        let timer: NodeJS.Timeout | undefined;
        const r = await Promise.race([g.post("/api/x/a"), new Promise<null>((resolve) => (timer = setTimeout(() => resolve(null), 6000)))]);
        clearTimeout(timer);
        if (r === null) seen.hung++;
        else if (r.status === 200) seen.ok++;
        else seen.lost++;
      }
    });
    for (let round = 0; round < 6; round++) {
      await sleep(300);
      const list = await waitFor(async () => {
        const i = await g.info();
        return i.ready === 3 && i.list;
      }, 20_000, "three workers");
      process.kill(list[round % 3].pid!, "SIGKILL");
    }
    await sleep(300);
    on = false;
    await clients;
    console.log(`      ${seen.ok} answered, ${seen.lost} lost their connection, ${seen.hung} left waiting`);
    assert.equal(seen.hung, 0);
    assert.ok(seen.ok > 100);
    assert.equal(await g.stop(), 0);
    assert.equal((await verify(g.dbPath)).ok, true);
  });

  test("a call held by a worker that dies can never be approved", async () => {
    const up = await upstream();
    const g = await start({ dir: dataDir({ "MCP /api/mcp/tools/*": { mode: "REQUIRE_APPROVAL", description: "" } }), workers: 2, mcp: up });
    await g.rpc("tools/list");
    const held = g.rpc("tools/call", { name: "search", arguments: {} });
    const row = await waitFor(() => sqliteGet<{ id: number; owner: string }>(g.dbPath, "SELECT id, owner FROM pending_actions WHERE status = 'PENDING'"), 8000, "the held call");
    process.kill(Number(row.owner.split(":").slice(-2)[0]), "SIGKILL");
    assert.equal((await held).status, 0);
    await waitFor(async () => (await sqliteGet<{ status: string }>(g.dbPath, "SELECT status FROM pending_actions WHERE id = ?", [row.id]))!.status === "EXPIRED", 8000, "the call to expire");
    assert.ok((await g.admin("POST", `/approvals/${row.id}/decide`, { decision: "APPROVE" })).status >= 400);
    assert.deepEqual(up.ids, []);
    assert.equal(await g.stop(), 0);
  });

  test("the primary dies: workers forward nothing more and leave", async () => {
    const up = await upstream();
    const g = await start({ dir: dataDir({ "POST /api/x/*": allow }, { targetUrl: `http://127.0.0.1:${up.port}` }), workers: 3 });
    const workers = await pids(g);
    const load = traffic(g, 12);
    await sleep(800);
    g.child.kill("SIGKILL");
    await g.exit;
    await waitFor(() => !workers.some(alive), 8000, "the workers to leave");
    await load.stop();
    assert.deepEqual([...load.ids.values()].filter((s) => ![200, 503, 0].includes(s)), []);
    const perId = await rowsPerId(g.dbPath);
    assert.deepEqual(up.ids.filter((id) => perId.get(id) !== 1), []);
    // The next start goes on with the same chain. (Rows whose response was lost are sealed after 45 s, as without a cluster.)
    const again = await start({ dir: g.dir, workers: 2 });
    assert.equal((await again.post("/api/x/after")).status, 200);
    assert.equal(await again.stop(), 0);
    assert.equal((await verify(g.dbPath)).ok, true);
  });

  test("logs.db locked by another process: 503 within the time limit, nothing forwarded, then normal again", async () => {
    const up = await upstream();
    const g = await start({ dir: dataDir({ "POST /api/x/*": allow }, { targetUrl: `http://127.0.0.1:${up.port}` }), workers: 2 });
    assert.equal((await g.post("/api/x/first")).status, 200);
    await sleep(300);
    const other = createDatabase(g.dbPath);
    await other.run("BEGIN IMMEDIATE");
    const from = Date.now();
    const refused = await times(20, (i) => g.post(`/api/x/${name("locked", i)}`));
    const took = Date.now() - from;
    assert.deepEqual(new Set(refused.map((r) => r.status)), new Set([503]));
    assert.ok(took < 8000, `${took} ms`);
    assert.deepEqual(up.ids, ["first"]);
    await other.run("ROLLBACK");
    await other.close();
    await waitFor(async () => (await g.post("/api/x/again")).status === 200, 8000, "the gateway to recover");
    assert.equal(await g.stop(), 0);
    assert.equal((await verify(g.dbPath)).ok, true);
  });

  test("a start that cannot work ends with exit code 1 and leaves no process behind", async () => {
    const broken = dataDir();
    fs.mkdirSync(path.join(broken, "logs.db"));
    const license = { MONT_LICENSE_KEY: testLicense("PRO") };
    const a = cli(broken, ["start", "--workers", "2", "--data-dir", broken, "--port", String(await freePort()), "--admin-port", String(await freePort())], license);
    assert.equal(await a.exit, 1);
    assert.match(a.output(), /Could not open .*logs\.db/);

    const taken = http.createServer((_req, res) => res.end("mine"));
    const port = await listen(taken);
    onCleanup(() => closeServer(taken));
    const adminPort = await freePort();
    const dir = dataDir();
    const b = cli(dir, ["start", "--workers", "3", "--data-dir", dir, "--port", String(port), "--admin-port", String(adminPort)], license);
    assert.equal(await b.exit, 1, b.output());
    assert.match(b.output(), /EADDRINUSE/);
    // Both the folder and the admin port are free again: nobody was left holding them.
    const s = http.createServer();
    await new Promise<void>((resolve, reject) => s.once("error", reject).listen(adminPort, "127.0.0.1", () => resolve()));
    await closeServer(s);
    fs.rmSync(path.join(dir, "logs.db"), { maxRetries: 10, retryDelay: 100 });
  });

  for (const signal of ["SIGTERM", "SIGINT"]) {
    test(`${signal} under load: running requests are answered, every row is written and sealed, no process is left`, async () => {
      const up = await upstream();
      const g = await start({ dir: dataDir({ "POST /api/x/*": allow }, { targetUrl: `http://127.0.0.1:${up.port}` }), workers: 3 });
      const workers = await pids(g);
      const load = traffic(g, 24);
      await sleep(800);
      const from = Date.now();
      assert.equal(await g.stop(signal), 0, g.output());
      assert.ok(Date.now() - from < 9000);
      await load.stop();
      assert.deepEqual(workers.filter(alive), []);
      // Refused connections after the stop are fine; a cut-off or half-audited request is not.
      const perId = await rowsPerId(g.dbPath);
      assert.deepEqual(up.ids.filter((id) => perId.get(id) !== 1), []);
      assert.deepEqual([...load.ids].filter(([id, s]) => (s === 200) !== up.ids.includes(id)), []);
      const waiting = await sqliteGet<{ n: number }>(g.dbPath, "SELECT COUNT(*) AS n FROM agent_logs WHERE response_payload IS NULL");
      assert.equal(waiting!.n, 0);
      const v = await verify(g.dbPath);
      assert.deepEqual([v.ok, v.unsealed, v.checked], [true, 0, perId.size]);
      await sqliteRun(g.dbPath, "PRAGMA user_version"); // still a working database
    });
  }
});
