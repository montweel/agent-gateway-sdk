/** Part 2: reliability and fail-closed scenarios. Every gateway here is the published build in its own process. */
import fs from "fs";
import http from "http";
import path from "path";
import readline from "readline";
import sqlite3 from "sqlite3";
import { DIST, Proc, Reader, UNSEALED, WORK, admin, allow, dataDir, describeVerify, isUp, launchGateway, nextId, readAudit, sleep, startGateway, startStub, strayPids, verifyChain, waitFor } from "./lib";
import type { Gateway, RuleSet, StubReport } from "./lib";
import { closedLoop, httpShot, send } from "./load";
import type { Reply } from "./load";

export interface Outcome {
  area: string;
  scenario: string;
  pass: boolean;
  /** Documented in the README: nothing can run when a process is killed outright. */
  knownLimit?: boolean;
  detail: string;
}

type Stub = Awaited<ReturnType<typeof startStub>>;
const upstreamOf = (stub: Stub): Record<string, unknown> => ({ targetUrl: `http://127.0.0.1:${stub.port}` });
const ORDERS: RuleSet = { "POST /api/orders/*": allow, "POST /api/slow/*": allow };
const HEALTHY = JSON.stringify(ORDERS);

const tally = (replies: Reply[]): Record<string, number> => {
  const out: Record<string, number> = {};
  for (const r of replies) out[r.status || "no answer"] = (out[r.status || "no answer"] ?? 0) + 1;
  return out;
};
const show = (t: Record<string, number>): string => Object.entries(t).map(([k, n]) => `${n}x ${k}`).join(", ") || "none";

/** Sends `count` requests at once and returns the replies. */
async function burst(port: number, route: string, count: number, timeoutMs?: number): Promise<Reply[]> {
  const agent = new http.Agent({ keepAlive: true, maxSockets: 50 });
  try {
    return await Promise.all(
      Array.from({ length: count }, () => {
        const id = nextId();
        return send(agent, port, `/api/${route}/${id}`, id, '{"amount":5}', () => null, timeoutMs);
      })
    );
  } finally {
    agent.destroy();
  }
}

const allSealed = async (dbPath: string, timeoutMs: number): Promise<boolean> => {
  const r = new Reader(dbPath);
  try {
    return await waitFor(async () => (await r.value(UNSEALED)) === 0, timeoutMs, 200);
  } finally {
    await r.close();
  }
};

// ---------------------------------------------------------------------------
// 1. Allow / hold / block under load
// ---------------------------------------------------------------------------
export async function policyUnderLoad(): Promise<Outcome[]> {
  const stub = await startStub();
  const g = await startGateway(
    dataDir("policy", { "POST /api/orders/*": allow, "POST /api/refunds/*": { mode: "REQUIRE_APPROVAL", description: "" }, "POST /api/secrets/*": { mode: "BLOCK", description: "" } }, upstreamOf(stub))
  );
  const expected = { orders: 200, refunds: 202, secrets: 403, unlisted: 403 } as const;
  const [orders, refunds, secrets, unlisted] = await Promise.all([burst(g.port, "orders", 1200), burst(g.port, "refunds", 300), burst(g.port, "secrets", 300), burst(g.port, "unlisted", 300)]);
  const got = { orders, refunds, secrets, unlisted };
  const wrong = Object.entries(got).flatMap(([route, replies]) => replies.filter((r) => r.status !== expected[route as keyof typeof expected]));
  const first = await stub.call<StubReport>("take");
  const allowed = new Set(orders.map((r) => r.id));
  const leaked = first.ids.filter((id) => !allowed.has(id));

  const { data: held } = await admin<Array<{ id: number; path: string }>>(g, "GET", "/approvals?status=PENDING&limit=500");
  const approve = held.slice(0, 20);
  const reject = held.slice(20, 40);
  const decided = await Promise.all([
    ...approve.map((a) => admin(g, "POST", `/approvals/${a.id}/decide`, { decision: "APPROVE" })),
    ...reject.map((a) => admin(g, "POST", `/approvals/${a.id}/decide`, { decision: "REJECT" })),
  ]);
  await sleep(300);
  const executed = (await stub.call<StubReport>("take")).ids.sort();
  const want = approve.map((a) => a.path.slice(a.path.lastIndexOf("/") + 1)).sort();
  const exact = JSON.stringify(executed) === JSON.stringify(want);
  await g.proc.shutdown();
  const v = await verifyChain(g.dbPath);
  await stub.kill();
  return [
    {
      area: "3-way policy",
      scenario: "2,100 mixed requests at once",
      pass: wrong.length === 0 && leaked.length === 0 && first.ids.length === orders.length && v.ok,
      detail: `allow: ${show(tally(orders))}; hold: ${show(tally(refunds))}; block: ${show(tally(secrets))}; unlisted: ${show(tally(unlisted))}. ${leaked.length} held/blocked requests reached the upstream. ${describeVerify(v)}`,
    },
    {
      area: "3-way policy",
      scenario: "Approve 20 / reject 20 held requests",
      pass: exact && held.length === 300 && decided.every((d) => d.status === 200),
      detail: `${held.length} held; ${executed.length} executed after approval, ${exact ? "exactly the approved ones, once each" : "NOT the approved set"}`,
    },
  ];
}

// ---------------------------------------------------------------------------
// 2. Hard kill. kill() runs first and recover() last: interrupted rows only seal after a 45 s grace period.
// ---------------------------------------------------------------------------
const alive = (pid: number): boolean => {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
};

interface StdioClient {
  name: string;
  proc: Proc;
  answered: number;
  sent: number;
  stop(): void;
}

async function stdioClient(dir: string, name: string, flag: string[]): Promise<StdioClient> {
  const state = path.join(WORK, "mcp-state");
  fs.mkdirSync(state, { recursive: true });
  const server = path.join(__dirname, "mcp-server.mjs");
  const proc = new Proc([path.join(DIST, "cli.js"), "mcp-stdio", "--no-admin", "--data-dir", dir, "--server-id", name, "--", "node", `"${server}"`, `"${state}"`, name, ...flag].map((a) => (process.platform === "win32" ? a : a.replace(/"/g, ""))), {
    cwd: dir,
    ipc: false,
    pipeOut: true,
  });
  const client: StdioClient = { name, proc, answered: 0, sent: 0, stop: () => undefined };
  let listed = false;
  readline.createInterface({ input: proc.child.stdout! }).on("line", (line) => {
    const m = JSON.parse(line) as { id: unknown; result?: { tools?: unknown; isError?: boolean } };
    if (m.id === 1 && m.result?.tools) listed = true;
    else if (typeof m.id === "string" && m.result && !m.result.isError) client.answered++;
  });
  const write = (m: unknown): void => void proc.child.stdin!.write(`${JSON.stringify(m)}\n`);
  write({ jsonrpc: "2.0", id: 0, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "bench", version: "1" } } });
  write({ jsonrpc: "2.0", id: 1, method: "tools/list" });
  if (!(await waitFor(() => listed || proc.exited, 15_000)) || proc.exited) throw new Error(`mcp-stdio did not start: ${proc.output.slice(-1500)}`);
  const timer = setInterval(() => {
    if (proc.exited) return;
    const ref = nextId();
    client.sent++;
    write({ jsonrpc: "2.0", id: ref, method: "tools/call", params: { name: "search_orders", arguments: { ref } } });
  }, 10);
  client.stop = () => clearInterval(timer);
  return client;
}

export interface Killed {
  dir: string;
  dbPath: string;
  killedAt: number;
  acknowledged: string[];
  forwarded: string[];
  mcpExecuted: string[];
  outcomes: Outcome[];
}

export async function hardKill(): Promise<Killed> {
  const stub = await startStub();
  const dir = dataDir("kill", { ...ORDERS, "MCP /api/mcp/tools/*": allow }, upstreamOf(stub));
  const g = await startGateway(dir);
  const clients = [await stdioClient(dir, "normal", []), await stdioClient(dir, "stubborn", ["ignore-eof"])];
  const state = path.join(WORK, "mcp-state");
  const pids = Object.fromEntries(clients.map((c) => [c.name, JSON.parse(fs.readFileSync(path.join(state, `${c.name}.pid.json`), "utf8")) as { pid: number; parent: number }]));

  const slow = closedLoop(httpShot(g.port, 0, "slow"), 40, 0, 1500);
  const fast = closedLoop(httpShot(g.port), 10, 0, 1500);
  await sleep(1100);
  // TerminateProcess on Windows, SIGKILL elsewhere: no handler runs.
  g.proc.child.kill("SIGKILL");
  for (const c of clients) c.proc.child.kill("SIGKILL");
  const killedAt = Date.now();
  const replies = [...(await slow).replies, ...(await fast).replies];
  for (const c of clients) c.stop();
  await waitFor(() => g.proc.exited && clients.every((c) => c.proc.exited), 5000);
  await waitFor(() => Object.values(pids).every((p) => !alive(p.pid)), 3000);

  const outcomes: Outcome[] = [];
  const acknowledged = replies.filter((r) => r.status === 200).map((r) => r.id);
  const forwarded = (await stub.call<StubReport>("take")).ids;
  await stub.kill();
  for (const c of clients) {
    const p = pids[c.name];
    // The parent is the shell Mont starts on Windows; elsewhere it is the gateway itself.
    const left = [alive(p.pid) ? `server pid ${p.pid}` : "", process.platform === "win32" && alive(p.parent) ? `shell pid ${p.parent}` : ""].filter(Boolean);
    if (alive(p.pid)) strayPids.add(p.pid);
    if (process.platform === "win32" && alive(p.parent)) strayPids.add(p.parent);
    outcomes.push({
      area: "Hard kill",
      scenario: c.name === "normal" ? "No orphan: MCP server that exits when stdin closes" : "No orphan: MCP server that ignores stdin closing",
      pass: left.length === 0 && c.answered > 0,
      knownLimit: c.name === "stubborn",
      detail: `${c.sent} calls sent, ${c.answered} answered before the kill; 3 s later: ${left.length ? `STILL RUNNING (${left.join(", ")})` : "nothing left"}`,
    });
  }
  const mcpExecuted = clients.flatMap((c) => {
    const file = path.join(state, `${c.name}.calls`);
    return fs.existsSync(file) ? fs.readFileSync(file, "utf8").split("\n").filter(Boolean) : [];
  });
  return { dir, dbPath: g.dbPath, killedAt, acknowledged, forwarded, mcpExecuted, outcomes };
}

export async function recover(k: Killed): Promise<Outcome[]> {
  const wait = k.killedAt + 47_000 - Date.now();
  if (wait > 0) await sleep(wait);
  const g = await startGateway(k.dir);
  const works = (await admin<unknown>(g, "GET", "/audit/verify")).status === 200;
  const sealed = await allSealed(k.dbPath, 15_000);
  await g.proc.shutdown();
  const audit = await readAudit(k.dbPath);
  const r = new Reader(k.dbPath);
  const integrity = (await r.all<{ integrity_check: string }>("PRAGMA integrity_check")).map((x) => x.integrity_check).join("; ");
  const mcp = await r.all<{ request_snapshot: string }>("SELECT request_snapshot FROM agent_logs WHERE method = 'MCP' AND status = 'ALLOWED'");
  await r.close();
  const refs = new Set(mcp.map((x) => (JSON.parse(x.request_snapshot) as { body: { ref: string } }).body.ref));
  const missing = [...k.acknowledged, ...k.forwarded].filter((id) => audit.perId.get(id) !== 1);
  const missingMcp = k.mcpExecuted.filter((ref) => !refs.has(ref));
  const inFlight = k.forwarded.length - k.acknowledged.length;
  return [
    {
      area: "Hard kill",
      scenario: "Restart on the same logs.db: WAL recovery and hash chain",
      pass: works && sealed && integrity === "ok" && audit.verify.ok && audit.verify.unsealed === 0,
      detail: `integrity_check ${integrity}; ${describeVerify(audit.verify)}`,
    },
    {
      area: "Hard kill",
      scenario: "Nothing executed without an audit row",
      pass: missing.length === 0 && missingMcp.length === 0 && k.forwarded.length > 0 && k.mcpExecuted.length > 0 && inFlight > 0,
      detail: `${k.forwarded.length} HTTP requests reached the upstream (${inFlight} unanswered at the kill), ${k.mcpExecuted.length} MCP calls executed; missing rows: ${missing.length} HTTP, ${missingMcp.length} MCP`,
    },
  ];
}

// ---------------------------------------------------------------------------
// 3. Corrupted / missing rules.json
// ---------------------------------------------------------------------------
const BROKEN: Array<[string, string | null]> = [
  ["garbage", "\u0000\u0001 not json {{{"],
  ["truncated", HEALTHY.slice(0, -12)],
  ["wrong shape (array)", '["POST /api/orders/*"]'],
  ["invalid mode", '{"POST /api/orders/*":{"mode":"ALOW","description":""}}'],
  ["empty file", ""],
  ["missing", null],
];

export async function brokenRules(): Promise<Outcome[]> {
  const stub = await startStub();
  const refusals = (replies: Reply[]): boolean => replies.every((r) => r.status === 403 || r.status === 503);

  const live = await startGateway(dataDir("rules-live", ORDERS, upstreamOf(stub)));
  const file = path.join(live.dir, "rules.json");
  const during: string[] = [];
  let livePass = true;
  for (const [name, content] of BROKEN) {
    const before = await burst(live.port, "orders", 5);
    if (content === null) fs.rmSync(file);
    else fs.writeFileSync(file, content);
    const replies = await burst(live.port, "orders", 30);
    fs.writeFileSync(file, HEALTHY);
    const after = await burst(live.port, "orders", 5);
    const ok = refusals(replies) && [...before, ...after].every((r) => r.status === 200);
    livePass &&= ok;
    during.push(`${name}: ${show(tally(replies))}${ok ? "" : " (WRONG)"}`);
  }
  await live.proc.kill();
  const reached = (await stub.call<StubReport>("take")).ids.length;

  const atStart = await Promise.all(
    BROKEN.map(async ([name, content]) => {
      const g = await launchGateway(dataDir("rules-start", content, upstreamOf(stub)));
      const up = await isUp(g);
      const replies = up ? await burst(g.port, "orders", 30) : [];
      await g.proc.kill();
      return { ok: refusals(replies), text: `${name}: ${up ? show(tally(replies)) : "did not start"}` };
    })
  );
  const leaked = (await stub.call<StubReport>("take")).ids.length;
  await stub.kill();
  return [
    { area: "rules.json", scenario: "Broken or deleted while running, then restored", pass: livePass && reached === BROKEN.length * 10, detail: `${during.join("; ")}. Traffic resumed after each repair` },
    { area: "rules.json", scenario: "Broken or missing at startup", pass: atStart.every((s) => s.ok) && leaked === 0, detail: `${atStart.map((s) => s.text).join("; ")}. ${leaked} requests reached the upstream` },
  ];
}

// ---------------------------------------------------------------------------
// 4. Locked / unwritable logs.db
// ---------------------------------------------------------------------------
async function middleware(dir: string): Promise<Proc & { port: number }> {
  const p = new Proc([path.join(__dirname, "middleware-host.cjs"), dir], { cwd: dir });
  if (!(await waitFor(() => p.ready !== null || p.exited, 15_000)) || !p.ready) throw new Error(`The middleware host did not start: ${p.output.slice(-1500)}`);
  return Object.assign(p, { port: p.ready.ready });
}

export async function brokenDatabase(): Promise<Outcome[]> {
  const out: Outcome[] = [];
  const stub = await startStub();

  // Locked by another process while running: middleware and proxy at the same time.
  const mwDir = dataDir("lock-mw", ORDERS);
  const mw = await middleware(mwDir);
  const cli = await startGateway(dataDir("lock-cli", ORDERS, upstreamOf(stub)));
  const warm = [...(await burst(mw.port, "orders", 5)), ...(await burst(cli.port, "orders", 5))];
  const lockers = [new Reader(path.join(mwDir, "logs.db")), new Reader(cli.dbPath)];
  for (const l of lockers) await l.all("BEGIN EXCLUSIVE");
  const reachedBefore = await mw.call<number>("reached");
  await stub.call("take");
  const t = Date.now();
  const [mwReplies, cliReplies] = await Promise.all([burst(mw.port, "orders", 40), burst(cli.port, "orders", 40)]);
  const took = ((Date.now() - t) / 1000).toFixed(1);
  const nextCalls = (await mw.call<number>("reached")) - reachedBefore;
  const upstream = (await stub.call<StubReport>("take")).ids.length;
  for (const l of lockers) {
    await l.all("COMMIT");
    await l.close();
  }
  await sleep(1500);
  const again = [...(await burst(mw.port, "orders", 5)), ...(await burst(cli.port, "orders", 5))];
  await mw.shutdown();
  await cli.proc.shutdown();
  const chains = [await verifyChain(path.join(mwDir, "logs.db")), await verifyChain(cli.dbPath)];
  const recovered = [...warm, ...again].every((r) => r.status === 200) && chains.every((v) => v.ok);
  const only503 = (r: Reply[]): boolean => r.every((x) => x.status === 503);
  out.push({ area: "logs.db", scenario: "Exclusively locked, Express middleware", pass: only503(mwReplies) && nextCalls === 0 && recovered, detail: `${show(tally(mwReplies))} after ${took} s; next() calls: ${nextCalls}. After unlock: traffic resumed, ${describeVerify(chains[0])}` });
  out.push({ area: "logs.db", scenario: "Exclusively locked, CLI proxy", pass: only503(cliReplies) && upstream === 0 && recovered, detail: `${show(tally(cliReplies))}; ${upstream} requests reached the upstream. ${describeVerify(chains[1])}` });

  // The audit table disappears while running: every write fails at once.
  const goneDir = dataDir("gone", ORDERS);
  const gone = await middleware(goneDir);
  await burst(gone.port, "orders", 3);
  const breaker = new Reader(path.join(goneDir, "logs.db"));
  await breaker.all("DROP TABLE agent_logs");
  await breaker.close();
  const before = await gone.call<number>("reached");
  const goneReplies = await burst(gone.port, "orders", 40);
  const goneNext = (await gone.call<number>("reached")) - before;
  await gone.kill();
  out.push({ area: "logs.db", scenario: "Audit writes fail while running (table dropped)", pass: only503(goneReplies) && goneNext === 0, detail: `${show(tally(goneReplies))}; next() calls: ${goneNext}` });

  // Unusable at startup: a read-only file, and a folder where the file should be.
  const spoil: Array<[string, (dir: string) => Promise<void>]> = [
    [
      "read-only file",
      async (dir) => {
        const file = path.join(dir, "logs.db");
        const r = new Reader(file, sqlite3.OPEN_READWRITE | sqlite3.OPEN_CREATE);
        await r.all("CREATE TABLE placeholder (x)");
        await r.close();
        fs.chmodSync(file, 0o444);
      },
    ],
    ["not a file", async (dir) => void fs.mkdirSync(path.join(dir, "logs.db"))],
  ];
  for (const [name, prepare] of spoil) {
    const dirs = [dataDir("unwritable", ORDERS), dataDir("unwritable", ORDERS, upstreamOf(stub))];
    for (const d of dirs) await prepare(d);
    const host = await middleware(dirs[0]);
    const g = await launchGateway(dirs[1]);
    // 8 s is twice the gateway's own 4 s database timeout: no answer by then is a hang, not a 503.
    const [replies, up] = await Promise.all([burst(host.port, "orders", 40, 8000), isUp(g, 8000)]);
    const calls = await host.call<number>("reached");
    const state = await host.call<string>("database");
    await host.kill();
    const cliState = up ? "STARTED" : g.proc.exited ? (g.proc.code === 0 ? "exited with code 0, as if it had succeeded" : `refused to start (exit ${g.proc.code})`) : "HANGS: neither started nor exited in 8 s";
    const cliExited = g.proc.exited && g.proc.code !== 0;
    await g.proc.kill();
    if (fs.statSync(path.join(dirs[0], "logs.db")).isFile()) for (const d of dirs) fs.chmodSync(path.join(d, "logs.db"), 0o666);
    out.push({ area: "logs.db", scenario: `Unusable at startup (${name})`, pass: only503(replies) && calls === 0 && cliExited, detail: `middleware: ${show(tally(replies))}, next() calls: ${calls}, gateway.ready: ${state}; CLI: ${cliState}` });
  }
  await stub.kill();
  return out;
}

// ---------------------------------------------------------------------------
// 5. Several gateway processes on one logs.db
// ---------------------------------------------------------------------------
/**
 * Runs the burst now; the returned function checks the result. A response that could not be recorded
 * holds up sealing for 45 s, so the check waits that long and other scenarios run in between. The
 * database is not opened from outside until the gateways have stopped.
 */
export async function contention(processes: number): Promise<() => Promise<Outcome>> {
  const stub = await startStub();
  const dir = dataDir(`multi-${processes}`, ORDERS, upstreamOf(stub));
  const gateways: Gateway[] = [];
  for (let i = 0; i < processes; i++) gateways.push(await startGateway(dir));
  const steps = await Promise.all(gateways.map((g) => closedLoop(httpShot(g.port), 25, 0, 3000)));
  const burstEnd = Date.now();
  const replies = steps.flatMap((s) => s.replies);
  const forwarded = new Set((await stub.call<StubReport>("take")).ids);
  await stub.kill();
  return async () => {
    await sleep(Math.max(0, burstEnd + 50_000 - Date.now()));
    await Promise.all(gateways.map((g) => g.proc.shutdown()));
    const audit = await readAudit(gateways[0].dbPath);
    const r = new Reader(gateways[0].dbPath);
    const stranded = await r.value("SELECT COUNT(*) AS v FROM agent_logs WHERE row_hash IS NULL AND id < (SELECT MAX(id) FROM agent_logs WHERE row_hash IS NOT NULL)");
    const wrongLinks = await r.value("SELECT COUNT(*) AS v FROM (SELECT prev_hash, LAG(row_hash) OVER (ORDER BY id) AS want FROM agent_logs WHERE row_hash IS NOT NULL) WHERE want IS NOT NULL AND want != prev_hash");
    await r.close();
    const busy = gateways.reduce((n, g) => n + (g.proc.output.match(/SQLITE_BUSY/g)?.length ?? 0), 0);
    const lost = gateways.reduce((n, g) => n + (g.proc.output.match(/sealed before its response|Could not record the response/g)?.length ?? 0), 0);
    const notOnce = replies.filter((r) => r.status === 200 && audit.perId.get(r.id) !== 1).length;
    const unlogged = [...forwarded].filter((id) => !audit.perId.has(id)).length;
    const failed = replies.filter((r) => r.status !== 200).length;
    const slowest = Math.max(...steps.map((s) => s.p99));
    return {
      area: "Shared logs.db",
      scenario: `${processes} processes, 25 connections each`,
      pass: failed === 0 && busy === 0 && lost === 0 && notOnce === 0 && unlogged === 0 && audit.verify.unsealed === 0 && audit.verify.ok,
      detail: `${replies.length} requests, ${Math.round(steps.reduce((n, s) => n + s.rps, 0))} req/s combined, worst p99 ${slowest.toFixed(0)} ms; ${show(tally(replies))}; SQLITE_BUSY in the logs: ${busy}; responses not recorded: ${lost}; requests without exactly one row: ${notOnce}; ${describeVerify(audit.verify)}; wrong links: ${wrongLinks}; rows skipped by the sealer: ${stranded}`,
    };
  };
}

/** Several processes creating the same new database at the same moment (several MCP clients at login). */
export async function coldStart(processes: number, rounds: number): Promise<Outcome> {
  let failed = 0;
  let failedRounds = 0;
  const reasons = new Map<string, number>();
  for (let i = 0; i < rounds; i++) {
    const dir = dataDir("cold", ORDERS);
    const gateways = await Promise.all(Array.from({ length: processes }, () => launchGateway(dir)));
    const up = await Promise.all(gateways.map((g) => isUp(g)));
    const down = gateways.filter((_, k) => !up[k]);
    failed += down.length;
    if (down.length) failedRounds++;
    for (const g of down) {
      const reason = g.proc.output.trim().split("\n").pop()!.trim().slice(0, 160);
      reasons.set(reason, (reasons.get(reason) ?? 0) + 1);
    }
    await Promise.all(gateways.map((g) => g.proc.kill()));
  }
  return {
    area: "Shared logs.db",
    scenario: `${processes} processes starting at once on a new database (${rounds} rounds)`,
    pass: failed === 0,
    detail: failed === 0 ? `all ${processes * rounds} starts succeeded` : `${failed} of ${processes * rounds} processes failed to start, in ${failedRounds} of ${rounds} rounds: ${[...reasons].map(([r, n]) => `${n}x "${r}"`).join(", ")}`,
  };
}
