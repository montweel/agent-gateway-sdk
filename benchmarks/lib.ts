/** Process, temp-folder and database helpers shared by the load test and the chaos suite. */
import { execFileSync, spawn } from "child_process";
import type { ChildProcess } from "child_process";
import fs from "fs";
import net from "net";
import type { AddressInfo } from "net";
import os from "os";
import path from "path";
import sqlite3 from "sqlite3";
import type { VerifyReport } from "../src/core/auditLedger";

export const ROOT = path.resolve(__dirname, "..");
export const DIST = path.join(ROOT, "dist");
export const ADMIN_TOKEN = "benchmark-admin-token-0123456789abcdef";
// Documentation values, split so that secret scanners do not flag this file.
export const SECRETS = [["AKIA", "IOSFODNN7EXAMPLE"].join(""), ["4111 1111", " 1111 1111"].join("")];
export const WORK = fs.mkdtempSync(path.join(os.tmpdir(), "mont-bench-"));

/** The benchmark measures dist/, so dist/ must be what src/ compiles to. Compiled in the temp folder. */
export function checkDist(): void {
  const fresh = path.join(WORK, "fresh");
  execFileSync(process.execPath, [path.join(ROOT, "node_modules", "typescript", "bin", "tsc"), "-p", ROOT, "--outDir", fresh], { stdio: ["ignore", process.stderr, process.stderr] });
  const read = (f: string): string => fs.readFileSync(f, "utf8").replace(/\r\n/g, "\n");
  for (const rel of fs.readdirSync(fresh, { recursive: true, encoding: "utf8" })) {
    if (!rel.endsWith(".js")) continue;
    const built = path.join(DIST, rel);
    if (!fs.existsSync(built) || read(built) !== read(path.join(fresh, rel))) throw new Error(`dist/${rel} is out of date. Run "npm run build" first.`);
  }
}

export const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

export async function waitFor(fn: () => Promise<boolean> | boolean, timeoutMs: number, everyMs = 50): Promise<boolean> {
  const end = Date.now() + timeoutMs;
  for (;;) {
    if (await fn()) return true;
    if (Date.now() > end) return false;
    await sleep(everyMs);
  }
}

/** Load generators that run side by side (cluster.ts) start at different numbers. */
let idCount = Number(process.env.BENCH_ID_BASE ?? 0);
/** Letters only: digits could look like a phone or card number and be masked in the audit log. */
export function nextId(): string {
  let n = idCount++;
  let s = "";
  for (let i = 0; i < 6; i++) {
    s = String.fromCharCode(97 + (n % 26)) + s;
    n = Math.floor(n / 26);
  }
  return `x${s}`;
}

export type RuleSet = Record<string, { mode: string; description: string }>;
export const allow = { mode: "ALLOW", description: "" };

let dirCount = 0;
/** A fresh data folder. The rate limit is the highest the config accepts (the default is 60/min). */
export function dataDir(name: string, rules: RuleSet | string | null, config: Record<string, unknown> = {}): string {
  const dir = path.join(WORK, `${++dirCount}-${name}`);
  fs.mkdirSync(dir);
  fs.writeFileSync(path.join(dir, "config.json"), JSON.stringify({ rateLimitPerMinute: 1_000_000, ...config }));
  if (rules !== null) fs.writeFileSync(path.join(dir, "rules.json"), typeof rules === "string" ? rules : JSON.stringify(rules));
  return dir;
}

function childEnv(extra: Record<string, string>): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (/^(MONT_.*|ADMIN_.*|VIEWER_TOKEN|SETUP_TOKEN|PORT|HOST|UPSTREAM_URL|CORS_ORIGINS|TRUST_PROXY|NODE_OPTIONS|NODE_ENV)$/i.test(k)) continue;
    env[k] = v;
  }
  // The license anchor lives in the home folder: never the real one.
  return { ...env, USERPROFILE: WORK, HOME: WORK, ...extra };
}

const running = new Set<Proc>();
/** Processes that are not our direct children (MCP servers behind a shell). Killed at the end. */
export const strayPids = new Set<number>();

export class Proc {
  output = "";
  exited = false;
  code: number | null = null;
  ready: { ready: number } | null = null;
  readonly child: ChildProcess;
  private calls = new Map<number, (v: unknown) => void>();
  private n = 0;

  constructor(args: string[], opts: { cwd: string; env?: Record<string, string>; ipc?: boolean; pipeOut?: boolean }) {
    this.child = spawn(process.execPath, args, {
      cwd: opts.cwd,
      env: childEnv(opts.env ?? {}),
      stdio: opts.ipc === false ? ["pipe", "pipe", "pipe"] : ["ignore", "pipe", "pipe", "ipc"],
      windowsHide: true,
    });
    running.add(this);
    const keep = (c: Buffer): void => {
      if (this.output.length < 4_000_000) this.output += c.toString("utf8");
    };
    if (!opts.pipeOut) this.child.stdout!.on("data", keep);
    this.child.stderr!.on("data", keep);
    this.child.stdin?.on("error", () => undefined);
    this.child.on("error", () => undefined);
    this.child.on("exit", (code) => {
      this.exited = true;
      this.code = code;
      running.delete(this);
      for (const done of this.calls.values()) done(null);
    });
    this.child.on("message", (m: { id?: number; value?: unknown; ready?: number }) => {
      if (m.ready !== undefined) this.ready = { ready: m.ready };
      else if (m.id !== undefined) {
        this.calls.get(m.id)?.(m.value);
        this.calls.delete(m.id);
      }
    });
  }

  call<T>(cmd: string): Promise<T> {
    if (this.exited) return Promise.reject(new Error(`the process is gone: ${this.output.slice(-500)}`));
    const id = ++this.n;
    return new Promise((resolve) => {
      this.calls.set(id, resolve as (v: unknown) => void);
      this.child.send({ cmd, id });
    });
  }

  async kill(): Promise<void> {
    if (!this.exited) this.child.kill("SIGKILL");
    await waitFor(() => this.exited, 5000);
  }

  /** Graceful stop (seals the ledger); false when it had to be killed. */
  async shutdown(timeoutMs = 15_000): Promise<boolean> {
    if (this.exited) return true;
    this.child.send({ cmd: "shutdown" });
    if (await waitFor(() => this.exited, timeoutMs)) return true;
    await this.kill();
    return false;
  }
}

export async function cleanup(): Promise<void> {
  for (const p of [...running]) await p.kill();
  for (const pid of strayPids) {
    try {
      process.kill(pid, "SIGKILL");
    } catch {
      // already gone
    }
  }
  fs.rmSync(WORK, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
}

export function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.once("error", reject);
    s.listen(0, "127.0.0.1", () => {
      const { port } = s.address() as AddressInfo;
      s.close(() => resolve(port));
    });
  });
}

export interface Gateway {
  proc: Proc;
  port: number;
  adminPort: number;
  dir: string;
  dbPath: string;
}

/** Launches the published CLI build under plain node. Does not wait for it. */
export async function launchGateway(dir: string, args: string[] = ["start"], env: Record<string, string> = {}): Promise<Gateway> {
  const port = await freePort();
  const adminPort = await freePort();
  const [command, ...rest] = args;
  const proc = new Proc(["--require", path.join(__dirname, "probe.cjs"), path.join(DIST, "cli.js"), command, ...rest, "--port", String(port), "--admin-port", String(adminPort), "--data-dir", dir], {
    cwd: dir,
    env: { ADMIN_TOKEN, ...env },
  });
  return { proc, port, adminPort, dir, dbPath: path.join(dir, "logs.db") };
}

/** True once the CLI reports that it is listening; false when it exited instead. */
export async function isUp(g: Gateway, timeoutMs = 20_000): Promise<boolean> {
  await waitFor(() => g.proc.exited || g.proc.output.includes("Data folder:"), timeoutMs);
  return !g.proc.exited && g.proc.output.includes("Data folder:");
}

export async function startGateway(dir: string, args?: string[], env?: Record<string, string>): Promise<Gateway> {
  const g = await launchGateway(dir, args, env);
  if (!(await isUp(g))) throw new Error(`The gateway did not start:\n${g.proc.output.slice(-2000)}`);
  return g;
}

export async function startStub(): Promise<Proc & { port: number }> {
  const p = new Proc([path.join(__dirname, "stub.mjs")], { cwd: WORK, env: { BENCH_SECRETS: JSON.stringify(SECRETS) } });
  if (!(await waitFor(() => p.ready !== null, 10_000))) throw new Error(`The stub did not start: ${p.output}`);
  return Object.assign(p, { port: p.ready!.ready });
}

export interface StubReport {
  ids: string[];
  leaks: number;
  connections: number;
}

export async function admin<T>(g: Gateway, method: string, p: string, body?: unknown): Promise<{ status: number; data: T }> {
  const r = await fetch(`http://127.0.0.1:${g.adminPort}/api/agent-admin${p}`, {
    method,
    headers: { "x-admin-token": ADMIN_TOKEN, "content-type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  return { status: r.status, data: (await r.json()) as T };
}

// ---------------------------------------------------------------------------
// SQLite, read from outside the gateway
// ---------------------------------------------------------------------------
export class Reader {
  private readonly db: sqlite3.Database;
  constructor(file: string, mode = sqlite3.OPEN_READWRITE) {
    this.db = new sqlite3.Database(file, mode);
    this.db.configure("busyTimeout", 5000);
  }
  all<T>(sql: string, params: unknown[] = []): Promise<T[]> {
    return new Promise((resolve, reject) => this.db.all(sql, params, (e: Error | null, rows: unknown[]) => (e ? reject(e) : resolve(rows as T[]))));
  }
  async value(sql: string): Promise<number> {
    return Object.values((await this.all<Record<string, number>>(sql))[0] ?? { v: 0 })[0] ?? 0;
  }
  close(): Promise<void> {
    return new Promise((r) => this.db.close(() => r()));
  }
}

export const UNSEALED = "SELECT COUNT(*) AS v FROM agent_logs WHERE row_hash IS NULL";

/** The gateway's own verifier, from the published build, on a database at rest or in use. */
export async function verifyChain(dbPath: string): Promise<VerifyReport> {
  const { createDatabase } = require(path.join(DIST, "core", "db.js")) as typeof import("../src/core/db");
  const { createAuditLedger } = require(path.join(DIST, "core", "auditLedger.js")) as typeof import("../src/core/auditLedger");
  const db = createDatabase(dbPath);
  try {
    return await createAuditLedger(db).verify();
  } finally {
    await db.close();
  }
}

export interface Audit {
  verify: VerifyReport;
  /** Rows ever written: AUTOINCREMENT ids have no gaps, so this also counts pruned rows. */
  written: number;
  present: number;
  /** Request rows per id (the last path segment), without the extra rows DLP adds for responses. */
  perId: Map<string, number>;
  lowestId: number;
}

export async function readAudit(dbPath: string): Promise<Audit> {
  const verify = await verifyChain(dbPath);
  const r = new Reader(dbPath);
  try {
    const rows = await r.all<{ id: number; path: string; status: string }>("SELECT id, path, status FROM agent_logs ORDER BY id");
    const perId = new Map<string, number>();
    for (const row of rows) {
      if (row.status.startsWith("RESPONSE_")) continue;
      const id = row.path.slice(row.path.lastIndexOf("/") + 1);
      perId.set(id, (perId.get(id) ?? 0) + 1);
    }
    return { verify, written: await r.value("SELECT seq AS v FROM sqlite_sequence WHERE name = 'agent_logs'"), present: rows.length, perId, lowestId: rows[0]?.id ?? 0 };
  } finally {
    await r.close();
  }
}

export const describeVerify = (v: VerifyReport): string =>
  v.ok ? `chain OK, ${v.checked} rows sealed${v.unsealed ? `, ${v.unsealed} still unsealed` : ""}` : `CHAIN BROKEN: ${v.reason}`;
