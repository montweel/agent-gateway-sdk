/**
 * Cluster mode: 1, 2 and 4 workers compared on this machine, with the published build (dist/).
 *
 *   npm run benchmark:cluster                      about 1.5 minutes
 *   npm run benchmark:cluster -- --rounds=3        medians of 3 rounds: laptops change speed as they heat up
 *   npm run benchmark:cluster -- --workers=1,2,4,8 other worker counts
 *   npm run benchmark:cluster -- --policy=none     let the operating system hand out connections
 *   npm run benchmark:cluster -- --only=http,dlp,mcp
 *
 * Runs on temp folders with a throwaway Pro license that only this run's gateways accept. The load comes
 * from several processes, so that the client is not what is measured. Exits with 1 when a request failed,
 * a secret leaked, an audit row is missing, the hash chain is broken or the WAL reached 10 MB.
 */
import fs from "fs";
import os from "os";
import path from "path";
import { ROOT, SECRETS, WORK, Proc, Reader, UNSEALED, admin, allow, checkDist, cleanup, dataDir, describeVerify, readAudit, startGateway, startStub, waitFor } from "./lib";
import type { RuleSet, StubReport } from "./lib";
import type { LoadOrder, LoadReport } from "./loader";
import { TEST_PUBLIC_KEY, testLicense } from "../tests/testLicense";
import type { ClusterInfo } from "../src/cluster/info";

const option = (name: string): string | undefined => process.argv.find((a) => a.startsWith(`--${name}=`))?.slice(name.length + 3);
const COUNTS = (option("workers") ?? "1,2,4").split(",").map(Number);
const POLICY = option("policy");
const ONLY = option("only")?.split(",");
const ROUNDS = Number(option("rounds") ?? 1);
const LEVELS = [32, 128];
const LOADERS = 4;
const WARMUP_MS = 1000;
const WINDOW_MS = 3000;
const WAL_LIMIT_MB = 10;

const started = Date.now();
const progress = (text: string): void => void process.stderr.write(`[${((Date.now() - started) / 1000).toFixed(0).padStart(3)}s] ${text}\n`);

class Loader {
  private n = 0;
  constructor(readonly proc: Proc) {}
  run(order: LoadOrder): Promise<LoadReport> {
    const id = 1_000_000 + this.n++;
    return new Promise((resolve, reject) => {
      const settle = (): void => {
        this.proc.child.off("message", done);
        this.proc.child.off("exit", died);
      };
      const done = (m: { id?: number; value?: LoadReport }): void => {
        if (m.id !== id) return;
        settle();
        resolve(m.value!);
      };
      const died = (): void => {
        settle();
        reject(new Error(`A load generator died: ${this.proc.output.slice(-500)}`));
      };
      this.proc.child.on("message", done);
      this.proc.child.on("exit", died);
      this.proc.child.send({ id, order });
    });
  }
}

async function startLoaders(): Promise<Loader[]> {
  return Promise.all(
    Array.from({ length: LOADERS }, async (_, i) => {
      const p = new Proc(["--import", "tsx", path.join(__dirname, "loader.ts")], { cwd: ROOT, env: { BENCH_ID_BASE: String((i + 1) * 20_000_000) } });
      if (!(await waitFor(() => p.ready !== null, 20_000))) throw new Error(`A load generator did not start: ${p.output}`);
      return new Loader(p);
    })
  );
}

interface Step {
  connections: number;
  rps: number;
  p50: number;
  p95: number;
  p99: number;
  errors: number;
  problems: string;
  walMb: number;
  /** Event-loop utilisation of the process that owns SQLite (with 1 worker: the whole gateway). */
  primary: number;
  client: number;
}

async function measure(loaders: Loader[], order: Omit<LoadOrder, "connections">, connections: number): Promise<{ step: Omit<Step, "walMb" | "primary">; reports: LoadReport[] }> {
  const reports = await Promise.all(loaders.map((l) => l.run({ ...order, connections: connections / LOADERS })));
  const sorted = Float64Array.from(reports.flatMap((r) => r.latencies)).sort();
  const at = (q: number): number => sorted[Math.min(sorted.length - 1, Math.ceil(q * sorted.length) - 1)] ?? Number.NaN;
  const problems = new Map<string, number>();
  for (const r of reports) for (const [k, n] of Object.entries(r.problems)) problems.set(k, (problems.get(k) ?? 0) + n);
  const sum = (f: (r: LoadReport) => number): number => reports.reduce((n, r) => n + f(r), 0);
  return {
    reports,
    step: { connections, rps: sum((r) => r.rps), p50: at(0.5), p95: at(0.95), p99: at(0.99), errors: sum((r) => r.errors), problems: [...problems].map(([k, n]) => `${n}x ${k}`).join(", "), client: Math.max(...reports.map((r) => r.elu)) },
  };
}

interface Workload {
  kind: LoadOrder["kind"];
  title: string;
}
const WORKLOADS: Workload[] = [
  { kind: "http", title: "A: HTTP enforce + hash-chained audit" },
  { kind: "dlp", title: "B: HTTP + wire DLP both ways" },
  { kind: "mcp", title: "MCP tools/call + tool pins + DLP" },
];

interface Run {
  workload: Workload;
  workers: number;
  steps: Step[];
  problems: string[];
  requests: number;
  rows: number;
  maxWal: number;
  /** Share of the audit rows written by each worker. */
  spread: string;
}

async function run(w: Workload, workers: number, stub: Awaited<ReturnType<typeof startStub>>, loaders: Loader[]): Promise<Run> {
  const mcp = w.kind === "mcp";
  const dlp = w.kind === "http" ? {} : { redaction: { enabled: true, directions: { outbound: true, inbound: true } } };
  const rules: RuleSet = mcp ? { "MCP /api/mcp/tools/*": allow } : { "POST /api/orders/*": allow, "POST /api/dirty/*": allow };
  const dir = dataDir(`${w.kind}-${workers}`, rules, { ...(mcp ? {} : { targetUrl: `http://127.0.0.1:${stub.port}` }), ...dlp });
  const env = { MONT_PUBLIC_KEY: TEST_PUBLIC_KEY, MONT_LICENSE_KEY: testLicense("PRO"), ...(POLICY ? { NODE_CLUSTER_SCHED_POLICY: POLICY } : {}) };
  const g = await startGateway(dir, [...(mcp ? ["mcp-http", "--upstream", `http://127.0.0.1:${stub.port}/mcp`] : ["start"]), "--workers", String(workers)], env);
  if (mcp) {
    const r = await fetch(`http://127.0.0.1:${g.port}/mcp`, { method: "POST", headers: { "content-type": "application/json", accept: "application/json, text/event-stream" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }) });
    await r.text();
  }
  const reader = new Reader(g.dbPath);
  const setupRows = await reader.value("SELECT COUNT(*) AS v FROM agent_logs");
  await stub.call("take");
  let wal = 0;
  const timer = setInterval(() => {
    try {
      wal = Math.max(wal, fs.statSync(`${g.dbPath}-wal`).size);
    } catch {
      // no WAL file right now
    }
  }, 50);

  const all: LoadReport[] = [];
  const steps: Step[] = [];
  const order = { kind: w.kind, port: g.port, warmupMs: WARMUP_MS, windowMs: WINDOW_MS };
  for (const c of LEVELS) {
    wal = 0;
    await g.proc.call("reset");
    const { step, reports } = await measure(loaders, order, c);
    const { elu } = await g.proc.call<{ elu: number }>("read");
    all.push(...reports);
    steps.push({ ...step, walMb: wal / 1048576, primary: elu });
    progress(`  ${workers} worker(s), ${c} conn: ${step.rps.toFixed(0)} req/s, p95 ${step.p95.toFixed(1)} ms, p99 ${step.p99.toFixed(1)} ms, ${step.errors} errors${step.problems ? ` (${step.problems})` : ""}, primary ${(elu * 100).toFixed(0)}%, client ${(step.client * 100).toFixed(0)}%, WAL ${(wal / 1048576).toFixed(1)} MB`);
  }
  await waitFor(async () => (await reader.value(UNSEALED)) === 0, 30_000);
  clearInterval(timer);
  await reader.close();
  const info = (await admin<ClusterInfo>(g, "GET", "/cluster")).data;
  const total = info.list.reduce((n, x) => n + x.auditRows, 0);
  const seen = await stub.call<StubReport>("take");
  const clean = await g.proc.shutdown();

  const audit = await readAudit(g.dbPath);
  const ids = all.flatMap((r) => r.ids);
  const expected = ids.length + all.reduce((n, r) => n + r.extraRows, 0) + setupRows;
  const problems: string[] = [];
  const errors = steps.reduce((n, s) => n + s.errors, 0);
  if (errors) problems.push(`${errors} requests failed`);
  if (seen.leaks) problems.push(`${seen.leaks} requests reached the upstream with a raw secret`);
  if (audit.written !== expected) problems.push(`${expected} audit rows expected, ${audit.written} written`);
  if (seen.ids.length !== ids.length || new Set(seen.ids).size !== ids.length) problems.push(`${ids.length} requests sent, ${seen.ids.length} executed`);
  if (!mcp && audit.present === audit.written && ids.some((id) => audit.perId.get(id) !== 1)) problems.push("a request without exactly one audit row");
  if (!audit.verify.ok || audit.verify.unsealed) problems.push(describeVerify(audit.verify));
  const maxWal = Math.max(...steps.map((s) => s.walMb));
  if (maxWal >= WAL_LIMIT_MB) problems.push(`WAL reached ${maxWal.toFixed(1)} MB`);
  const raw = fs.readFileSync(g.dbPath);
  if (SECRETS.some((s) => raw.includes(s))) problems.push("a raw secret is stored in logs.db");
  if (!clean) problems.push("the gateway did not shut down in time");
  fs.rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  return {
    workload: w,
    workers,
    steps,
    problems,
    requests: ids.length,
    rows: audit.written,
    maxWal,
    spread: info.list.map((x) => `${Math.round((x.auditRows / total) * 100)}%`).join(" / ") || "-",
  };
}

/** All rounds of one configuration as one: medians, and every problem that any round had. */
function merge(rounds: Run[]): Run {
  const middle = (values: number[]): number => values.sort((a, b) => a - b)[Math.floor(values.length / 2)];
  const steps = rounds[0].steps.map((s, i) => {
    const median = (f: (x: Step) => number): number => middle(rounds.map((r) => f(r.steps[i])));
    return { ...s, rps: median((x) => x.rps), p50: median((x) => x.p50), p95: median((x) => x.p95), p99: median((x) => x.p99), primary: median((x) => x.primary), client: median((x) => x.client) };
  });
  const sum = (f: (r: Run) => number): number => rounds.reduce((n, r) => n + f(r), 0);
  return { ...rounds[0], steps, problems: rounds.flatMap((r) => r.problems), requests: sum((r) => r.requests), rows: sum((r) => r.rows), maxWal: Math.max(...rounds.map((r) => r.maxWal)) };
}

const n0 = (x: number): string => Math.round(x).toLocaleString("en-US");

function report(runs: Run[], direct: number): string {
  const row = (cells: string[]): string => `| ${cells.join(" | ")} |`;
  const out = [
    "# Cluster mode: workers compared",
    "",
    `- Machine: ${os.cpus()[0].model.trim()}, ${os.availableParallelism()} logical cores; Node ${process.version}, ${os.version()}`,
    `- Load: ${LOADERS} client processes, ${WINDOW_MS / 1000} s windows after ${WARMUP_MS / 1000} s warm-up. Client, gateway and upstream share this machine; the same load without a gateway: ${n0(direct)} req/s`,
    ...(ROUNDS > 1 ? [`- Medians of ${ROUNDS} rounds, each going through all worker counts`] : []),
    `- Connections are handed out ${POLICY === "none" ? "by the operating system" : "in turn (the default)"}`,
    "",
    row(["Workload", "Connections", ...COUNTS.map((c) => `${c} worker${c > 1 ? "s" : ""}`)]),
    row(["---", "---", ...COUNTS.map(() => "---")]),
  ];
  for (const w of WORKLOADS) {
    const mine = runs.filter((r) => r.workload === w);
    if (mine.length === 0) continue;
    LEVELS.forEach((c, i) => {
      const base = mine[0].steps[i].rps;
      out.push(row([w.title, String(c), ...mine.map((r) => `**${n0(r.steps[i].rps)} req/s**${r === mine[0] ? "" : ` (${(r.steps[i].rps / base).toFixed(2)}x)`}, p95 ${r.steps[i].p95.toFixed(1)} ms, p99 ${r.steps[i].p99.toFixed(1)} ms`)]));
    });
  }
  out.push("", row(["Workload", "Workers", "Check", "Evidence", "Primary busy", "Busiest client", "Rows per worker"]), row(Array(7).fill("---")));
  for (const r of runs) {
    const peak = r.steps[r.steps.length - 1];
    out.push(row([r.workload.title, String(r.workers), r.problems.length ? `**FAIL**: ${r.problems.join("; ")}` : "PASS: 0 errors, 0 leaks", `${n0(r.requests)} requests, ${n0(r.rows)} audit rows, chain ${r.problems.length ? "see left" : "OK and fully sealed"}, WAL at most ${r.maxWal.toFixed(1)} MB`, `${n0(peak.primary * 100)}%`, `${n0(peak.client * 100)}%`, r.spread]));
  }
  out.push("", `Runtime ${((Date.now() - started) / 1000).toFixed(0)} s.`);
  return out.join("\n");
}

async function main(): Promise<void> {
  progress("Checking that dist/ matches src/");
  checkDist();
  const [stub, loaders] = await Promise.all([startStub(), startLoaders()]);
  const direct = await measure(loaders, { kind: "http", port: stub.port, warmupMs: 500, windowMs: 1500 }, 128);
  progress(`Without a gateway: ${direct.step.rps.toFixed(0)} req/s`);
  const runs: Run[] = [];
  for (const w of WORKLOADS.filter((x) => !ONLY || ONLY.includes(x.kind))) {
    progress(w.title);
    const rounds: Run[][] = COUNTS.map(() => []);
    for (let i = 0; i < ROUNDS; i++) for (const [n, c] of COUNTS.entries()) rounds[n].push(await run(w, c, stub, loaders));
    runs.push(...rounds.map(merge));
  }
  process.stdout.write(`${report(runs, direct.step.rps)}\n`);
  if (runs.some((r) => r.problems.length > 0)) process.exitCode = 1;
}

process.once("SIGINT", () => void cleanup().finally(() => process.exit(130)));
main()
  .catch((err: unknown) => {
    console.error(err);
    process.exitCode = 1;
  })
  .finally(() => cleanup().catch((err: unknown) => console.error(`Could not remove ${WORK}:`, err)));
