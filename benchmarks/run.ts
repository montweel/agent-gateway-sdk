/**
 * Reliability, chaos and max-throughput benchmark of the published build (dist/), under plain node.
 *
 *   npm run benchmark              about 2-3 minutes, 2.5 s windows
 *   npm run benchmark -- --full    5 s windows and more paced steps
 *   --only=load,kill,policy,files,shared   some parts (kill to shared are the chaos suite)
 *
 * Everything runs on temp folders with its own home folder; progress goes to stderr, the Markdown
 * report to stdout. The exit code is 0 even when a scenario fails: this measures, it is not a test.
 */
import { execFileSync } from "child_process";
import crypto from "crypto";
import fs from "fs";
import os from "os";
import path from "path";
import { DIST, ROOT, Reader, UNSEALED, WORK, allow, cleanup, dataDir, describeVerify, readAudit, sleep, startGateway, startStub, waitFor } from "./lib";
import type { Gateway, StubReport } from "./lib";
import * as load from "./load";
import type { Shot, StepResult } from "./load";
import { brokenDatabase, brokenRules, coldStart, contention, hardKill, policyUnderLoad, recover } from "./chaos";
import type { Killed, Outcome } from "./chaos";

const FULL = process.argv.includes("--full");
const ONLY = process.argv.find((a) => a.startsWith("--only="))?.slice(7).split(",");
const wants = (part: "load" | "kill" | "policy" | "files" | "shared"): boolean => !ONLY || ONLY.includes(part);
const WINDOW_MS = FULL ? 5000 : 2500;
const WARMUP_MS = 500;
const CONNECTIONS = [1, 5, 10, 25, 50, 100, 150, 200];

const started = Date.now();
const progress = (text: string): void => void process.stderr.write(`[${((Date.now() - started) / 1000).toFixed(0).padStart(3)}s] ${text}\n`);

interface Probe {
  lagP50: number;
  lagP99: number;
  lagMax: number;
  elu: number;
  cpuCores: number;
  rssMb: number;
}
interface Measured extends StepResult {
  probe: Probe | null;
  walMb: number;
  /** Rows written but not yet hash-chained when the window ended. */
  backlog: number;
}

/** Same definition everywhere: no errors, and (paced steps) the target rate was really served. */
const served = (s: StepResult): boolean => s.errors === 0 && (s.kind === "closed" || s.rps >= s.level * 0.98);
const within = (s: StepResult, p95: number, p99: number): boolean => served(s) && s.p95 <= p95 && s.p99 <= p99;
const strict = (s: StepResult): boolean => within(s, 25, 50);
const loose = (s: StepResult): boolean => within(s, 50, 100);
/** The sealer keeps up when at most about one second of traffic is waiting. */
const sealing = (s: Measured): boolean => s.backlog <= Math.max(100, s.rps);

interface Workload {
  title: string;
  steps: Measured[];
  idle: Probe;
  drain: { rows: number; seconds: number };
  integrity: { pass: boolean; text: string };
  secrets: string | null;
  confirmed: Measured | null;
}

class Session {
  private wal = 0;
  private readonly timer: NodeJS.Timeout;
  readonly reader: Reader;
  readonly results: Measured[] = [];
  requests = 0;
  extraRows = 0;
  readonly ids: string[] = [];

  constructor(readonly gateway: Gateway) {
    this.reader = new Reader(gateway.dbPath);
    this.timer = setInterval(() => {
      try {
        this.wal = Math.max(this.wal, fs.statSync(`${gateway.dbPath}-wal`).size);
      } catch {
        // no WAL file right now
      }
    }, 50);
  }

  async step(run: (hooks: load.Hooks) => Promise<StepResult>): Promise<Measured> {
    // Start every step without the previous one's backlog, if the sealer can clear it quickly.
    await waitFor(async () => (await this.reader.value(UNSEALED)) === 0, 3000, 50);
    let probe: Probe | null = null;
    let backlog = 0;
    const r = await run({
      begin: async () => {
        await this.gateway.proc.call("reset");
        this.wal = 0;
      },
      end: async () => {
        [probe, backlog] = await Promise.all([this.gateway.proc.call<Probe>("read"), this.reader.value(UNSEALED)]);
      },
    });
    for (const reply of r.replies) {
      this.requests++;
      this.extraRows += reply.extraRows;
      this.ids.push(reply.id);
    }
    const m: Measured = { ...r, replies: [], probe, walMb: this.wal / 1048576, backlog };
    this.results.push(m);
    progress(`  ${m.label}: ${m.rps.toFixed(0)} req/s, p95 ${m.p95.toFixed(1)} ms, p99 ${m.p99.toFixed(1)} ms, ${m.errors} errors, ${m.backlog} unsealed`);
    return m;
  }

  async close(): Promise<void> {
    clearInterval(this.timer);
    await this.reader.close();
  }
}

async function runWorkload(title: string, gateway: Gateway, stub: Awaited<ReturnType<typeof startStub>>, shot: Shot, opts: { levels: number[]; paced: boolean; secrets: boolean; prepare?: () => Promise<void> }): Promise<Workload> {
  progress(title);
  const session = new Session(gateway);
  await opts.prepare?.();
  const setupRows = await session.reader.value("SELECT COUNT(*) AS v FROM agent_logs");
  await stub.call("take");
  await gateway.proc.call("reset");
  await sleep(600);
  const idle = await gateway.proc.call<Probe>("read");

  // Compile the hot path before the first measured step; these requests are audited and counted too.
  await session.step((h) => load.closedLoop(shot, 10, 0, 800, h));
  session.results.length = 0;

  for (const c of opts.levels) await session.step((h) => load.closedLoop(shot, c, WARMUP_MS, WINDOW_MS, h));

  let confirmed: Measured | null = null;
  if (opts.paced) {
    const peak = Math.max(...session.results.map((s) => s.rps));
    const round = (x: number): number => Math.max(10, Math.round(x / 10) * 10);
    const targets = new Set([0.4, 0.6, 0.75, 0.9].map((f) => round(peak * f)));
    if (FULL) for (const t of [50, 100, 200, 400, 600, 800, 1000]) if (t < peak) targets.add(t);
    const passed: number[] = [];
    for (const t of [...targets].sort((a, b) => a - b)) {
      const s = await session.step((h) => load.openLoop(shot, t, WARMUP_MS, WINDOW_MS, h));
      if (strict(s)) passed.push(t);
      else if (!loose(s)) break;
    }
    if (passed.length === 0) {
      const t = round(peak * 0.2);
      if (strict(await session.step((h) => load.openLoop(shot, t, WARMUP_MS, WINDOW_MS, h)))) passed.push(t);
    }
    // One good window can be luck: the ceiling must pass twice.
    while (passed.length > 0 && !confirmed) {
      const t = passed.pop()!;
      const again = await session.step((h) => load.openLoop(shot, t, WARMUP_MS, WINDOW_MS, h));
      if (strict(again)) confirmed = again;
    }
  }

  const waiting = await session.reader.value(UNSEALED);
  const from = Date.now();
  await waitFor(async () => (await session.reader.value(UNSEALED)) === 0, 60_000, 50);
  const seconds = (Date.now() - from) / 1000;
  const seen = await stub.call<StubReport>("take");
  await session.close();
  const clean = await gateway.proc.shutdown();

  const audit = await readAudit(gateway.dbPath);
  const expected = session.requests + session.extraRows + setupRows;
  // Retention keeps 10,000 rows and runs every 60 s; pruned rows can only be checked by count.
  const pruned = audit.written - audit.present;
  const wrong = title.startsWith("MCP") ? 0 : session.ids.filter((id) => (audit.perId.get(id) ?? 0) !== 1).length;
  const pass = audit.written === expected && audit.verify.ok && audit.verify.unsealed === 0 && wrong <= pruned && clean;
  const integrity = {
    pass,
    text: `${session.requests.toLocaleString("en-US")} requests${session.extraRows ? ` + ${session.extraRows.toLocaleString("en-US")} response-redaction rows` : ""}${setupRows ? ` + ${setupRows} setup rows` : ""} = ${expected.toLocaleString("en-US")} expected, ${audit.written.toLocaleString("en-US")} written${pruned ? ` (${pruned.toLocaleString("en-US")} since pruned by retention)` : ""}; ${title.startsWith("MCP") ? "" : `${wrong} ids without exactly one row; `}${describeVerify(audit.verify)}${clean ? "" : "; the gateway did not shut down in time"}`,
  };
  return { title, steps: session.results, idle, drain: { rows: waiting, seconds }, integrity, secrets: opts.secrets ? `${seen.leaks} requests reached the upstream with a raw secret` : null, confirmed };
}

// ---------------------------------------------------------------------------
// Report
// ---------------------------------------------------------------------------
const n0 = (x: number): string => Math.round(x).toLocaleString("en-US");
const n1 = (x: number): string => (Number.isFinite(x) ? x.toFixed(1) : "-");
const table = (head: string[], rows: string[][]): string => [`| ${head.join(" | ")} |`, `|${head.map(() => "---").join("|")}|`, ...rows.map((r) => `| ${r.join(" | ")} |`)].join("\n");
const problemText = (s: StepResult): string => (s.errors === 0 ? "0" : `${s.errors} (${Object.entries(s.problems).map(([k, n]) => `${n}x ${k}`).join(", ")})`);

function stepTable(steps: Measured[]): string {
  return table(
    ["Step", "RPS", "Requests", "Errors", "p50", "p95", "p99", "max", "Loop lag p99 / max", "Main thread", "CPU cores", "RSS MB", "WAL MB", "Unsealed", "25/50 ms", "50/100 ms"],
    steps.map((s) => [
      s.label,
      n0(s.rps),
      n0(s.total),
      problemText(s),
      n1(s.p50),
      n1(s.p95),
      n1(s.p99),
      n1(s.max),
      s.probe ? `${n1(s.probe.lagP99)} / ${n1(s.probe.lagMax)}` : "-",
      s.probe ? `${n0(s.probe.elu * 100)}%` : "-",
      s.probe ? n1(s.probe.cpuCores) : "-",
      s.probe ? n0(s.probe.rssMb) : "-",
      n1(s.walMb),
      `${n0(s.backlog)}${sealing(s) ? "" : " (behind)"}`,
      strict(s) ? "yes" : "no",
      loose(s) ? "yes" : "no",
    ])
  );
}

const best = (steps: Measured[], ok: (s: Measured) => boolean): Measured | null => steps.filter(ok).reduce<Measured | null>((a, b) => (a && a.rps >= b.rps ? a : b), null);

function ceilings(w: Workload): string[] {
  const closed = w.steps.filter((s) => s.kind === "closed");
  const open = w.steps.filter((s) => s.kind === "open");
  const describe = (s: Measured | null): string => (s ? `**${n0(s.rps)} req/s** (${s.label}, p95 ${n1(s.p95)} ms, p99 ${n1(s.p99)} ms)` : "**none of the steps**");
  const lines: string[] = [];
  if (open.length) {
    lines.push(`- Max sustainable, paced arrivals, passed twice (p95 <= 25 ms, p99 <= 50 ms): ${describe(w.confirmed)}`);
    lines.push(`- Relaxed (p95 <= 50 ms, p99 <= 100 ms), paced: ${describe(best(open, loose))}`);
  }
  lines.push(`- Highest within 25/50 ms, fixed connections: ${describe(best(closed, strict))}`);
  const keepsUp = best(w.steps, (s) => strict(s) && sealing(s));
  const behind = w.steps.filter((s) => !sealing(s));
  lines.push(
    behind.length
      ? `- Hash-chain sealing fell behind in ${behind.length} of ${w.steps.length} steps (lowest: ${n0(Math.min(...behind.map((s) => s.rps)))} req/s). Highest step within 25/50 ms where it kept up: ${describe(keepsUp)}`
      : "- Hash-chain sealing kept up in every step."
  );
  if (w.drain.rows > 0) lines.push(`- After the last step ${n0(w.drain.rows)} rows were still unsealed; sealing them took ${w.drain.seconds.toFixed(1)} s.`);
  const top = closed.reduce((a, b) => (b.rps > a.rps ? b : a));
  if (top.probe) {
    const busy = top.probe.elu >= 0.9;
    lines.push(`- At peak (${n0(top.rps)} req/s, ${top.label}) the gateway's main thread was ${n0(top.probe.elu * 100)}% busy and the process used ${n1(top.probe.cpuCores)} CPU cores: ${busy ? "the single JavaScript thread is the bottleneck" : "the main thread was waiting, which points at SQLite writes or I/O"}. The load generator was ${n0(top.clientElu * 100)}% busy${top.clientElu > 0.85 ? " (it may be limiting this number)" : ""}.`);
  }
  return lines;
}

function report(baseline: StepResult[], workloads: Workload[], chaos: Outcome[], untouched: string, sockets: number, upstreamSockets: number): string {
  const out: string[] = ["# Mont Agent Gateway: throughput, reliability and chaos report", ""];
  const version = (JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8")) as { version: string }).version;
  let commit = "unknown";
  try {
    commit = execFileSync("git", ["rev-parse", "--short", "HEAD"], { cwd: ROOT, encoding: "utf8" }).trim();
  } catch {
    // not a git checkout
  }
  out.push(
    `- Build: dist/ of commit ${commit} (package version ${version}), verified identical to a fresh compile of src/`,
    `- Machine: ${os.cpus()[0].model.trim()}, ${os.cpus().length} logical cores, ${(os.totalmem() / 2 ** 30).toFixed(1)} GB RAM (${(os.freemem() / 2 ** 30).toFixed(1)} GB free)`,
    `- Software: Node ${process.version}, ${os.version()} ${os.release()}`,
    `- Load: ${WINDOW_MS / 1000} s windows after ${WARMUP_MS / 1000} s warm-up; load generator, gateway and upstream share this machine`,
    `- Settings changed from the defaults: rate limit 1,000,000/min. Payload capture is on, as shipped.`,
    ""
  );
  if (workloads.length) {
    out.push("## Direct baseline (client to stub, no gateway)", "");
    out.push(table(["Step", "RPS", "Errors", "p50", "p95", "p99", "max"], baseline.map((s) => [s.label, n0(s.rps), problemText(s), n1(s.p50), n1(s.p95), n1(s.p99), n1(s.max)])), "");
    for (const w of workloads) {
      out.push(`## ${w.title}`, "", ...ceilings(w), "", stepTable(w.steps), "");
      out.push(`Idle gateway for comparison: loop lag p99 ${n1(w.idle.lagP99)} ms, RSS ${n0(w.idle.rssMb)} MB.`, "");
      out.push(`**Audit integrity: ${w.integrity.pass ? "PASS" : "FAIL"}.** ${w.integrity.text}`, "");
      if (w.secrets) out.push(`**Secrets:** ${w.secrets}.`, "");
    }
    out.push("Latencies are in ms. \"conn\" steps keep that many requests in flight; \"req/s\" steps send on a schedule and count latency from the scheduled time. \"Unsealed\" is audit rows written but not yet hash-chained when the window ended.", "");
  }
  if (chaos.length) {
    out.push(`## Chaos: ${chaos.filter((c) => c.pass).length} of ${chaos.length} passed${chaos.some((c) => !c.pass && c.knownLimit) ? " (1 documented operating-system limit)" : ""}`, "");
    out.push(table(["Area", "Scenario", "Result", "Evidence"], chaos.map((c) => [c.area, c.scenario, c.pass ? "PASS" : c.knownLimit ? "KNOWN LIMIT" : "**FAIL**", c.detail.replace(/\|/g, "/")])), "");
  }
  out.push(`Client sockets opened: ${n0(sockets)}; gateway-to-stub sockets in the load test: ${n0(upstreamSockets)}. ${untouched} Runtime ${((Date.now() - started) / 1000).toFixed(0)} s.`);
  return out.join("\n");
}

// ---------------------------------------------------------------------------
/** The benchmark measures dist/, so dist/ must be what src/ compiles to. Compiled in the temp folder. */
function checkDist(): void {
  const fresh = path.join(WORK, "fresh");
  execFileSync(process.execPath, [path.join(ROOT, "node_modules", "typescript", "bin", "tsc"), "-p", ROOT, "--outDir", fresh], { stdio: ["ignore", process.stderr, process.stderr] });
  const read = (f: string): string => fs.readFileSync(f, "utf8").replace(/\r\n/g, "\n");
  for (const rel of fs.readdirSync(fresh, { recursive: true, encoding: "utf8" })) {
    if (!rel.endsWith(".js")) continue;
    const built = path.join(DIST, rel);
    if (!fs.existsSync(built) || read(built) !== read(path.join(fresh, rel))) throw new Error(`dist/${rel} is out of date. Run "npm run build" first.`);
  }
}

/** Fingerprint of the files the benchmark must never touch. */
function fingerprint(): string {
  const files = ["logs.db", "logs.db-wal", "config.json", "rules.json", "mont-state.json"].map((f) => path.join(ROOT, f)).concat(path.join(os.homedir(), ".montweel", "anchor.json"));
  return files.map((f) => (fs.existsSync(f) ? crypto.createHash("sha256").update(fs.readFileSync(f)).digest("hex") : "absent")).join();
}

async function main(): Promise<void> {
  const before = fingerprint();
  progress("Checking that dist/ matches src/");
  checkDist();

  const chaos: Outcome[] = [];
  let killed: Killed | null = null;
  if (wants("kill")) {
    progress("Chaos: hard kill (checked again at the end)");
    killed = await hardKill();
    chaos.push(...killed.outcomes);
  }

  const baseline: StepResult[] = [];
  const workloads: Workload[] = [];
  let upstreamSockets = 0;
  if (wants("load")) {
    const stub = await startStub();
    const target = { targetUrl: `http://127.0.0.1:${stub.port}` };
    progress("Direct baseline");
    await load.closedLoop(load.httpShot(stub.port), 10, 0, 500);
    for (const c of [1, 25, 100]) baseline.push(await load.closedLoop(load.httpShot(stub.port), c, 300, 1500));
    const direct = (await stub.call<StubReport>("take")).connections;

    const a = await startGateway(dataDir("a", { "POST /api/orders/*": allow }, target));
    workloads.push(await runWorkload("Workload A: HTTP proxy, enforce mode, hash-chained audit", a, stub, load.httpShot(a.port), { levels: CONNECTIONS, paced: true, secrets: false }));

    const dlp = { redaction: { enabled: true, directions: { outbound: true, inbound: true } } };
    const b = await startGateway(dataDir("b", { "POST /api/orders/*": allow, "POST /api/dirty/*": allow }, { ...target, ...dlp }));
    workloads.push(await runWorkload("Workload B: A + in-flight DLP both ways (1 in 4 requests and responses carry secrets)", b, stub, load.httpShot(b.port, 4), { levels: CONNECTIONS, paced: true, secrets: true }));

    const m = await startGateway(dataDir("mcp", { "MCP /api/mcp/tools/*": allow }, dlp), ["mcp-http", "--upstream", `http://127.0.0.1:${stub.port}/mcp`]);
    workloads.push(
      await runWorkload("MCP tools/call over mcp-http, pinned tools, DLP on", m, stub, load.mcpShot(m.port), {
        levels: [1, 10, 50, 150],
        paced: false,
        secrets: true,
        prepare: async () => {
          const r = await fetch(`http://127.0.0.1:${m.port}/mcp`, { method: "POST", headers: { "content-type": "application/json", accept: "application/json, text/event-stream" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }) });
          await r.text();
          const pins = new Reader(m.dbPath);
          const approved = await pins.value("SELECT COUNT(*) AS v FROM tool_schema_pins WHERE status = 'approved'");
          await pins.close();
          if (approved !== 3) throw new Error(`Expected 3 pinned tools, found ${approved}.`);
        },
      })
    );
    upstreamSockets = (await stub.call<StubReport>("take")).connections - direct;
    await stub.kill();
  }

  const checks: Array<() => Promise<Outcome>> = [];
  if (wants("shared")) {
    for (const n of [2, 4]) {
      progress(`Chaos: ${n} processes on one logs.db (checked again at the end)`);
      checks.push(await contention(n));
    }
  }
  if (wants("policy")) {
    progress("Chaos: policy under load");
    chaos.unshift(...(await policyUnderLoad()));
  }
  if (wants("files")) {
    progress("Chaos: broken rules.json, broken logs.db");
    chaos.push(...(await Promise.all([brokenRules(), brokenDatabase()])).flat());
  }
  if (wants("shared")) {
    progress("Chaos: simultaneous first start");
    const cold = await coldStart(4, 3);
    progress("Chaos: hash chain of the shared databases");
    chaos.push(...(await Promise.all(checks.map((c) => c()))), cold);
  }
  if (killed) {
    progress("Chaos: restart after the hard kill");
    const at = chaos.reduce((last, c, i) => (c.area === "Hard kill" ? i : last), 0);
    chaos.splice(at + 1, 0, ...(await recover(killed)));
  }

  const untouched = fingerprint() === before ? "Local logs.db, config.json, rules.json and license files: unchanged." : "WARNING: a local logs.db, config.json, rules.json or license file changed during the run.";
  process.stdout.write(`${report(baseline, workloads, chaos, untouched, load.socketsOpened, upstreamSockets)}\n`);
}

process.once("SIGINT", () => void cleanup().finally(() => process.exit(130)));
main()
  .catch((err: unknown) => {
    console.error(err);
    process.exitCode = 1;
  })
  .finally(() => cleanup().catch((err: unknown) => console.error(`Could not remove ${WORK}:`, err)));
