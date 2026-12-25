/**
 * Multi-core cluster mode, primary process (`--workers <n>`, Pro and Agency).
 *
 *   agents ──> worker 1..N  HTTP / MCP parsing, rules, tool scanning, wire DLP, upstream calls
 *                  │ IPC (peer.ts, batched)
 *   admins ──> primary      the only SQLite connection (group commit, hash chain, retention, migrations),
 *                           rate limits, budgets, approvals, Telegram / Slack / webhooks, license, admin API
 *
 * The primary runs the ordinary gateway, only without an agent-facing listener, so everything that must
 * exist once per installation does. Workers keep rules, settings and tool pins in memory. A write that
 * changes one of them is acknowledged only after the workers have picked it up (broadcast()), so an
 * admin who sees "locked down" can rely on every worker being locked down.
 *
 * A worker forwards a request only after the primary has confirmed its audit row. If the primary is slow
 * or gone, workers refuse with 503.
 */
import cluster from "cluster";
import type { Worker } from "cluster";
import fs from "fs";
import path from "path";
import type { AgentGatewayOptions } from "../core/types";
import { buildGateway } from "../core";
import type { Db } from "../core/db";
import type { GuardInput, GuardSession } from "../core/guards";
import type { ApprovalEdits, Decision, RevokeOptions } from "../core/approvals";
import type { PendingNotice } from "../core/notify";
import { reapOrphanedMcp } from "../core/instance";
import { listen } from "../host";
import { createAdminApp } from "../listeners";
import type { McpAppOptions } from "../listeners";
import type { LegacyPost } from "../mcpProxy";
import type { ClusterInfo, WorkerInfo } from "./info";
import { createPeer } from "./peer";
import type { Peer } from "./peer";
import { describeStatement, topicOf } from "./protocol";
import type { Topic, WorkerInit } from "./protocol";
import { requireClusterLicense } from "./workers";
import type { WorkerCount } from "./workers";

export interface ClusterOptions {
  options: AgentGatewayOptions;
  host: string;
  adminPort: number;
  adminHost: string;
  workers: WorkerCount;
  mcp?: McpAppOptions;
  label: string;
}

/** Longest wait for workers to confirm a change. One that is slower gets it as soon as it is free. */
const CONFIRM_MS = 1_000;
/** How often rules.json, config.json and other processes' database writes are looked for. */
const WATCH_MS = 100;
const START_TIMEOUT_MS = 30_000;
/** A worker that ran this long was healthy: its next crash is not part of a crash loop. */
const STABLE_MS = 30_000;
const MAX_RESTART_DELAY_MS = 30_000;
/** Docker and systemd kill after 10 s or more: be done before that. */
const WORKER_STOP_MS = 6_500;
const FORCE_EXIT_MS = 9_500;

/** One worker process, from fork to exit. */
interface Member {
  slot: number;
  worker: Worker;
  peer: Peer;
  ready: boolean;
  gone: boolean;
  instanceId: string | null;
  statements: Map<number, string>;
  /** Budget locks this worker holds: released when it dies. */
  guards: Map<number, GuardSession>;
  /** Audit rows whose response this worker still has to record. The hash chain waits for them. */
  openRows: Set<number>;
}

interface Slot {
  info: WorkerInfo;
  member: Member | null;
  /** Crashes in a row, for the restart delay. */
  failures: number;
}

/**
 * With round-robin scheduling Node accepts connections here and hands them to a worker. If the worker
 * dies before it confirms one, Node (26 and before) never closes it, and the client waits for ever.
 * This remembers unconfirmed connections and returns a function that closes them: clients then see a
 * lost connection at once. Built on what Node sends ("newconn", answered by "ack"); if a future version
 * does it differently, nothing is remembered and nothing changes.
 */
function trackHandovers(worker: Worker): () => void {
  const open = new Map<unknown, { close?(): void }>();
  const child = worker.process as unknown as { send(m: unknown, handle?: unknown, ...rest: unknown[]): boolean; on(e: string, fn: (m: { ack?: number } | null) => void): void };
  const send = child.send;
  child.send = function (m, handle, ...rest) {
    const { act, seq } = (m ?? {}) as { act?: string; seq?: number };
    if (act === "newconn" && handle) open.set(seq, handle as { close?(): void });
    return send.call(this, m, handle, ...rest);
  };
  child.on("internalMessage", (m) => {
    if (m?.ack !== undefined) open.delete(m.ack);
  });
  return () => {
    for (const handle of open.values()) handle.close?.();
    open.clear();
  };
}

const pause = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

/** Starts the primary's services, the admin console and all workers. Rejects (nothing left running) if any of it fails. */
export async function startCluster(o: ClusterOptions): Promise<void> {
  if (cluster.isWorker) {
    throw new Error("Cluster mode cannot run inside another Node cluster (pm2's cluster mode, for example). Run one gateway process with --workers, or use --workers 1.");
  }
  const count = o.workers.count;
  const startedAt = new Date().toISOString();
  const slots: Slot[] = Array.from({ length: count }, (_, i) => ({
    info: { slot: i + 1, pid: null, state: "starting", readySince: null, restarts: 0, auditRows: 0 },
    member: null,
    failures: 0,
  }));
  let stopping = false;

  // ---- telling the workers what changed ----
  const unconfirmed = new Set<Promise<unknown>>();

  function tell(method: string, ...args: unknown[]): Promise<void> {
    const answers: Promise<unknown>[] = [];
    for (const { member } of slots) {
      if (!member || member.gone) continue;
      const answer = member.peer.call(method, ...args).catch(() => undefined);
      // One that is still starting has not served anything yet, so there is nothing to wait for.
      if (member.ready) answers.push(answer);
    }
    if (answers.length === 0) return Promise.resolve();
    const all = Promise.race([Promise.all(answers), pause(CONFIRM_MS)]).then(() => undefined);
    unconfirmed.add(all);
    void all.finally(() => unconfirmed.delete(all));
    return all;
  }
  const broadcast = (topics: Topic[]): Promise<void> => tell("changed", topics);

  const wrapDb = (db: Db): Db => ({
    ...db,
    async run(sql, params) {
      const result = await db.run(sql, params);
      const topic = result.changes > 0 ? topicOf(sql, params) : null;
      if (topic === "pending") void broadcast([topic]);
      else if (topic) await broadcast([topic]);
      return result;
    },
  });

  const { gateway, ctx } = buildGateway(o.options, { wrapDb, checkLicense: (status) => requireClusterLicense(status, o.workers) });
  await gateway.ready;
  ctx.cluster = (): ClusterInfo => ({
    enabled: true,
    workers: count,
    ready: slots.filter((s) => s.info.state === "ready").length,
    primaryPid: process.pid,
    startedAt,
    scheduling: cluster.schedulingPolicy === cluster.SCHED_RR ? "round-robin" : "os",
    list: slots.map((s) => ({ ...s.info })),
  });

  /** The worker is gone, and the responses it was waiting for with it: let the ledger seal those rows. */
  function closeRows(m: Member): void {
    if (m.openRows.size === 0) return;
    const ids = JSON.stringify([...m.openRows]);
    m.openRows.clear();
    ctx.db
      .run("UPDATE agent_logs SET response_pending = NULL WHERE id IN (SELECT value FROM json_each(?)) AND row_hash IS NULL", [ids])
      .then(() => ctx.ledger.kick())
      .catch((err: unknown) => console.error("Could not close a stopped worker's audit rows (they are sealed later):", err));
  }

  // ---- what workers ask for ----
  let nextGuard = 0;

  function handlersFor(m: Member) {
    const sqlOf = (ref: number | string | [number, string]): string => {
      if (typeof ref === "string") return ref;
      if (typeof ref !== "number") m.statements.set(ref[0], ref[1]);
      const sql = m.statements.get(typeof ref === "number" ? ref : ref[0]);
      if (sql === undefined) throw new Error("Unknown statement.");
      return sql;
    };
    const guard = (id: number): GuardSession => {
      const g = m.guards.get(id);
      if (!g) throw new Error("This budget check is no longer open.");
      return g;
    };
    return {
      hello: () => void start(m),
      run: async (ref: number | string | [number, string], params: unknown[]) => {
        const sql = sqlOf(ref);
        const result = await ctx.db.run(sql, params);
        const { table, pendingParam } = describeStatement(sql);
        if (table === "agent_logs") {
          if (/^\s*INSERT/i.test(sql)) slots[m.slot].info.auditRows += 1;
          else m.openRows.delete(Number(params[params.length - 1])); // ... WHERE id = ?
          if (pendingParam >= 0 && params[pendingParam] === 1) {
            m.openRows.add(result.lastID);
            if (m.gone) closeRows(m);
          }
          ctx.ledger.kick();
        }
        return result;
      },
      all: (ref: number | string | [number, string], params: unknown[]) => ctx.db.all(sqlOf(ref), params),
      rate: (ip: string, limit: number, scope: string | null) => ctx.limiters.checkRateLimit(ip, limit, scope ?? undefined),
      lockout: (key: string, max: number | null) => ctx.limiters.checkLoginLockout(key, max ?? undefined),
      loginFailure: (key: string) => ctx.limiters.recordLoginFailure(key),
      guardOpen: async (input: GuardInput) => {
        const session = await ctx.guards.open(input);
        if (m.gone) {
          session.release();
          throw new Error("The worker is gone.");
        }
        const id = ++nextGuard;
        m.guards.set(id, session);
        return { id, decision: session.decision, reason: session.reason };
      },
      guardCommit: (id: number, actionId: number | null) => guard(id).commit(actionId),
      guardRelease: (id: number) => {
        m.guards.get(id)?.release();
        m.guards.delete(id);
      },
      notifyPending: (notice: PendingNotice) => void ctx.notifier.notifyPending(notice),
      alert: (kind: string, key: string, title: string, lines: string[]) => ctx.alerts.event(kind, key, title, lines),
      expireStale: () => ctx.approvals.expireStale(),
      decide: (id: number, decision: Decision, actor: string, edits: ApprovalEdits | null) => ctx.approvals.decide(id, decision, actor, edits ?? undefined),
      previewEdit: (id: number, edits: ApprovalEdits) => ctx.approvals.previewEdit(id, edits),
      revoke: (id: number, options: RevokeOptions, actor: string) => ctx.approvals.revoke(id, options, actor),
      // A legacy MCP client's POST that reached another worker than its event stream.
      relay: async (tag: string, post: LegacyPost) => {
        const owner = slots.find((s) => s.member && !s.member.gone && String(s.member.worker.id) === tag)?.member;
        return owner ? owner.peer.call<boolean>("relay", post) : false;
      },
    };
  }

  // ---- worker processes ----
  // On Windows Node leaves the distribution to the OS by default, which can leave a worker without any
  // work: of 32 keep-alive connections, one of four workers got none. In turn, all get the same.
  if (!process.env.NODE_CLUSTER_SCHED_POLICY) cluster.schedulingPolicy = cluster.SCHED_RR;
  cluster.setupPrimary({ exec: path.join(__dirname, `worker${path.extname(__filename)}`), args: [], windowsHide: true } as Parameters<typeof cluster.setupPrimary>[0]);

  /** Resolvers of the forks that have not said whether they are listening. */
  const starting = new Map<Member, { resolve(): void; reject(err: Error): void }>();

  function fork(index: number): Promise<void> {
    const slot = slots[index];
    const worker = cluster.fork();
    const m: Member = { slot: index, worker, peer: undefined as unknown as Peer, ready: false, gone: false, instanceId: null, statements: new Map(), guards: new Map(), openRows: new Set() };
    const closeHandovers = trackHandovers(worker);
    m.peer = createPeer((batch) => {
      if (worker.isConnected()) worker.send(batch, () => undefined); // a failed send ends in "exit"
    }, handlersFor(m));
    worker.on("message", (batch: unknown) => m.peer.receive(batch));
    worker.on("error", () => undefined);
    worker.on("exit", (code, signal) => {
      closeHandovers();
      onExit(m, code, signal);
    });
    slot.member = m;
    slot.info.pid = worker.process.pid ?? null;
    slot.info.state = "starting";
    return new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => {
        starting.get(m)?.reject(new Error(`A worker did not start within ${START_TIMEOUT_MS / 1000} s.`));
        worker.process.kill("SIGKILL");
      }, START_TIMEOUT_MS);
      const settle = (then: () => void): void => {
        clearTimeout(timer);
        starting.delete(m);
        then();
      };
      starting.set(m, { resolve: () => settle(resolve), reject: (err) => settle(() => reject(err)) });
    });
  }

  /** The worker says hello once it can receive; only then is anything sent to it. */
  async function start(m: Member): Promise<void> {
    const init: WorkerInit = {
      options: { port: o.options.port, rulesPath: o.options.rulesPath, configPath: o.options.configPath, dbPath: o.options.dbPath, mode: o.options.mode, dbOperationTimeoutMs: ctx.dbTimeoutMs },
      host: o.host,
      mcp: o.mcp,
      tag: String(m.worker.id),
      license: ctx.license.current(),
      replaySecret: ctx.replaySecret,
      replayEncryptionKey: ctx.config.replayEncryptionKey(),
    };
    try {
      m.instanceId = await m.peer.call<string>("init", init);
      m.ready = true;
      const { info } = slots[m.slot];
      info.state = "ready";
      info.readySince = new Date().toISOString();
      starting.get(m)?.resolve();
    } catch (err) {
      starting.get(m)?.reject(err as Error);
    }
  }

  let running = false;
  let failedStarts = 0;

  function onExit(m: Member, code: number | null, signal: string | null): void {
    if (m.gone) return;
    m.gone = true;
    const slot = slots[m.slot];
    const why = signal ? `signal ${signal}` : `exit code ${code}`;
    m.peer.close(new Error(`A gateway worker stopped (${why}).`));
    for (const g of m.guards.values()) g.release();
    m.guards.clear();
    closeRows(m);
    starting.get(m)?.reject(new Error(`A gateway worker stopped while starting (${why}).`));
    if (stopping || !running) {
      slot.info.state = "stopped";
      return;
    }
    // Tool calls it was holding can never run now.
    if (m.instanceId) void reapOrphanedMcp(ctx.db, ctx.instanceId, m.instanceId).catch((err: unknown) => console.error("Could not expire a stopped worker's held calls:", err));
    const healthy = m.ready && Date.now() - Date.parse(slot.info.readySince ?? "") >= STABLE_MS;
    slot.failures = healthy ? 1 : slot.failures + 1;
    console.error(`[agent-gateway] Worker ${slot.info.slot} (pid ${slot.info.pid}) stopped: ${why}.`);
    restart(m.slot);
  }

  /** At once after a first crash, then with growing pauses, so a broken start-up does not burn the CPU. */
  function restart(index: number): void {
    const slot = slots[index];
    slot.info.state = "restarting";
    slot.info.readySince = null;
    slot.info.pid = null;
    const delay = slot.failures <= 1 ? 0 : Math.min(MAX_RESTART_DELAY_MS, 250 * 2 ** (slot.failures - 2));
    setTimeout(() => {
      if (stopping) return;
      slot.info.restarts += 1;
      fork(index).then(
        () => {
          failedStarts = 0;
          console.log(`[agent-gateway] Worker ${slot.info.slot} is running again (pid ${slot.info.pid}).`);
        },
        (err: Error) => {
          console.error(`[agent-gateway] Worker ${slot.info.slot} could not start: ${err.message}`);
          slot.member?.worker.process.kill("SIGKILL"); // its exit schedules the next attempt
          if (++failedStarts >= Math.max(10, 3 * count) && !slots.some((s) => s.member?.ready && !s.member.gone)) {
            console.error("[agent-gateway] No worker can be started. Giving up.");
            void shutdown(1);
          }
        }
      );
    }, delay);
  }

  // ---- changes made outside this process: edited files, `tools approve`, mcp-stdio sessions ----
  const files = [o.options.rulesPath!, o.options.configPath!];
  const stamp = (): string =>
    files
      .map((f) => {
        try {
          const s = fs.statSync(f);
          return `${s.mtimeMs}:${s.size}`;
        } catch {
          return "none";
        }
      })
      .join("|");
  let fileStamp = stamp();
  let license = ctx.license.current();

  function checkLocal(): void {
    const now = stamp();
    if (now !== fileStamp) {
      fileStamp = now;
      ctx.config.load(); // creates the SSO secret if it is needed now; workers never write config.json
      void broadcast(["files"]);
    }
    const status = ctx.license.current();
    if (status !== license) {
      if (license.tier !== "COMMUNITY" && status.tier === "COMMUNITY") {
        console.warn("[agent-gateway] The Mont license has ended. The workers keep running, but after a restart cluster mode needs a Pro or Agency license (or --workers 1).");
      }
      license = status;
      void tell("license", status);
    }
  }

  const SIGNATURES: Partial<Record<Topic, string>> = {
    pins: "SELECT server_id, tool_name, schema_hash, pending_hash, observed_hash, status, approved_by, findings FROM tool_schema_pins ORDER BY server_id, tool_name",
    workspaces: "SELECT id, version FROM workspaces ORDER BY id",
    blocklist: "SELECT id FROM blocked_callers ORDER BY id",
    keys: "SELECT id FROM agent_keys ORDER BY id",
    emergency: "SELECT value FROM system_settings WHERE key = 'emergency_state'",
    settings: "SELECT value FROM system_settings WHERE key IN ('gateway_settings_v1', 'approval_signing_secret') ORDER BY key",
  };
  const signatures = new Map<string, string>();
  let dataVersion = -1;

  async function checkDatabase(): Promise<void> {
    // Changes only when another connection has written: this process's own writes are broadcast as they happen.
    const row = await ctx.db.get<{ data_version: number }>("PRAGMA data_version");
    if (!row || row.data_version === dataVersion) return;
    const first = dataVersion === -1;
    const changed: Topic[] = ["pending"];
    for (const [topic, sql] of Object.entries(SIGNATURES)) {
      const now = JSON.stringify(await ctx.db.all(sql));
      if (signatures.get(topic) !== now) changed.push(topic as Topic);
      signatures.set(topic, now);
    }
    dataVersion = row.data_version;
    if (!first) await broadcast(changed);
  }

  let checking = false;
  const watcher = setInterval(() => {
    checkLocal();
    if (checking) return;
    checking = true;
    checkDatabase()
      .catch(() => undefined) // busy or failing: the next round looks again
      .finally(() => {
        checking = false;
      });
  }, WATCH_MS);

  /** Resolves when the workers know about everything that has changed so far. */
  async function settled(): Promise<void> {
    checkLocal();
    while (unconfirmed.size > 0) await Promise.all([...unconfirmed]);
  }

  // ---- shutdown ----
  let admin: Awaited<ReturnType<typeof listen>> | null = null;
  const live = (): Member[] => slots.flatMap((s) => (s.member && !s.member.gone ? [s.member] : []));

  async function stopWorkers(ms: number): Promise<void> {
    stopping = true;
    clearInterval(watcher);
    for (const m of live()) m.peer.notify("stop");
    const end = Date.now() + ms;
    while (live().length > 0 && Date.now() < end) await pause(20);
    for (const m of live()) m.worker.process.kill("SIGKILL");
    while (live().length > 0 && Date.now() < end + 1_000) await pause(20);
  }

  async function shutdown(exitCode: number): Promise<void> {
    if (stopping) return;
    stopping = true;
    setTimeout(() => {
      for (const m of live()) m.worker.process.kill("SIGKILL");
      process.exit(1);
    }, FORCE_EXIT_MS).unref();
    // Workers first: they still need the database for the requests they are finishing.
    await stopWorkers(WORKER_STOP_MS);
    if (admin) {
      const server = admin;
      await new Promise<void>((resolve) => {
        server.close(() => resolve());
        setTimeout(() => server.closeAllConnections(), 300).unref();
      });
    }
    // Writes what is still queued, seals the ledger and closes logs.db.
    await gateway.close().catch((err: unknown) => console.error("Error closing the gateway:", err));
    process.exit(exitCode);
  }

  try {
    admin = await listen(
      createAdminApp(gateway, (req, res, next) => {
        if (req.method !== "GET" && req.method !== "HEAD") {
          // "Saved" means saved everywhere.
          const end = res.end.bind(res) as (...a: unknown[]) => typeof res;
          res.end = ((...a: unknown[]) => {
            void settled().finally(() => end(...a));
            return res;
          }) as typeof res.end;
        }
        next();
      }),
      o.adminPort,
      o.adminHost,
      "Mont admin console"
    );
    await Promise.all(slots.map((_, i) => fork(i)));
  } catch (err) {
    await stopWorkers(0);
    admin?.closeAllConnections();
    admin?.close();
    await gateway.close().catch(() => undefined);
    throw err;
  }
  running = true;
  process.on("SIGINT", () => void shutdown(0));
  process.on("SIGTERM", () => void shutdown(0));
  // One that died between "ready" and now.
  slots.forEach((s, i) => {
    if (s.member?.gone) restart(i);
  });
  console.log(`${o.label} listening at http://${o.host}:${o.options.port} with ${count} workers${o.workers.auto ? " (auto)" : ""}`);
}
