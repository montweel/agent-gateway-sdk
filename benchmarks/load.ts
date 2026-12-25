/** Load generator: closed loop (fixed connections) and open loop (paced arrivals), over keep-alive sockets. */
import http from "http";
import { performance } from "perf_hooks";
import { SECRETS, nextId } from "./lib";

export interface Reply {
  id: string;
  /** 0 = no answer (reset, refused, timed out). */
  status: number;
  /** Extra audit rows the reply says were written (response redacted / scrubbed). */
  extraRows: number;
  problem: string | null;
}

export type Shot = (agent: http.Agent) => Promise<Reply>;

export let socketsOpened = 0;
const known = new WeakSet<object>();
const REQUEST_TIMEOUT_MS = 15_000;

export function send(agent: http.Agent, port: number, path: string, id: string, body: string, check: (status: number, text: string) => string | null, timeoutMs = REQUEST_TIMEOUT_MS): Promise<Reply> {
  return new Promise((resolve) => {
    let done = false;
    const finish = (status: number, extraRows: number, problem: string | null): void => {
      if (done) return;
      done = true;
      resolve({ id, status, extraRows, problem });
    };
    const req = http.request(
      { agent, host: "127.0.0.1", port, path, method: "POST", headers: { "content-type": "application/json", "content-length": Buffer.byteLength(body), "user-agent": "mont-benchmark" } },
      (res) => {
        let text = "";
        res.setEncoding("utf8");
        res.on("data", (c: string) => (text += c));
        res.on("error", (e) => finish(0, 0, e.message));
        res.on("end", () => {
          const extra = (res.headers["x-mont-redaction"] ? 1 : 0) + (res.headers["x-mont-response-guard"] ? 1 : 0);
          finish(res.statusCode ?? 0, extra, check(res.statusCode ?? 0, text));
        });
      }
    );
    req.on("socket", (s) => {
      if (known.has(s)) return;
      known.add(s);
      socketsOpened++;
    });
    req.setTimeout(timeoutMs, () => req.destroy(new Error("timeout")));
    req.on("error", (e: NodeJS.ErrnoException) => finish(0, 0, e.code ?? e.message));
    req.end(body);
  });
}

const NOTES = [
  "Customer Jane Porter called about order A-1042: the parcel arrived with a torn sleeve and she would like a replacement before Friday.",
  "She prefers email (jane.porter@example.com) and is fine with store credit if the navy size M is out of stock.",
  "Warehouse confirmed two units on shelf 14B. Please check the courier's damage report before issuing anything.",
];
const order = (secrets: boolean): string =>
  JSON.stringify({
    amount: 42.5,
    currency: "USD",
    customer: { name: "Jane Porter", email: "jane.porter@example.com", city: "Lisbon" },
    items: [
      { sku: "sku-a", quantity: 1, price: 24.5 },
      { sku: "sku-b", quantity: 2, price: 9 },
    ],
    messages: NOTES.map((content, i) => ({ role: i % 2 ? "assistant" : "user", content })),
    note: secrets ? `card ${SECRETS[1]}, deploy key ${SECRETS[0]}` : "gift wrap, no invoice in the box",
  });
const CLEAN = order(false);
const DIRTY = order(true);

const only200 = (status: number): string | null => (status === 200 ? null : `HTTP ${status}`);

/** One JSON POST. With `secretEvery`, every n-th request and its response carry secrets that must be masked. */
export function httpShot(port: number, secretEvery = 0, route = "orders"): Shot {
  let n = 0;
  return (agent) => {
    const id = nextId();
    const dirty = secretEvery > 0 && ++n % secretEvery === 0;
    return send(agent, port, `/api/${dirty ? "dirty" : route}/${id}`, id, dirty ? DIRTY : CLEAN, (status, text) =>
      status === 200 && dirty && SECRETS.some((s) => text.includes(s)) ? "secret leaked to the client" : only200(status)
    );
  };
}

export function mcpShot(port: number): Shot {
  return (agent) => {
    const id = nextId();
    const body = JSON.stringify({ jsonrpc: "2.0", id, method: "tools/call", params: { name: "search_orders", arguments: { query: "late parcels to Lisbon", limit: 3 } } });
    return send(agent, port, "/mcp", id, body, (status, text) => only200(status) ?? (text.includes("3 orders found") ? null : `refused: ${text.slice(0, 120)}`));
  };
}

export interface StepResult {
  label: string;
  kind: "closed" | "open";
  /** Connections (closed) or requests per second (open). */
  level: number;
  rps: number;
  total: number;
  errors: number;
  problems: Record<string, number>;
  p50: number;
  p95: number;
  p99: number;
  max: number;
  /** Load generator's own utilisation (closed loop only; the open loop spins on purpose). */
  clientElu: number;
  replies: Reply[];
}

export interface Hooks {
  /** Warm-up is over. */
  begin(): Promise<void>;
  /** The measured window is over (requests may still be in flight). */
  end(): Promise<void>;
}

const NO_HOOKS: Hooks = { begin: async () => undefined, end: async () => undefined };

function summarise(kind: "closed" | "open", level: number, latencies: number[], completed: number, windowMs: number, replies: Reply[], clientElu: number): StepResult {
  const sorted = Float64Array.from(latencies).sort();
  const at = (q: number): number => (sorted.length === 0 ? Number.NaN : sorted[Math.min(sorted.length - 1, Math.ceil(q * sorted.length) - 1)]);
  const problems: Record<string, number> = {};
  for (const r of replies) if (r.problem) problems[r.problem] = (problems[r.problem] ?? 0) + 1;
  return {
    label: kind === "closed" ? `${level} conn` : `${level} req/s`,
    kind,
    level,
    rps: (completed * 1000) / windowMs,
    total: replies.length,
    errors: replies.filter((r) => r.problem).length,
    problems,
    p50: at(0.5),
    p95: at(0.95),
    p99: at(0.99),
    max: at(1),
    clientElu,
    replies,
  };
}

/** `connections` clients, each sending its next request as soon as the previous one is answered. */
export async function closedLoop(shot: Shot, connections: number, warmupMs: number, windowMs: number, hooks: Hooks = NO_HOOKS): Promise<StepResult> {
  const agent = new http.Agent({ keepAlive: true, maxSockets: connections });
  const replies: Reply[] = [];
  const latencies: number[] = [];
  let measuring = false;
  let stop = false;
  let completed = 0;
  const worker = async (): Promise<void> => {
    while (!stop) {
      const counted = measuring;
      const t = performance.now();
      const r = await shot(agent);
      replies.push(r);
      if (measuring) completed++;
      if (counted) latencies.push(performance.now() - t);
      if (r.status === 0) await new Promise((next) => setTimeout(next, 5)); // do not spin on a dead server
    }
  };
  const workers = Array.from({ length: connections }, worker);
  await new Promise((r) => setTimeout(r, warmupMs));
  await hooks.begin();
  const elu = performance.eventLoopUtilization();
  const start = performance.now();
  measuring = true;
  await new Promise((r) => setTimeout(r, windowMs));
  measuring = false;
  const took = performance.now() - start;
  const clientElu = performance.eventLoopUtilization(elu).utilization;
  await hooks.end();
  stop = true;
  await Promise.all(workers);
  agent.destroy();
  return summarise("closed", connections, latencies, completed, took, replies, clientElu);
}

/**
 * Requests start on a fixed schedule whether or not earlier ones were answered. Latency counts from
 * the scheduled time, so queueing is not hidden. Paced with setImmediate: Windows timers are ~15 ms coarse.
 */
export async function openLoop(shot: Shot, rate: number, warmupMs: number, windowMs: number, hooks: Hooks = NO_HOOKS): Promise<StepResult> {
  const agent = new http.Agent({ keepAlive: true, maxSockets: 256 });
  const replies: Reply[] = [];
  const latencies: number[] = [];
  const inflight = new Set<Promise<void>>();
  let from = Number.POSITIVE_INFINITY;
  let to = Number.POSITIVE_INFINITY;
  let completed = 0;

  const pace = (durationMs: number, counted: boolean): Promise<void> =>
    new Promise((resolve) => {
      const start = performance.now();
      const count = Math.round((rate * durationMs) / 1000);
      let i = 0;
      const tick = (): void => {
        const now = performance.now();
        while (i < count && start + (i * 1000) / rate <= now) {
          const due = start + (i * 1000) / rate;
          i++;
          const p: Promise<void> = shot(agent).then((r) => {
            const end = performance.now();
            replies.push(r);
            if (end >= from && end <= to) completed++;
            if (counted) latencies.push(end - due);
            inflight.delete(p);
          });
          inflight.add(p);
        }
        if (now - start >= durationMs) resolve();
        else setImmediate(tick);
      };
      tick();
    });

  await pace(warmupMs, false);
  await hooks.begin();
  from = performance.now();
  await pace(windowMs, true);
  to = performance.now();
  await hooks.end();
  await Promise.all(inflight);
  agent.destroy();
  return summarise("open", rate, latencies, completed, to - from, replies, Number.NaN);
}
