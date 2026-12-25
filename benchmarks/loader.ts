/** One load-generator process of cluster.ts: runs the closed loop it is told to and reports back. */
import fs from "fs";
import { WORK } from "./lib";
import * as load from "./load";

export interface LoadOrder {
  kind: "http" | "dlp" | "mcp";
  port: number;
  connections: number;
  warmupMs: number;
  windowMs: number;
}
export interface LoadReport {
  rps: number;
  latencies: number[];
  ids: string[];
  extraRows: number;
  errors: number;
  problems: Record<string, number>;
  /** How busy this process was: near 1 means that it limits the result. */
  elu: number;
}

fs.rmSync(WORK, { recursive: true, force: true }); // lib.ts makes one; this process needs none

process.on("message", (m: { id: number; order: LoadOrder }) => {
  const { kind, port, connections, warmupMs, windowMs } = m.order;
  const shot = kind === "mcp" ? load.mcpShot(port) : load.httpShot(port, kind === "dlp" ? 4 : 0);
  const latencies: number[] = [];
  let measuring = false;
  const timed: load.Shot = async (agent) => {
    const counted = measuring;
    const t = performance.now();
    const r = await shot(agent);
    if (counted) latencies.push(performance.now() - t);
    return r;
  };
  void load
    .closedLoop(timed, connections, warmupMs, windowMs, { begin: async () => void (measuring = true), end: async () => void (measuring = false) })
    .then((s) => {
      const value: LoadReport = { rps: s.rps, latencies, ids: s.replies.map((r) => r.id), extraRows: s.replies.reduce((n, r) => n + r.extraRows, 0), errors: s.errors, problems: s.problems, elu: s.clientElu };
      process.send!({ id: m.id, value });
    });
});
process.on("disconnect", () => process.exit(0));
process.send!({ ready: 1 });
