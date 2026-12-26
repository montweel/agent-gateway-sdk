/** How many workers to run (--workers, MONT_WORKERS, config.json "workers"), and who may. */
import os from "os";
import { createConfigStore } from "../core/config";
import type { LicenseStatus } from "../core/license";

export const MAX_WORKERS = 64;
/** Most of the gain comes with the first few. More compete with the primary, and often the upstream, for the same cores. */
export const MAX_AUTO_WORKERS = 4;

export interface WorkerCount {
  count: number;
  /** Asked for as "auto". */
  auto: boolean;
  /** Where the setting came from; null = nobody set it. */
  source: "--workers" | "MONT_WORKERS" | "config.json" | null;
}

/**
 * Half of the logical cores, at least 2 and at most 4. More has to be asked for by number. With a single
 * core there is nothing to spread over: one process, without a cluster and on every plan.
 */
export function autoWorkers(cores: number = os.availableParallelism()): number {
  if (cores <= 1) return 1;
  return Math.min(Math.max(2, Math.floor(cores / 2)), MAX_AUTO_WORKERS);
}

function parse(value: unknown, source: NonNullable<WorkerCount["source"]>): WorkerCount {
  const text = typeof value === "string" ? value.trim().toLowerCase() : value;
  if (text === "auto") return { count: autoWorkers(), auto: true, source };
  const count = typeof text === "string" && /^\d+$/.test(text) ? Number(text) : text;
  if (typeof count === "number" && Number.isInteger(count) && count >= 1 && count <= MAX_WORKERS) return { count, auto: false, source };
  throw new Error(`${source === "config.json" ? '"workers" in config.json' : source} must be a whole number from 1 to ${MAX_WORKERS}, or "auto".`);
}

/** The flag wins over the environment, which wins over config.json. The default is one process. */
export function requestedWorkers(flag: string | undefined, configPath: string): WorkerCount {
  if (flag !== undefined) return parse(flag, "--workers");
  const env = process.env.MONT_WORKERS?.trim();
  if (env) return parse(env, "MONT_WORKERS");
  const saved = createConfigStore(configPath, {}).workersSetting();
  return saved === undefined ? { count: 1, auto: false, source: null } : parse(saved, "config.json");
}

/** mcp-stdio serves one client over one pipe. An explicit request for more is refused, a shared config.json is not. */
export function stdioWorkers(flag: string | undefined, configPath: string): void {
  const asked = requestedWorkers(flag, configPath);
  if (asked.count <= 1) return;
  const why = "mcp-stdio serves a single client over one stdin/stdout pipe, so there is nothing to spread over several processes. Cluster mode is for the network modes: start and mcp-http.";
  if (asked.source !== "config.json") throw new Error(`${asked.source} ${asked.auto ? "auto" : asked.count} does not apply to mcp-stdio: ${why}`);
  console.error(`[mcp-stdio] "workers" in config.json is ignored here. ${why}`);
}

/** The one place that decides who may run more than one worker. The instant trial counts as Pro, as it does everywhere. */
export function requireClusterLicense(status: LicenseStatus, workers: WorkerCount): void {
  if (workers.count <= 1 || (status.valid && status.tier !== "COMMUNITY")) return;
  const asked = `${workers.source === "config.json" ? '"workers" in config.json:' : (workers.source ?? "--workers")} ${workers.auto ? `auto = ${workers.count} on this machine` : workers.count}`;
  throw new Error(
    [
      `Multi-core cluster mode (${asked}) requires a Mont Pro or Agency license. This installation is on the Community plan.`,
      ...(status.reason ? [status.reason] : []),
      "To start now, use --workers 1: one process, free on every plan and never throttled.",
      "To use more cores, set MONT_LICENSE_KEY or activate a key in the admin console (Settings). Plans: https://montweel.com",
    ].join("\n")
  );
}
