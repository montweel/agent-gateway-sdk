import type { LicenseStatus } from "../core/license";
export declare const MAX_WORKERS = 64;
/** Most of the gain comes with the first few. More compete with the primary, and often the upstream, for the same cores. */
export declare const MAX_AUTO_WORKERS = 4;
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
export declare function autoWorkers(cores?: number): number;
/** The flag wins over the environment, which wins over config.json. The default is one process. */
export declare function requestedWorkers(flag: string | undefined, configPath: string): WorkerCount;
/** mcp-stdio serves one client over one pipe. An explicit request for more is refused, a shared config.json is not. */
export declare function stdioWorkers(flag: string | undefined, configPath: string): void;
/** The one place that decides who may run more than one worker. The instant trial counts as Pro, as it does everywhere. */
export declare function requireClusterLicense(status: LicenseStatus, workers: WorkerCount): void;
