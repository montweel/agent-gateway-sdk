import type { LicenseStatus } from "../core/license";
export declare const MAX_WORKERS = 64;
/** The primary's one SQLite writer is busy long before more workers than this would help. */
export declare const MAX_AUTO_WORKERS = 8;
export interface WorkerCount {
    count: number;
    /** Asked for as "auto". */
    auto: boolean;
    /** Where the setting came from; null = nobody set it. */
    source: "--workers" | "MONT_WORKERS" | "config.json" | null;
}
/** One core stays free for the primary process, which owns SQLite. */
export declare function autoWorkers(cores?: number): number;
/** The flag wins over the environment, which wins over config.json. The default is one process. */
export declare function requestedWorkers(flag: string | undefined, configPath: string): WorkerCount;
/** mcp-stdio serves one client over one pipe. An explicit request for more is refused, a shared config.json is not. */
export declare function stdioWorkers(flag: string | undefined, configPath: string): void;
/** The one place that decides who may run more than one worker. The instant trial counts as Pro, as it does everywhere. */
export declare function requireClusterLicense(status: LicenseStatus, workers: WorkerCount): void;
