/** GET /api/agent-admin/cluster */
export interface WorkerInfo {
    slot: number;
    pid: number | null;
    state: "starting" | "ready" | "restarting" | "stopped";
    /** Since when the current process serves traffic. */
    readySince: string | null;
    /** How often this slot's process was replaced after a crash. */
    restarts: number;
    /** Audit rows this slot has written (all its processes): how evenly the load is spread. */
    auditRows: number;
}
export interface ClusterInfo {
    /** False for a single process (`--workers 1`). */
    enabled: boolean;
    /** Workers asked for, and how many of them serve traffic now. */
    workers: number;
    ready: number;
    primaryPid: number;
    startedAt: string;
    /** How connections reach the workers: handed out in turn, or by the operating system. */
    scheduling: "round-robin" | "os" | null;
    list: WorkerInfo[];
}
