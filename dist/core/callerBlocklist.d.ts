import type { Db } from "./db";
import type { BlockedCallerRow } from "./types";
export interface CallerIdentity {
    /** Raw client IP; normalised with bucketIp (IPv6 is blocked per /64). */
    ip: string | null;
    agentKeyId: number | null;
}
export interface NewBlock {
    kind: "agent_key" | "ip";
    value: string;
    label?: string | null;
}
/**
 * Persistent kill-switch list. Checked on every /api/* request from an in-memory copy,
 * so a block costs no DB read on the hot path. The copy is loaded at startup (startup
 * fails, and the gateway fails closed, if it cannot be read) and refreshed after every change.
 */
export interface CallerBlocklist {
    load(): Promise<void>;
    /** Returns the matching row, or null. Throws if the list was never loaded (the caller fails closed). */
    match(identity: CallerIdentity): BlockedCallerRow | null;
    add(entries: NewBlock[], meta: {
        createdBy: string;
        reason: string | null;
        sourceActionId: number | null;
    }): Promise<BlockedCallerRow[]>;
    list(): Promise<BlockedCallerRow[]>;
    remove(id: number): Promise<boolean>;
}
export declare function createCallerBlocklist(db: Db): CallerBlocklist;
