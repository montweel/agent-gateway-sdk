import type { GatewayContext } from "./context";
import type { ChannelResult } from "./notify";
export interface Alerts {
    start(): void;
    stop(): void;
    /** Fire-and-forget: sends at most once per kind+key per 15 minutes (`key` "!..." = always once). */
    event(kind: string, key: string, title: string, lines: string[]): void;
    /** Runs the burst check and the digest schedule now (also on a timer). */
    checkNow(now?: Date): Promise<void>;
    sendDigest(): Promise<ChannelResult[]>;
}
export declare function createAlerts(ctx: GatewayContext, intervalMs: number): Alerts;
