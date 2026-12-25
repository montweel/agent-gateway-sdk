import type { Db } from "./db";
import type { GatewayContext } from "./context";
import type { EmergencyMode, EmergencyState, ScheduleSettings } from "./types";
import type { PolicyDecision } from "./policy";
import type { Workspace } from "./workspaces";
export declare const EMERGENCY_MODES: EmergencyMode[];
export interface EmergencyStore {
    load(): Promise<void>;
    current(): EmergencyState;
    set(mode: EmergencyMode, reason: string | null, changedBy: string): Promise<EmergencyState>;
    start(): void;
    stop(): void;
    /** Fires when the mode changes (also when another process changed it). */
    onChange(listener: (state: EmergencyState, previous: EmergencyState) => void): void;
}
export declare function createEmergencyStore(db: Db, refreshMs: number): EmergencyStore;
/** Local weekday (0 = Sunday), hour, minute and YYYY-MM-DD in an IANA time zone. */
export declare function localTime(timeZone: string, now?: Date): {
    weekday: number;
    hour: number;
    minute: number;
    date: string;
};
/** Overnight ranges (22:00-06:00) count toward the day they started on. */
export declare function isWithinBusinessHours(schedule: ScheduleSettings, timeZone: string, now?: Date): boolean;
/** The stricter of two modes (lockdown > approval_only > normal). */
export declare function stricterMode(a: EmergencyMode, b: EmergencyMode): EmergencyMode;
/** Effective emergency mode for a workspace: the global switch and the workspace's own, whichever is stricter. */
export declare function effectiveMode(ctx: GatewayContext, workspace: Workspace | undefined): EmergencyMode;
/** Business hours for a workspace: its own override, else the global setting. */
export declare function scheduleFor(ctx: GatewayContext, workspace: Workspace | undefined): {
    schedule: ScheduleSettings;
    timezone: string;
};
/**
 * What the emergency switch alone demands for this request: BLOCK (lockdown), REQUIRE_APPROVAL
 * (approval-only, writes), or null. Enforced even in monitor mode, unlike business hours, which are
 * routine policy.
 */
export declare function emergencyFloor(ctx: GatewayContext, method: string, kind: "http" | "mcp", workspace?: Workspace): PolicyDecision | null;
/**
 * Applies lockdown / approval-only / business hours to a rule decision.
 * `kind` "mcp": tool calls cannot be told apart as reads, so approval-only holds all of them.
 */
export declare function applyOperatingMode(ctx: GatewayContext, decision: PolicyDecision, method: string, kind: "http" | "mcp", workspace?: Workspace): PolicyDecision;
