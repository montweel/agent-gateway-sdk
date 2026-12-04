import type { GatewaySettings, PendingRow } from "./types";
import type { SettingsStore } from "./settingsStore";
import type { Redactor } from "./redactor";
import type { GatewayContext } from "./context";
import type { LicenseFeatures } from "./license";
import type { Workspace } from "./workspaces";
/**
 * Mobile approval bridge. Zero dependencies: native fetch and the built-in WebSocket client.
 *
 * Channels and how a decision gets back to the gateway:
 *   Telegram, mode "polling"  inline buttons with signed callback_data; this process long-polls
 *                             getUpdates OUTBOUND. No public URL, no tunnel, no open port.
 *   Telegram, mode "links"    URL buttons -> signed confirmation page (needs a Public URL).
 *   Slack, mode "socket"      bot message with buttons; taps arrive over an OUTBOUND Socket Mode
 *                             WebSocket. No public URL, no tunnel, no open port.
 *   Slack, mode "webhook"     incoming webhook with URL buttons -> confirmation page (needs a Public URL).
 *   Custom webhook            signed JSON with approveUrl / rejectUrl (when a Public URL is set).
 *
 * Every button is bound to one queued row with an HMAC (approvalSigning.ts). Taps are accepted only
 * from the configured chat / channel and, if configured, only from listed approver ids. Everything
 * sent out is scrubbed by the redactor first.
 */
export interface PendingNotice {
    id: number;
    /** pending_actions.timestamp, bound into the link / button signature. */
    queuedAt: string;
    expiresAt: number;
    method: string;
    path: string;
    /** Redacted JSON body text (or null). */
    body: string | null;
    query: Record<string, unknown>;
    callerIp: string | null;
    callerUa: string | null;
    agentKey: string | null;
    agentKeyPrefix: string | null;
    agentReason: string | null;
    matchedPolicy: string | null;
    /** Client workspace (v2): labels the message and routes it to the workspace's own chat / channel. */
    workspace?: NoticeWorkspace | null;
}
export interface NoticeWorkspace {
    id: number;
    name: string;
    slug: string;
    isDefault: boolean;
    telegramChatId: string | null;
    slackChannel: string | null;
}
export declare function workspaceNotice(ws: Workspace | undefined | null): NoticeWorkspace | null;
export interface ChannelResult {
    channel: "slack" | "telegram" | "webhook";
    ok: boolean;
    status?: number;
    error?: string;
}
export interface Notifier {
    /** Fire-and-forget safe: never throws, never rejects. */
    notifyPending(notice: PendingNotice): Promise<ChannelResult[]>;
    /** Sends a sample notice to every enabled channel (used by the Setup tab). */
    sendTest(): Promise<ChannelResult[]>;
    /** Plain alert (security alerts, digest, emergency mode) to every enabled channel. Never rejects. */
    sendAlert(title: string, lines: string[]): Promise<ChannelResult[]>;
}
export interface BridgeEndpoints {
    telegramApiBase: string;
    slackApiBase: string;
    /** Long-poll timeout for getUpdates, seconds (0 = short polling). */
    telegramPollTimeoutSec: number;
}
export declare const TEST_BUTTON_TOKEN = "mont:test";
/** Telegram callback_data prefix / Slack action_id of the signed in-chat "Edit & Approve" button (see chatEdit.ts). */
export declare const EDIT_BUTTON_PREFIX = "mont:E:";
export declare const SLACK_EDIT_ACTION_ID = "mont_edit";
/**
 * Which zero-tunnel button channels (Telegram polling, Slack Socket Mode) may run, given the license.
 * Community gets one: Telegram when both are configured (deterministic), Slack otherwise. Paid tiers get both.
 */
export declare function phoneButtonChannels(features: LicenseFeatures, n: GatewaySettings["notifications"]): {
    telegram: boolean;
    slack: boolean;
};
/** Number of zero-tunnel button channels a notifications config turns on. */
export declare function zeroTunnelChannelCount(n: GatewaySettings["notifications"]): number;
/** Body signature for receivers: hex HMAC-SHA256 over "<timestamp>.<raw body>". */
export declare function signWebhookBody(secret: string, timestamp: string, body: string): string;
export declare function createNotifier(settingsStore: SettingsStore, redactor: Redactor, endpoints: BridgeEndpoints, 
/** Current license features (button channel count, per-client routing). */
features: () => LicenseFeatures): Notifier;
export type BridgeState = "disabled" | "connecting" | "connected" | "standby" | "error";
export interface BridgeStatus {
    state: BridgeState;
    detail: string | null;
    lastEventAt: string | null;
}
export interface ApprovalBridges {
    start(): void;
    stop(): Promise<void>;
    /** Re-read settings now (called after every settings save). */
    kick(): void;
    status(): {
        telegram: BridgeStatus;
        slack: BridgeStatus;
    };
}
/** Rebuilds a notification from a stored (already redacted) approval row. */
export declare function noticeFromRow(row: PendingRow, workspace?: Workspace): PendingNotice;
/**
 * The message after a decision: the original request details stay (like Telegram, which only
 * drops the keyboard), the buttons go, and the outcome is appended. Falls back to the outcome
 * alone when Slack did not send the original blocks.
 */
export declare function settledSlackBlocks(original: unknown[] | undefined, outcome: string): unknown[];
export declare function createApprovalBridges(ctx: GatewayContext, endpoints: BridgeEndpoints): ApprovalBridges;
