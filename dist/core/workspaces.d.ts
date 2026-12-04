import type { Db } from "./db";
import type { EmergencyMode, Rule, Rules, ScheduleSettings } from "./types";
import type { RulesStore } from "./rules";
/**
 * Multi-tenant workspaces: one Mont installation protecting many client stores (an AI automation
 * agency with 20 Shopify clients, say). Each workspace has its own
 *
 *   rules            (budgets, duplicate protection and payload policies live inside the rules)
 *   upstream URL     (where its allowed requests are forwarded)
 *   emergency mode   (lockdown / approval-only for just that client)
 *   business hours   (optional time zone + schedule; null = the global one)
 *   approval routing (its own Telegram chat / Slack channel; null = the global one)
 *   API key          mws_..., required by default, so one client's agent cannot act on another's store
 *
 * Workspace 1 ("default") is the v1.x single-tenant setup: rules.json, config.json's targetUrl and
 * the global notification settings. An installation that never creates a workspace behaves
 * exactly as before.
 *
 * Requests pick a workspace by path prefix (/api/w/<slug>/...), the x-mont-workspace header, or
 * the workspace's bearer key (Authorization: Bearer mws_... / x-agent-key: mws_...). Conflicting
 * selectors are refused. Everything is cached in memory (hot path = Map lookups) and re-read from
 * SQLite every couple of seconds, so changes made by another process sharing the database apply.
 */
export interface Workspace {
    id: number;
    name: string;
    slug: string;
    isDefault: boolean;
    /** First characters of the API key, for display. Null when the workspace has no key. */
    apiKeyPrefix: string | null;
    hasApiKey: boolean;
    /** Requests must present this workspace's mws_ key. */
    requireKey: boolean;
    /** Overrides config.json's targetUrl for this workspace. Null = targetUrl (or the host app). */
    upstreamUrl: string | null;
    mode: EmergencyMode;
    modeReason: string | null;
    modeChangedBy: string | null;
    modeChangedAt: string | null;
    /** Approval notifications for this workspace go to this Telegram chat (null = the global chat). */
    telegramChatId: string | null;
    /** ... and this Slack channel in Socket Mode (null = the global channel). */
    slackChannel: string | null;
    /** Business-hours override (null = the global time zone / schedule). */
    timezone: string | null;
    schedule: ScheduleSettings | null;
    createdAt: string;
    version: number;
}
export interface WorkspaceInput {
    name?: unknown;
    slug?: unknown;
    upstreamUrl?: unknown;
    requireKey?: unknown;
    telegramChatId?: unknown;
    slackChannel?: unknown;
    timezone?: unknown;
    schedule?: unknown;
}
export interface WorkspaceStore {
    load(): Promise<void>;
    start(): void;
    stop(): void;
    /** Re-reads every workspace from SQLite now. */
    refresh(): Promise<void>;
    list(): Workspace[];
    get(id: number | null | undefined): Workspace | undefined;
    bySlug(slug: string): Workspace | undefined;
    /** Workspace whose API key this is (constant-time hash lookup), or undefined. */
    byKey(rawKey: string): Workspace | undefined;
    defaultWorkspace(): Workspace;
    /** Rule lookup within a workspace (default = rules.json, same precedence rules everywhere). */
    lookupEntry(workspaceId: number, method: string, endpoint: string): {
        key: string;
        rule: Rule;
    } | undefined;
    rules(workspaceId: number): Rules;
    saveRules(workspaceId: number, rules: Rules): Promise<void>;
    create(input: WorkspaceInput, parseUpstream: (v: string) => {
        ok: true;
        url: string;
    } | {
        ok: false;
        message: string;
    }): Promise<{
        workspace: Workspace;
        apiKey: string;
    }>;
    update(id: number, input: WorkspaceInput, parseUpstream: (v: string) => {
        ok: true;
        url: string;
    } | {
        ok: false;
        message: string;
    }): Promise<Workspace>;
    rotateKey(id: number): Promise<{
        workspace: Workspace;
        apiKey: string;
    }>;
    remove(id: number): Promise<void>;
    setMode(id: number, mode: EmergencyMode, reason: string | null, changedBy: string): Promise<Workspace>;
    /**
     * Whether the license covers this workspace: the default one always, the others in creation
     * order up to maxWorkspaces (so a downgrade disables the newest clients, never the oldest).
     */
    isEntitled(id: number, maxWorkspaces: number): boolean;
    /** Fires when a workspace's emergency mode changes (also when another process changed it). */
    onModeChange(listener: (ws: Workspace, previous: EmergencyMode) => void): void;
}
/** Validation errors from create / update (turned into 400s by the routes). */
export declare class WorkspaceInputError extends Error {
    constructor(message: string);
}
export declare function isValidWorkspaceSlug(slug: string): boolean;
/** "Acme Outfitters (EU)" -> "acme-outfitters-eu" */
export declare function slugify(name: string): string;
/** Budget / duplicate-ledger and rate-limit scope: the default workspace keeps its v1.x keys. */
export declare function scopedRuleKey(workspaceId: number, ruleKey: string): string;
/** Splits "/api/w/<slug>/rest?q" into the slug and "/api/rest?q". Null when the path has no workspace prefix. */
export declare function splitWorkspacePath(url: string): {
    slug: string;
    rest: string;
} | null;
/** Validates a schedule override from the API. null clears it (use the global schedule). */
export declare function validateScheduleInput(raw: unknown): {
    ok: true;
    value: ScheduleSettings | null;
} | {
    ok: false;
    message: string;
};
export declare function createWorkspaceStore(db: Db, rulesStore: RulesStore, refreshMs: number): WorkspaceStore;
export interface WorkspaceSelectors {
    /** From /api/w/<slug>/... */
    pathSlug: string | null;
    /** From the x-mont-workspace header (or an MCP proxy option). */
    headerSlug: string | null;
    /** A raw mws_ key from Authorization: Bearer / x-agent-key, if one was sent. */
    key: string | null;
}
export type WorkspaceResolution = {
    ok: true;
    workspace: Workspace;
    authenticatedByKey: boolean;
} | {
    ok: false;
    status: number;
    error: string;
    message: string;
    reason: string;
};
export declare function resolveWorkspace(store: WorkspaceStore, sel: WorkspaceSelectors): WorkspaceResolution;
