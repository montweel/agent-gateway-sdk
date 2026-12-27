import crypto from "crypto";
import type { Db } from "./db";
export declare const MONT_LICENSE_PORTAL_URL: string;
export type LicenseTier = "COMMUNITY" | "PRO" | "AGENCY";
export declare const LICENSE_TIERS: LicenseTier[];
/**
 * What a tier unlocks. COMMUNITY keeps local approvals, payload rules, budgets, redaction, CSV export
 * and basic phone approvals (binary Approve / Reject over one zero-tunnel Telegram or Slack connection).
 *
 * Phone approvals are two separate capabilities:
 *   interactiveApprovals  Basic Phone Approvals: every tier (Community, Trial, Pro, Agency)
 *   payloadPatching       Edit & Approve: Pro, Agency and an active Trial only
 */
export interface LicenseFeatures {
    /** More than one workspace (client store) on this installation. */
    multiWorkspace: boolean;
    /**
     * Basic Phone Approvals (every tier): zero-tunnel Telegram long-polling / Slack Socket Mode alerts with
     * binary Approve & Reject buttons, plus bot commands. Community is limited by maxPhoneApprovalChannels.
     */
    interactiveApprovals: boolean;
    /**
     * Zero-tunnel approval connections that may run at once (Telegram polling bot/chat, Slack Socket Mode).
     * Community: 1 (Telegram OR Slack, on its single workspace). Paid: both.
     */
    maxPhoneApprovalChannels: number;
    /** Compensating rollback webhook on Revoke. */
    rollbackWebhooks: boolean;
    /** Edit & Approve (Pro / Agency / Trial): change the body / query of a held request before it runs. */
    payloadPatching: boolean;
    /** GET /audit/verify: prove the hash-chained audit ledger was not modified. */
    auditVerification: boolean;
    /** Agency only: the "All Clients" overview across every workspace (GET /workspaces/overview). */
    allClientsOverview: boolean;
    /** Agency only: isolated per-client Telegram chat / Slack channel routing for workspace approvals. */
    perClientRouting: boolean;
}
export declare const COMMUNITY_MAX_WORKSPACES = 1;
export declare const PRO_DEFAULT_MAX_WORKSPACES = 3;
export declare const AGENCY_DEFAULT_MAX_WORKSPACES = 25;
export declare const MAX_LICENSED_WORKSPACES = 10000;
/** Zero-tunnel phone-approval connections: Community gets one (Telegram polling OR Slack Socket Mode). */
export declare const COMMUNITY_MAX_PHONE_APPROVAL_CHANNELS = 1;
export declare const PAID_MAX_PHONE_APPROVAL_CHANNELS = 2;
/** Shown wherever Edit & Approve is refused (API 403, chat callbacks). */
export declare const EDIT_APPROVE_REQUIRES_PRO_MESSAGE = "Edit & Approve requires a Mont Pro license (or the built-in 7-day instant trial). On Community you can still Approve or Reject the request as is.";
export declare function featuresFor(tier: LicenseTier, maxWorkspaces: number): LicenseFeatures;
export interface LicenseStatus {
    valid: boolean;
    /** The key or trial ran out. False for a key refused for another reason (see `reason`). */
    expired: boolean;
    isTrial: boolean;
    tier: LicenseTier;
    org?: string;
    email?: string;
    issuedAt?: string;
    expiresAt?: string;
    daysRemaining?: number;
    source: "OPTION" | "ENV" | "DB" | "TRIAL" | "TRIAL_EXPIRED";
    reason?: string;
    renewalUrl: string;
    /** Workspaces this installation may serve (default workspace included). */
    maxWorkspaces: number;
    features: LicenseFeatures;
    /** 1 = MONT-..., 2 = MONT-V2.... Absent for the trial / Community. */
    keyVersion?: 1 | 2;
}
export interface LicensePayload {
    org: string;
    email: string;
    tier: "PRO" | "AGENCY";
    /** Free 90-day trial key (signed as `trial: true` or `tier: "TRIAL"`): one per machine, see statusFromKey. */
    trial: boolean;
    iat: number;
    exp: number;
    maxWorkspaces: number;
    version: 1 | 2;
}
export type VerifyResult = {
    ok: true;
    payload: LicensePayload;
} | {
    ok: false;
    reason: string;
};
/** Checks format, signature and payload shape. Does NOT check expiry. */
export declare function verifyLicenseKey(licenseKey: string): VerifyResult;
export interface LicenseV2Input {
    tier: "PRO" | "AGENCY";
    orgName: string;
    maxWorkspaces: number;
    /** ms since epoch */
    expiresAt: number;
    /** ms since epoch; default now */
    iat?: number;
    email?: string;
}
/**
 * Signs a v2 license (used by scripts/keygen.ts and the test suite). Needs the Ed25519 private
 * key (PKCS#8 DER, base64url, or a KeyObject): the gateway itself only ever holds the public key.
 */
export declare function signLicenseV2(input: LicenseV2Input, privateKey: crypto.KeyObject | string): string;
export interface LicenseService {
    resolveLicenseStatus(): Promise<LicenseStatus>;
    /** True for PRO and AGENCY (trial included). */
    isPro(): Promise<boolean>;
    /**
     * Hot-path view: the last resolved status (refreshed in the background and after every key
     * change). Before the first resolution it is COMMUNITY, so nothing paid is ever granted early.
     */
    current(): LicenseStatus;
    /** Re-resolves now and updates current(). */
    refresh(): Promise<LicenseStatus>;
    /** Background refresh (other processes may activate a key; keys expire). */
    start(intervalMs?: number): void;
    stop(): void;
    /**
     * Checks signature, expiry and trial eligibility, then stores the key. A refused key changes
     * nothing: whatever license was active before stays active.
     */
    saveLicenseKey(licenseKey: string): Promise<SaveKeyResult>;
    removeLicenseKey(): Promise<void>;
    /** Startup: restore trial start + license key from mont-state.json / ~/.montweel/anchor.json into logs.db. */
    restoreState(): Promise<void>;
    /** Dev/test helper: restart the trial now, or backdate it so it ended yesterday. */
    simulateTrial(expired: boolean): Promise<void>;
}
export type SaveKeyResult = {
    ok: true;
    status: LicenseStatus;
} | {
    ok: false;
    reason: string;
};
export interface LicenseServiceOptions {
    /** mont-state.json location (default: next to logs.db is chosen by the caller). */
    licenseFile: string;
    /** Machine anchor location (default: ~/.montweel/anchor.json). */
    anchorFile?: string;
    /** Key supplied by the host application; checked before MONT_LICENSE_KEY. */
    licenseKey?: string;
}
export declare function createLicenseService(db: Db, options: LicenseServiceOptions): LicenseService;
