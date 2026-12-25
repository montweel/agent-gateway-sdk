import type { AgentGateway, AgentGatewayOptions } from "./types";
import type { GatewayContext } from "./context";
import type { PinReader } from "./toolPins";
import type { Db } from "./db";
import type { LicenseService, LicenseStatus } from "./license";
import type { AuditLedger } from "./auditLedger";
import type { ApprovalService } from "./approvals";
import type { Notifier } from "./notify";
import type { Alerts } from "./alerts";
import type { Guards } from "./guards";
import type { SharedLimiters } from "./rateLimit";
import type { FollowerConfig } from "./config";
export type { AgentGateway, AgentGatewayOptions, AuthUser, GatewayConfig, GatewaySettings, McpSecurityConfig, PolicyCondition, PolicyMode, PolicyOperator, PolicyTier, RedactionConfig, RedactionDetectors, RedactionPattern, Rule, RuleMode, Rules, UserRole, } from "./types";
export { evaluateRule, validatePolicies } from "./policy";
export { signWebhookBody } from "./notify";
export { readPersistedListenPort } from "./settingsStore";
export { createRedactor } from "./redactor";
export type { Redactor } from "./redactor";
export { POLICY_PRESETS, applyPreset } from "./presets";
export type { McpGuard, GuardResult, WaitResult, ToolCallRequest, ExecuteOverride } from "./toolGuard";
export { verifyLicenseKey, signLicenseV2, featuresFor } from "./license";
export type { LicenseStatus, LicenseTier, LicenseFeatures } from "./license";
export { computeRowHash, GENESIS_HASH } from "./auditLedger";
export type { VerifyReport } from "./auditLedger";
export type { Workspace } from "./workspaces";
export type { SimulationReport } from "./simulator";
export { inspectResponseBody, inspectMcpResult } from "./responseGuard";
export { scanDescriptor } from "./toolScanner";
export type { Finding } from "./toolScanner";
export { canonicalJson } from "./toolPins";
export { createWireScanner } from "./wireRedactor";
export type { WireFinding, WireScan, WireScanner } from "./wireRedactor";
/**
 * A cluster worker's stand-ins for everything that must exist once per installation. They ask the
 * primary process over IPC (../cluster/worker.ts); the rest of the gateway does not know the difference.
 */
export interface WorkerServices {
    db: Db;
    shared: SharedLimiters;
    license: LicenseService;
    ledger: AuditLedger;
    notifier: Notifier;
    alerts: Alerts;
    approvals: ApprovalService;
    guards: Pick<Guards, "open">;
    readPin: PinReader;
    config: FollowerConfig;
    /** Shared, so that a replay sent by the primary is recognised by whichever worker receives it. */
    replaySecret: string;
}
/** Internal: how the cluster changes the gateway it builds. createAgentGateway() uses none of it. */
export interface GatewayParts {
    /** Primary: sees every statement (to tell the workers what changed). */
    wrapDb?: (db: Db) => Db;
    /** Runs once the license is known, before anything starts. Throwing makes `ready` reject. */
    checkLicense?: (status: LicenseStatus) => void;
    worker?: WorkerServices;
}
export declare function createAgentGateway(options?: AgentGatewayOptions): AgentGateway;
export declare function buildGateway(options: AgentGatewayOptions, parts?: GatewayParts): {
    gateway: AgentGateway;
    ctx: GatewayContext;
};
