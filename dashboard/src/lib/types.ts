export type Mode = 'ALLOW' | 'REQUIRE_APPROVAL' | 'BLOCK' | 'SHADOW_BLOCK' | 'SHADOW_APPROVAL'
export type LogStatus =
  | 'ALLOWED'
  | 'BLOCKED'
  | 'QUEUED'
  | 'APPROVED'
  | 'REJECTED'
  | 'RATE_LIMITED'
  | 'RESPONSE_BLOCKED'
  | 'RESPONSE_SCRUBBED'
  /** Monitor mode (dry run): forwarded, although a rule would have blocked / held it. */
  | 'WOULD_BLOCK'
  | 'WOULD_REQUIRE_APPROVAL'
  /** Redaction dry run: sensitive data was found and went through unchanged. */
  | 'WOULD_REDACT'
  /** Not a request: an MCP tool definition was pinned, changed, flagged, quarantined or approved. */
  | 'TOOL_EVENT'
/** In-flight redaction: what was found and where. The values themselves are never recorded. */
export interface RedactionRecord {
  direction: 'inbound' | 'outbound'
  action: 'redacted' | 'blocked' | 'would_redact' | 'would_block'
  findings: { detector: string; path: string; count: number }[]
  /** Why the payload could not be scanned. */
  problem?: string
}
/** 'monitor' = dry run: rules are evaluated and logged, but requests are forwarded. */
export type PolicyMode = 'enforce' | 'monitor'
export type ApprovalStatus = 'PENDING' | 'EXECUTING' | 'APPROVED' | 'REJECTED' | 'FAILED' | 'EXPIRED'
export type Decision = 'APPROVE' | 'REJECT' | 'RETRY'
export type Tab = 'rules' | 'approvals' | 'logs' | 'analytics' | 'tools' | 'team' | 'setup' | 'settings'
export type UserRole = 'admin' | 'viewer'

export interface AuthUser {
  id: number
  username: string
  role: UserRole
  mustChangePassword: boolean
  sso?: boolean
}

export interface AuthStatusResponse {
  needsSetup: boolean
  /** True when the owner must be created with the setup key from the server console. */
  requiresSetupToken?: boolean
  setupTokenRequired?: boolean
  authenticated: boolean
  user?: AuthUser
  ssoActive?: boolean
}

export type PolicyOperator = '>' | '<' | '>=' | '<=' | '===' | '!==' | 'contains' | 'in' | 'regex' | 'exists'

export interface PolicyCondition {
  field: string
  op: PolicyOperator
  value?: unknown
  flags?: string
}

export interface PolicyTier {
  name?: string
  when: PolicyCondition[]
  mode: Mode
}

export interface Rule {
  mode: Mode
  description: string
  /** Max requests per minute per IP for this rule; null/undefined = global limit. */
  rateLimit?: number | null
  /** Payload tiers, first match wins; otherwise `mode` applies. */
  policies?: PolicyTier[]
  budget?: BudgetSpec
  dedupe?: DedupeSpec
  /** Unset = follow the gateway-wide mode. */
  policyMode?: PolicyMode
}

export interface BudgetSpec {
  field: string
  max: number
  windowMinutes: number
  per: 'global' | 'caller'
  onExceed: 'REQUIRE_APPROVAL' | 'BLOCK'
}

export interface DedupeSpec {
  fields: string[]
  windowMinutes: number
  onDuplicate: 'BLOCK' | 'REQUIRE_APPROVAL'
}

export type EmergencyMode = 'normal' | 'approval_only' | 'lockdown'
export interface EmergencyState {
  mode: EmergencyMode
  reason: string | null
  changedBy: string | null
  changedAt: string | null
}

export interface BudgetUsage {
  ruleKey: string
  workspaceId?: number
  workspaceSlug?: string
  field: string
  max: number
  windowMinutes: number
  per: 'global' | 'caller'
  onExceed: string
  spent: number
  remaining: number
}

/** GET /audit/digest: last 24h in one template sentence (computed locally, no LLM). */
export interface AuditDigest {
  windowHours: number
  since: string
  generatedAt: string
  workspaceId: number | null
  totalRequests: number
  blocked: number
  rateLimited: number
  rejected: number
  riskyCalls: number
  moneyPrevented: number
  riskyCallsWithAmount: number
  pendingApprovals: number
  summary: string
}

export interface ProtectionSummary {
  windowHours: number
  since: string
  counts: Record<LogStatus, number>
  /** WOULD_* rows about a response; the requests have rows of their own. */
  monitoredResponses?: number
  moneyProtected: number
  moneyExecuted: number
  pending: number
  emergency: EmergencyState
  globalEmergency?: EmergencyState
  shadow?: { wouldBlock: number; wouldHold: number }
  /** Amount of the requests forwarded only because of monitor mode. */
  moneyMonitored?: number
  policyMode?: { mode: PolicyMode; source: 'option' | 'env' | 'config' | 'default'; monitoredRules: number; enforcedRules: number }
  budgets: BudgetUsage[]
  topBlocked: { method: string; path: string; count: number }[]
  topCallers: { caller: string; blocked: number }[]
}
export type Rules = Record<string, Rule>

export interface LogRow {
  id: number
  timestamp: string
  method: string
  path: string
  status: LogStatus
  user_agent: string | null
  agent_key?: string | null
  action_id?: number | null
  caller_ip?: string | null
  detail?: string | null
  amount?: number | null
  workspace_id?: number | null
  workspace_slug?: string | null
  shadow?: 'BLOCK' | 'APPROVAL' | null
  /** 'monitor' when decided in monitor mode (dry run); null = enforced. */
  policy_mode?: PolicyMode | null
  /** MCP: SHA-256 of the tool definition that was active. */
  tool_schema_hash?: string | null
  redaction?: RedactionRecord | null
  original_payload?: string | null
  modified_payload?: string | null
  row_hash?: string | null
  sealed?: boolean
  has_snapshot?: boolean
  /** The human the agent acted for (x-forwarded-user on the agent's request; asserted by the agent). */
  end_user?: string | null
  /** True when the trusted identity proxy vouched for end_user (SSO shared secret); false = agent-claimed. */
  end_user_verified?: boolean
  /** Admin who approved a held action (APPROVED rows). */
  approved_by?: string | null
  has_response?: boolean
}

/** GET /logs/:id — everything stored about one audit row (already redacted server-side). */
export interface LogDetail extends Omit<LogRow, 'has_snapshot' | 'has_response'> {
  prev_hash: string | null
  row_hash: string | null
  sealed: boolean
  /** The response is still in flight (the row is sealed once it lands). */
  response_pending: boolean
  /** Outcome of the held request this row belongs to; null = never held for approval. */
  approval: {
    status: 'PENDING' | 'EXECUTING' | 'APPROVED' | 'REJECTED' | 'FAILED' | 'EXPIRED' | 'UNKNOWN'
    by: string | null
    revokedBy: string | null
  } | null
  request: {
    body: unknown
    query: unknown
    headers: Record<string, string> | null
    truncated?: boolean
    bodyUnknown?: boolean
  } | null
  response: {
    status: number
    contentType: string | null
    bytes: number
    body: unknown
    truncated?: boolean
    note?: string
  } | string | null
}

export interface HourlyBucket {
  hour: string
  ALLOWED: number
  BLOCKED: number
  QUEUED: number
  RATE_LIMITED: number
  APPROVED: number
  REJECTED: number
  RESPONSE_BLOCKED?: number
  RESPONSE_SCRUBBED?: number
  WOULD_BLOCK?: number
  WOULD_REQUIRE_APPROVAL?: number
  WOULD_REDACT?: number
  total: number
}

export interface EndpointStat {
  method: string
  path: string
  total: number
  allowed: number
  intervened: number
}

export interface AgentStat {
  agent: string
  total: number
  allowed: number
  intervened: number
}

export type LicenseTier = 'COMMUNITY' | 'PRO' | 'AGENCY'

export interface LicenseFeatures {
  multiWorkspace: boolean
  /** Basic phone approvals (Telegram / Slack Approve & Reject): every tier, Community included. */
  interactiveApprovals: boolean
  /** Zero-tunnel approval channels at once: Community 1 (Telegram OR Slack), paid 2. */
  maxPhoneApprovalChannels?: number
  rollbackWebhooks: boolean
  /** Edit & Approve: Pro, Agency and the trial. */
  payloadPatching: boolean
  auditVerification: boolean
  /** Agency only. */
  allClientsOverview?: boolean
  /** Agency only. */
  perClientRouting?: boolean
}

export interface LicenseStatus {
  valid: boolean
  /** The key or trial ran out. False when a key was refused for another reason (see `reason`). */
  expired: boolean
  isTrial: boolean
  tier: LicenseTier
  org?: string
  email?: string
  issuedAt?: string
  expiresAt?: string
  daysRemaining?: number
  source: 'OPTION' | 'ENV' | 'DB' | 'TRIAL' | 'TRIAL_EXPIRED'
  reason?: string
  renewalUrl: string
  maxWorkspaces?: number
  features?: LicenseFeatures
  keyVersion?: 1 | 2
}

/** Body of a paid-feature call the current license does not cover (HTTP 402 Payment Required). */
export interface ProRequiredResponse {
  proRequired: true
  /** Set when only an Agency key unlocks the feature. */
  agencyRequired?: boolean
  feature?: string
  message: string
  upgradeUrl: string
}

export function isProRequired(data: unknown): data is ProRequiredResponse {
  return typeof data === 'object' && data !== null && (data as { proRequired?: unknown }).proRequired === true
}

export interface AnalyticsResponse {
  /** WOULD_* rows about a response; the requests have rows of their own. */
  monitoredResponses?: number
  /** Set when the 7-day window was requested without Pro; the data is the 24h window. */
  proRequired?: boolean
  statusTotals: { status: LogStatus; count: number }[]
  hourly: HourlyBucket[]
  topEndpoints?: EndpointStat[]
  topAgents?: AgentStat[]
}

export interface Approval {
  id: number
  timestamp: string
  method: string
  path: string
  headers: string | null
  body: string | null
  status: ApprovalStatus
  response_preview: string | null
  decided_by?: string | null
  expires_at?: number | null
  agent_key?: string | null
  query_json?: string | null
  caller_ip?: string | null
  caller_ua?: string | null
  agent_key_id?: number | null
  agent_key_prefix?: string | null
  agent_reason?: string | null
  matched_policy?: string | null
  revoked_at?: string | null
  revoked_by?: string | null
  rollback_status?: string | null
  /** "mcp" for held MCP tool calls, "http" (or null) for HTTP requests. */
  kind?: string | null
  workspace_id?: number | null
  workspace_slug?: string | null
  workspace_name?: string | null
  /** Redacted JSON of the approver's edit (Edit & Approve). */
  modified_body?: string | null
  modified_query?: string | null
}

export interface RevokeResponse {
  success: boolean
  id: number
  revokedAt: string
  revokedBy: string
  blocked: BlockedCaller[]
  autoRejected: number[]
  rollbackStatus: string
}

export interface BlockedCaller {
  id: number
  kind: 'agent_key' | 'ip'
  value: string
  label: string | null
  reason: string | null
  source_action_id: number | null
  created_by: string
  created_at: string
}

export interface GatewaySettings {
  listenPort: number | null
  publicBaseUrl: string
  notifications: {
    slack: {
      enabled: boolean
      mode: 'webhook' | 'socket'
      webhookUrl: string
      botToken: string
      appToken: string
      channelId: string
      approverIds: string
    }
    telegram: { enabled: boolean; mode: 'polling' | 'links'; botToken: string; chatId: string; approverIds: string }
    webhook: { enabled: boolean; url: string; secret: string }
  }
  rollback: { url: string; secret: string }
  privacy: { redactEmails: boolean; redactPhones: boolean }
  timezone: string
  schedule: { enabled: boolean; days: number[]; start: string; end: string }
  alerts: { enabled: boolean; burstThreshold: number; burstWindowMinutes: number; digestHour: number | null }
  responseGuard: ResponseGuardSettings
}

export interface ResponseGuardSettings {
  enabled: boolean
  maxArrayItems: number
  onLargeArray: 'block' | 'truncate'
  onSecret: 'scrub' | 'block'
}

export type BridgeState = 'disabled' | 'connecting' | 'connected' | 'standby' | 'error'
export interface BridgeStatus {
  state: BridgeState
  detail: string | null
  lastEventAt: string | null
}

export interface SetupResponse {
  gateway: { targetUrl: string; rateLimitPerMinute: number; gatewayPort: number }
  settings: GatewaySettings
  callbackPathPrefix: string
  bridges?: { telegram: BridgeStatus; slack: BridgeStatus }
  emergency?: EmergencyState
  withinBusinessHours?: boolean
  /** What the phone-approval section may offer on this plan (older gateways omit it). */
  phoneApprovals?: { tier: LicenseTier; maxChannels: number; editAndApprove: boolean }
  warnings?: string[]
}

export interface PolicyPreset {
  id: string
  name: string
  summary: string
  highlights: string[]
  rules: Rules
}

export interface ApplyPresetResponse {
  success: boolean
  preset: string
  mode: 'merge' | 'replace'
  added: string[]
  replaced: string[]
  rules: Rules
}

export interface NotifyResult {
  channel: 'slack' | 'telegram' | 'webhook'
  ok: boolean
  status?: number
  error?: string
}

export interface GatewayConfig {
  targetUrl: string
  rateLimitPerMinute: number
  requireAgentApiKey?: boolean
  ssoTrustProxyHeader?: boolean
  /** Only sent to administrators. */
  ssoSharedSecret?: string
  ssoSharedSecretConfigured?: boolean
  ssoUserHeader?: string
  ssoRoleHeader?: string
  /** Compliance audit trail (config.json "audit"). */
  audit?: AuditConfig
  redaction?: RedactionSettings
}

/** In-flight redaction (config.json "redaction"), the part the dashboard edits. */
export interface RedactionSettings {
  enabled: boolean
  /** outbound = agent to API (requests), inbound = API to agent (responses). */
  directions: { outbound: boolean; inbound: boolean }
  action: 'redact' | 'block' | 'monitor'
}

export interface AuditConfig {
  /** Store the redacted upstream response with each ALLOWED / APPROVED row. */
  capturePayloads: boolean
  /** Extra whole-key names to redact, on top of the built-in secret list. */
  redactKeys: string[]
  activeTemplate?: ComplianceTemplateId
  complianceFrameworks?: string[]
}

export type ComplianceTemplateId = 'fintech' | 'retail' | 'travel' | 'custom'

export interface ComplianceTemplate {
  id: ComplianceTemplateId
  name: string
  summary: string
  frameworks: string[]
  redactKeys: string[]
  rules: Record<string, { mode: string; description: string }>
}

/** GET /compliance/templates */
export interface ComplianceTemplatesResponse {
  templates: ComplianceTemplate[]
  knownFrameworks: string[]
  activeTemplate: ComplianceTemplateId | null
  complianceFrameworks: string[]
}

/** POST /compliance/apply-template */
export interface ApplyTemplateResponse {
  success: boolean
  template: ComplianceTemplateId
  addedRedactKeys: string[]
  rules: { added: string[]; skipped: Array<{ key: string; reason: string }>; workspace: string } | null
  config: { audit: AuditConfig }
}

export interface TeamUser {
  id: number
  username: string
  role: UserRole
  mustChangePassword: boolean
  createdAt: string
}

export interface DecideResponse {
  success: boolean
  id: number
  status: ApprovalStatus
  decided_by?: string
  replayStatus?: number
  response_preview?: string
  warning?: string
  edited?: boolean
  changes?: string[]
}

export interface AgentKey {
  id: number
  name: string
  keyPrefix: string
  createdAt: string
  lastUsedAt: string | null
}

// =====================================================================
// v2.0: workspaces, audit ledger, policy time-machine
// =====================================================================
export interface Workspace {
  id: number
  name: string
  slug: string
  isDefault: boolean
  apiKeyPrefix: string | null
  hasApiKey: boolean
  requireKey: boolean
  upstreamUrl: string | null
  mode: EmergencyMode
  modeReason: string | null
  modeChangedBy: string | null
  modeChangedAt: string | null
  telegramChatId: string | null
  slackChannel: string | null
  timezone: string | null
  schedule: { enabled: boolean; days: number[]; start: string; end: string } | null
  createdAt: string
  entitled: boolean
  effectiveMode: EmergencyMode
}

export interface WorkspacesResponse {
  workspaces: Workspace[]
  license: {
    tier: LicenseTier
    maxWorkspaces: number
    multiWorkspace: boolean
    /** Agency only (absent from older gateways). */
    allClientsOverview?: boolean
    /** Agency only (absent from older gateways). */
    perClientRouting?: boolean
  }
}

export interface WorkspaceOverviewRow {
  workspace: Workspace
  counts: Record<LogStatus, number>
  moneyProtected: number
  moneyExecuted: number
  pending: number
  shadow: { wouldBlock: number; wouldHold: number }
  budgets: BudgetUsage[]
}

export interface WorkspaceOverview {
  windowHours: number
  globalEmergency: EmergencyState
  totals: { moneyProtected: number; moneyExecuted: number; pending: number; blocked: number; allowed: number }
  workspaces: WorkspaceOverviewRow[]
}

export interface LedgerVerifyReport {
  ok: boolean
  checked: number
  unsealed: number
  firstId: number | null
  lastId: number | null
  headHash: string
  checkpoint: { id: number; hash: string } | null
  storedHead: { id: number; hash: string } | null
  brokenAt: number | null
  reason: string | null
  verifiedAt: string
}

// =====================================================================
// v2.3: MCP tool pinning (GET /tools, /tools/diff)
// =====================================================================
export interface ToolFinding {
  rule: string
  severity: 'high' | 'low'
  path: string
  excerpt: string
}

export interface McpTool {
  serverId: string
  toolName: string
  /** toolName with hidden characters made visible: show this one. */
  displayName: string
  status: 'approved' | 'quarantined' | 'flagged'
  reason: string | null
  pinnedHash: string
  pendingHash: string | null
  observedHash: string
  approvedBy: string | null
  firstSeenAt: string
  updatedAt: string
  findings: ToolFinding[]
}

export interface McpToolsResponse {
  policy: {
    rugPull: { trustOnFirstUse: boolean; onChange: 'quarantine' | 'alert' | 'approve' }
    toolPoisoning: { action: 'quarantine' | 'sanitize' | 'monitor' }
  }
  effectiveMode: PolicyMode
  tools: McpTool[]
}

export interface ToolDiffEntry {
  path: string
  kind: 'added' | 'removed' | 'changed'
  before: string | null
  after: string | null
}

export interface McpToolDiff extends McpTool {
  changes: ToolDiffEntry[]
  definition: ToolDiffEntry[]
}

export type SimOutcome = 'ALLOW' | 'BLOCK' | 'REQUIRE_APPROVAL' | 'RATE_LIMITED'

export interface SimulationReport {
  workspaceId: number | null
  evaluated: number
  unevaluable: number
  skippedNoSnapshot: number
  historical: Record<SimOutcome, number>
  simulated: Record<SimOutcome, number>
  changed: number
  transitions: { from: SimOutcome; to: SimOutcome; count: number }[]
  wouldBlock: number
  wouldHold: number
  wouldRateLimit: number
  wouldAllow: number
  shadow: { wouldBlock: number; wouldHold: number }
  moneyNewlyBlocked: number
  rows: {
    logId: number
    timestamp: string
    method: string
    path: string
    historical: SimOutcome
    simulated: SimOutcome
    reason: string
    shadow: 'BLOCK' | 'APPROVAL' | null
    amount: number | null
    caller: string
  }[]
  from: string | null
  to: string | null
  usedCandidateRules: boolean
}