import type { GatewayConfig, RuleMode } from "./types";
export declare const RULE_MODES: RuleMode[];
export declare const WORKSPACE_HEADER = "x-mont-workspace";
export declare const WORKSPACE_KEY_PREFIX = "mws_";
/** Path-prefix routing: /api/w/<slug>/... is the same request as /api/... in workspace <slug>. */
export declare const WORKSPACE_PATH_PREFIX = "/api/w/";
export declare const DEFAULT_WORKSPACE_ID = 1;
export declare const DEFAULT_WORKSPACE_SLUG = "default";
/** Largest request snapshot (redacted JSON) kept in the audit log for the policy time-machine. */
export declare const MAX_SNAPSHOT_CHARS: number;
export declare const REPLAY_HEADER = "x-gateway-internal-replay";
export declare const SSO_SECRET_HEADER = "x-gateway-sso-secret";
export declare const HOPS_HEADER = "x-gateway-hops";
export declare const AGENT_KEY_HEADER = "x-agent-key";
export declare const AGENT_KEY_PREFIX = "agk_";
export declare const SETUP_TOKEN_HEADER = "x-setup-token";
export declare const RATE_WINDOW_MS = 60000;
export declare const LOGIN_WINDOW_MS: number;
export declare const LOGIN_MAX_FAILURES = 10;
export declare const SESSION_TTL_MS: number;
export declare const UPSTREAM_TIMEOUT_MS = 30000;
export declare const MAX_UPSTREAM_BYTES: number;
export declare const MAX_HOPS = 3;
export declare const PENDING_TTL_MS: number;
export declare const OTP_TTL_MS: number;
export declare const SESSION_TOUCH_INTERVAL_MS: number;
export declare const MAX_LOG_ROWS = 10000;
export declare const MAX_CONCURRENT_SCRYPT = 4;
export declare const MAX_RULE_PATH_LENGTH = 256;
export declare const LOGIN_MAX_FAILURES_PER_USER = 5;
export declare const JSON_BODY_LIMIT = "1mb";
export declare const MAX_TRACKED_IPS = 100000;
export declare const MAX_PENDING_ACTIONS = 1000;
export declare const MAX_PENDING_BODY_BYTES: number;
export declare const MAX_PENDING_DISPLAY_CHARS: number;
export declare const MAX_DECIDED_PENDING_ROWS = 5000;
export declare const MAX_LOG_PATH_LENGTH = 2048;
export declare const MAX_LOG_UA_LENGTH = 256;
export declare const DB_OPERATION_TIMEOUT_MS = 4000;
export declare const AGENT_REASON_HEADER = "x-agent-reason";
/** Preferred header for the agent's justification of a held action (shown above Approve / Reject). */
export declare const JUSTIFICATION_HEADER = "x-mont-justification";
export declare const MAX_AGENT_REASON_LENGTH = 1000;
export declare const APPROVAL_CALLBACK_PREFIX = "/_mont/approvals";
export declare const NOTIFY_TIMEOUT_MS = 5000;
export declare const ROLLBACK_TIMEOUT_MS = 10000;
export declare const MAX_NOTIFY_PAYLOAD_CHARS = 2500;
/** Agent's justification in a chat notification (Telegram caps a message at 4096 chars). */
export declare const MAX_NOTIFY_JUSTIFICATION_CHARS = 600;
export declare const CALLBACK_MAX_FAILURES = 20;
export declare const DEFAULT_CONFIG: GatewayConfig;
export declare const MAX_END_USER_LENGTH = 256;
/** Largest response body kept per audit row; bigger bodies are cut and marked truncated. */
export declare const MAX_RESPONSE_CAPTURE_BYTES: number;
/**
 * How long the ledger waits for an in-flight request's response before sealing its row without
 * one. Longer than the upstream timeout, so a proxied response always lands in time.
 */
export declare const RESPONSE_CAPTURE_GRACE_MS: number;
export declare const NO_BODY_METHODS: string[];
export declare const USERNAME_REGEX: RegExp;
export declare const SSO_USERNAME_REGEX: RegExp;
export declare const HEADER_NAME_REGEX: RegExp;
export declare const BASE62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
export declare const SENSITIVE_KEYS: string[];
export declare const REDACTED = "[REDACTED]";
export declare const SENSITIVE_QUERY_KEYS: string[];
export declare const RULE_METHODS: string[];
export declare const MCP_RULE_METHOD = "MCP";
export declare const MCP_TOOL_PATH_PREFIX = "/api/mcp/tools/";
export declare const OTP_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
export declare const HOP_BY_HOP: Set<string>;
export declare const NEVER_FORWARD: Set<string>;
export declare const UNSAVED_HEADERS: Set<string>;
