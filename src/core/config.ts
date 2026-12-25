import type { AgentGatewayOptions, AuditConfig, GatewayConfig, McpSecurityConfig } from "./types";
import { DEFAULT_CONFIG, HEADER_NAME_REGEX } from "./constants";
import { randomHex } from "./crypto";
import { createFileCache } from "./fileCache";
import { writeJsonAtomic } from "./utils";
import { isPolicyMode } from "./policyMode";
import { COMPLIANCE_TEMPLATE_IDS, cleanFrameworks } from "./complianceTemplates";

interface RawConfigFile extends Partial<GatewayConfig> {
  adminToken?: unknown;
  viewerToken?: unknown;
  [key: string]: unknown;
}

interface ParsedConfig {
  raw: RawConfigFile;
  parseError: boolean;
}

export interface ConfigStore {
  /** Cached; re-read only when config.json changes on disk. Returns a fresh copy. */
  load(): GatewayConfig;
  /** Writes the gateway settings while preserving extra keys (adminToken/viewerToken). */
  save(config: GatewayConfig): void;
  /** A new random SSO shared secret, saved immediately. */
  rotateSsoSharedSecret(): string;
  /**
   * 32-byte hex key (AES-256-GCM) that encrypts queued requests until they are
   * decided. Created on first use and kept in config.json. It is not part of
   * GatewayConfig, so it can never be returned by GET /config.
   */
  replayEncryptionKey(): string;
  resolveStaticTokens(): {
    adminToken: string | undefined;
    viewerToken: string | undefined;
    configCorrupted: boolean;
  };
}

function cleanHeaderName(value: unknown, fallback: string): string {
  if (typeof value !== "string") return fallback;
  const v = value.trim().toLowerCase();
  return HEADER_NAME_REGEX.test(v) ? v : fallback;
}

const MAX_REDACT_KEYS = 200;

/** A redact key as typed (trimmed). Keys that are empty, too long or not a string are dropped. */
export function cleanRedactKeys(value: unknown): string[] | null {
  if (!Array.isArray(value)) return null;
  const out: string[] = [];
  for (const k of value) {
    if (typeof k !== "string") continue;
    const t = k.trim();
    if (t && t.length <= 128 && !out.includes(t)) out.push(t);
    if (out.length >= MAX_REDACT_KEYS) break;
  }
  return out;
}

function parseAuditConfig(value: unknown): AuditConfig {
  const d = DEFAULT_CONFIG.audit;
  const raw = typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Record<string, unknown>) : {};
  const out: AuditConfig = {
    capturePayloads: typeof raw.capturePayloads === "boolean" ? raw.capturePayloads : d.capturePayloads,
    redactKeys: cleanRedactKeys(raw.redactKeys) ?? [...d.redactKeys],
  };
  if (typeof raw.activeTemplate === "string" && (COMPLIANCE_TEMPLATE_IDS as string[]).includes(raw.activeTemplate)) {
    out.activeTemplate = raw.activeTemplate as AuditConfig["activeTemplate"];
  }
  const frameworks = cleanFrameworks(raw.complianceFrameworks);
  if (frameworks) out.complianceFrameworks = frameworks;
  return out;
}

const plainObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

/**
 * config.json "mcpSecurity" over `base`. A missing key keeps the base value; an invalid or unknown one
 * is listed in `problems` and otherwise ignored.
 */
export function parseMcpSecurity(value: unknown, base: McpSecurityConfig = DEFAULT_CONFIG.mcpSecurity): { config: McpSecurityConfig; problems: string[] } {
  const config: McpSecurityConfig = { rugPull: { ...base.rugPull }, toolPoisoning: { ...base.toolPoisoning } };
  const problems: string[] = [];
  const section = (parent: unknown, name: string, keys: string[]): Record<string, unknown> => {
    if (parent === undefined) return {};
    if (!plainObject(parent)) {
      problems.push(`${name} must be an object`);
      return {};
    }
    for (const k of Object.keys(parent)) if (!keys.includes(k)) problems.push(`${name}.${k} is not a known setting`);
    return parent;
  };
  const choice = <T extends string>(v: unknown, name: string, allowed: readonly T[], fallback: T): T => {
    if (v === undefined) return fallback;
    if ((allowed as readonly unknown[]).includes(v)) return v as T;
    problems.push(`${name} must be one of ${allowed.join(", ")}`);
    return fallback;
  };
  const root = section(value, "mcpSecurity", ["rugPull", "toolPoisoning"]);
  const rug = section(root.rugPull, "mcpSecurity.rugPull", ["trustOnFirstUse", "onChange"]);
  const poison = section(root.toolPoisoning, "mcpSecurity.toolPoisoning", ["action"]);
  if (typeof rug.trustOnFirstUse === "boolean") config.rugPull.trustOnFirstUse = rug.trustOnFirstUse;
  else if (rug.trustOnFirstUse !== undefined) problems.push("mcpSecurity.rugPull.trustOnFirstUse must be true or false");
  config.rugPull.onChange = choice(rug.onChange, "mcpSecurity.rugPull.onChange", ["quarantine", "alert", "approve"] as const, config.rugPull.onChange);
  config.toolPoisoning.action = choice(poison.action, "mcpSecurity.toolPoisoning.action", ["quarantine", "sanitize", "monitor"] as const, config.toolPoisoning.action);
  return { config, problems };
}

const newSecret = (): string => randomHex(32);
const validSecret = (v: unknown): v is string => typeof v === "string" && v.length >= 32;

export function createConfigStore(configPath: string, options: AgentGatewayOptions): ConfigStore {
  const cache = createFileCache<ParsedConfig>(configPath, (text) => {
    if (text === null) return { raw: {}, parseError: false };
    try {
      const parsed: unknown = JSON.parse(text);
      if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
        return { raw: {}, parseError: true };
      }
      const mode = (parsed as { mode?: unknown }).mode;
      if (mode !== undefined && !isPolicyMode(mode)) {
        console.error('config.json "mode" must be "enforce" or "monitor"; it is ignored.');
      }
      for (const p of parseMcpSecurity((parsed as { mcpSecurity?: unknown }).mcpSecurity).problems) {
        console.error(`config.json: ${p}; it is ignored.`);
      }
      return { raw: parsed as RawConfigFile, parseError: false };
    } catch (err) {
      console.error("Could not parse config.json:", err);
      return { raw: {}, parseError: true };
    }
  });

  // Used only if the generated secret cannot be written to disk.
  let memorySecret: string | undefined;

  function persist(merged: RawConfigFile): void {
    writeJsonAtomic(configPath, merged);
    cache.invalidate();
  }

  function load(): GatewayConfig {
    const { raw, parseError } = cache.get();
    const trust = Boolean(raw.ssoTrustProxyHeader);

    let secret = validSecret(raw.ssoSharedSecret) ? raw.ssoSharedSecret : "";
    if (trust && !secret) {
      // SSO trust was switched on without a secret (or the file was edited by
      // hand): create one now so the headers are never trusted unauthenticated.
      secret = memorySecret ?? newSecret();
      if (!parseError) {
        try {
          persist({ ...raw, ssoSharedSecret: secret });
          memorySecret = undefined;
        } catch (err) {
          console.error("Could not save the generated SSO shared secret:", err);
          memorySecret = secret;
        }
      } else {
        memorySecret = secret;
      }
    }

    return {
      ...(isPolicyMode(raw.mode) ? { mode: raw.mode } : {}),
      targetUrl: typeof raw.targetUrl === "string" ? raw.targetUrl.trim().replace(/\/+$/, "") : "",
      rateLimitPerMinute:
        typeof raw.rateLimitPerMinute === "number" &&
        Number.isInteger(raw.rateLimitPerMinute) &&
        raw.rateLimitPerMinute > 0
          ? raw.rateLimitPerMinute
          : DEFAULT_CONFIG.rateLimitPerMinute,
      requireAgentApiKey: raw.requireAgentApiKey === true,
      ssoTrustProxyHeader: trust,
      ssoSharedSecret: secret,
      ssoUserHeader: cleanHeaderName(raw.ssoUserHeader, DEFAULT_CONFIG.ssoUserHeader),
      ssoRoleHeader: cleanHeaderName(raw.ssoRoleHeader, DEFAULT_CONFIG.ssoRoleHeader),
      audit: parseAuditConfig(raw.audit),
      mcpSecurity: parseMcpSecurity(raw.mcpSecurity).config,
    };
  }

  function save(config: GatewayConfig): void {
    const { raw } = cache.get();
    const secret = config.ssoTrustProxyHeader && !validSecret(config.ssoSharedSecret) ? newSecret() : config.ssoSharedSecret;
    const merged: RawConfigFile = {
      ...raw,
      targetUrl: config.targetUrl,
      rateLimitPerMinute: config.rateLimitPerMinute,
      requireAgentApiKey: config.requireAgentApiKey,
      ssoTrustProxyHeader: config.ssoTrustProxyHeader,
      ssoUserHeader: config.ssoUserHeader,
      ssoRoleHeader: config.ssoRoleHeader,
      audit: {
        capturePayloads: config.audit.capturePayloads,
        redactKeys: [...config.audit.redactKeys],
        ...(config.audit.activeTemplate ? { activeTemplate: config.audit.activeTemplate } : {}),
        ...(config.audit.complianceFrameworks ? { complianceFrameworks: [...config.audit.complianceFrameworks] } : {}),
      },
    };
    // Written only once it says something, so an existing config.json does not grow a new section.
    if (JSON.stringify(config.mcpSecurity) !== JSON.stringify(parseMcpSecurity(raw.mcpSecurity).config)) merged.mcpSecurity = config.mcpSecurity;
    if (secret) merged.ssoSharedSecret = secret;
    persist(merged);
    memorySecret = undefined;
  }

  let memoryReplayKey: string | undefined;
  const validKey = (v: unknown): v is string => typeof v === "string" && /^[0-9a-f]{64}$/i.test(v);

  function replayEncryptionKey(): string {
    const { raw, parseError } = cache.get();
    if (validKey(raw.replayEncryptionKey)) return raw.replayEncryptionKey;
    if (memoryReplayKey) return memoryReplayKey;

    const key = newSecret(); // 32 random bytes as hex
    if (parseError) {
      // Never overwrite a config file we could not read. Keep the key in memory
      // (queued requests will not survive a restart, which is the safe failure).
      memoryReplayKey = key;
      return key;
    }
    try {
      persist({ ...raw, replayEncryptionKey: key });
    } catch (err) {
      console.error("Could not save the replay encryption key:", err);
      memoryReplayKey = key;
    }
    return key;
  }

  function rotateSsoSharedSecret(): string {
    const { raw } = cache.get();
    const secret = newSecret();
    persist({ ...raw, ssoSharedSecret: secret });
    return secret;
  }

  function resolveStaticTokens() {
    const { raw, parseError } = cache.get();
    const cfgAdmin =
      typeof raw.adminToken === "string" && raw.adminToken.trim() !== "" ? raw.adminToken.trim() : undefined;
    const cfgViewer =
      typeof raw.viewerToken === "string" && raw.viewerToken.trim() !== "" ? raw.viewerToken.trim() : undefined;

    return {
      adminToken: options.adminToken ?? process.env.ADMIN_TOKEN ?? cfgAdmin,
      viewerToken: options.viewerToken ?? process.env.VIEWER_TOKEN ?? cfgViewer,
      configCorrupted: parseError,
    };
  }

  return { load, save, rotateSsoSharedSecret, replayEncryptionKey, resolveStaticTokens };
}
