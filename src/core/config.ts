import fs from "fs";
import type { AgentGatewayOptions, AuditConfig, GatewayConfig, McpSecurityConfig, RedactionConfig, RedactionDetectors, RedactionPattern } from "./types";
import { DEFAULT_CONFIG, HEADER_NAME_REGEX } from "./constants";
import { randomHex } from "./crypto";
import { createFileCache } from "./fileCache";
import { writeJsonAtomic } from "./utils";
import { isPolicyMode } from "./policyMode";
import { MAX_REGEX_LENGTH, NESTED_QUANTIFIER } from "./policy";
import { MAX_ALLOWLIST_PATTERNS, MAX_CUSTOM_PATTERNS, cleanPatternName } from "./wireRedactor";
import { COMPLIANCE_TEMPLATE_IDS, cleanFrameworks } from "./complianceTemplates";

interface RawConfigFile extends Partial<GatewayConfig> {
  adminToken?: unknown;
  viewerToken?: unknown;
  [key: string]: unknown;
}

interface ParsedConfig {
  raw: RawConfigFile;
  parseError: boolean;
  /** Same object until the file changes, so scanners built from it can be cached by identity. */
  redaction: RedactionConfig;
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
  /** "workers" as written in config.json (see cluster/workers.ts), or undefined. */
  workersSetting(): unknown;
  /** Look at the file again on the next load() (it only matters for a cluster worker's store). */
  invalidate(): void;
}

/** A cluster worker's store: it never writes config.json. The primary does, and says when it changed. */
export interface FollowerConfig {
  recheckMs: number;
  /** The primary's key, in case config.json could not be written. */
  replayEncryptionKey: string;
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

/** Why a regular expression from config.json cannot be used, or null. */
function regexProblem(value: unknown): string | null {
  if (typeof value !== "string" || value.length === 0 || value.length > MAX_REGEX_LENGTH) return `must be a regular expression of 1-${MAX_REGEX_LENGTH} characters`;
  if (NESTED_QUANTIFIER.test(value)) return "has nested quantifiers like (a+)+, which can hang the gateway";
  try {
    new RegExp(value);
    return null;
  } catch {
    return "is not a valid regular expression";
  }
}

/**
 * config.json "redaction" over `base`. A missing key keeps the base value. An invalid one is listed in
 * `problems` and replaced by the choice that protects more: on rather than off, "redact" for an unknown
 * action. An unusable pattern is left out while everything else keeps working.
 */
export function parseRedaction(value: unknown, base: RedactionConfig = DEFAULT_CONFIG.redaction): { config: RedactionConfig; problems: string[] } {
  const config: RedactionConfig = {
    enabled: base.enabled,
    directions: { ...base.directions },
    action: base.action,
    detectors: { ...base.detectors },
    customPatterns: base.customPatterns.map((p) => ({ ...p })),
    allowlistPatterns: [...base.allowlistPatterns],
    exemptHeaders: [...base.exemptHeaders],
  };
  const problems: string[] = [];
  if (value === undefined) return { config, problems };
  if (!plainObject(value)) {
    problems.push("redaction must be an object, so redaction is on with its default settings");
    config.enabled = true;
    return { config, problems };
  }
  const unknownKeys = (o: Record<string, unknown>, name: string, known: string[]): void => {
    for (const k of Object.keys(o)) if (!known.includes(k)) problems.push(`${name}.${k} is not a known setting`);
  };
  const flag = (v: unknown, name: string, fallback: boolean): boolean => {
    if (v === undefined || typeof v === "boolean") return v ?? fallback;
    problems.push(`${name} must be true or false (using true)`);
    return true;
  };
  const list = (v: unknown, name: string, max: number): unknown[] | null => {
    if (v === undefined) return null;
    if (!Array.isArray(v)) {
      problems.push(`${name} must be a list`);
      return null;
    }
    if (v.length > max) problems.push(`${name} can have at most ${max} entries`);
    return v.slice(0, max);
  };
  unknownKeys(value, "redaction", Object.keys(DEFAULT_CONFIG.redaction));
  config.enabled = flag(value.enabled, "redaction.enabled", config.enabled);

  if (plainObject(value.directions)) {
    unknownKeys(value.directions, "redaction.directions", ["outbound", "inbound"]);
    config.directions.outbound = flag(value.directions.outbound, "redaction.directions.outbound", config.directions.outbound);
    config.directions.inbound = flag(value.directions.inbound, "redaction.directions.inbound", config.directions.inbound);
  } else if (value.directions !== undefined) {
    problems.push("redaction.directions must be an object (using both directions)");
    config.directions = { outbound: true, inbound: true };
  }

  if (value.action === "redact" || value.action === "block" || value.action === "monitor") config.action = value.action;
  else if (value.action !== undefined) {
    problems.push("redaction.action must be one of redact, block, monitor (using redact)");
    config.action = "redact";
  }

  if (plainObject(value.detectors)) {
    const known = Object.keys(DEFAULT_CONFIG.redaction.detectors) as Array<keyof RedactionDetectors>;
    unknownKeys(value.detectors, "redaction.detectors", known);
    for (const d of known) config.detectors[d] = flag(value.detectors[d], `redaction.detectors.${d}`, config.detectors[d]);
  } else if (value.detectors !== undefined) problems.push("redaction.detectors must be an object");

  const custom = list(value.customPatterns, "redaction.customPatterns", MAX_CUSTOM_PATTERNS);
  if (custom) {
    config.customPatterns = [];
    custom.forEach((p, i) => {
      const where = `redaction.customPatterns[${i}]`;
      if (!plainObject(p)) return void problems.push(`${where} must be an object like { name, regex, replacement }`);
      const bad = regexProblem(p.regex);
      if (bad) return void problems.push(`${where}.regex ${bad}; this pattern is NOT active`);
      unknownKeys(p, where, ["name", "regex", "replacement"]);
      let name = typeof p.name === "string" ? cleanPatternName(p.name) : "";
      if (!name || name !== (p.name as string).trim()) {
        problems.push(`${where}.name must be 1-64 letters, digits, "_" or "-"`);
        name = name || `CUSTOM_${i + 1}`;
      }
      const pattern: RedactionPattern = { name, regex: p.regex as string };
      if (typeof p.replacement === "string" && p.replacement.length <= 256) pattern.replacement = p.replacement;
      else if (p.replacement !== undefined) problems.push(`${where}.replacement must be text of at most 256 characters (using the default placeholder)`);
      config.customPatterns.push(pattern);
    });
  }
  const allow = list(value.allowlistPatterns, "redaction.allowlistPatterns", MAX_ALLOWLIST_PATTERNS);
  if (allow) {
    config.allowlistPatterns = [];
    allow.forEach((p, i) => {
      const bad = regexProblem(p);
      if (bad) problems.push(`redaction.allowlistPatterns[${i}] ${bad}; it is not used`);
      else config.allowlistPatterns.push(p as string);
    });
  }
  const exempt = list(value.exemptHeaders, "redaction.exemptHeaders", 100);
  if (exempt) {
    config.exemptHeaders = [];
    exempt.forEach((h, i) => {
      const name = typeof h === "string" ? h.trim().toLowerCase() : "";
      if (HEADER_NAME_REGEX.test(name)) config.exemptHeaders.push(name);
      else problems.push(`redaction.exemptHeaders[${i}] must be a header name; it is not used`);
    });
  }
  return { config, problems };
}

/** The parser's message without the excerpt of the file it may quote: config.json can hold secrets. */
const jsonProblem = (err: unknown): string => (err instanceof Error ? err.message : String(err)).replace(/,\s*(?:\.\.\.)?"[\s\S]*is not valid JSON$/, "");

const newSecret = (): string => randomHex(32);
const validSecret = (v: unknown): v is string => typeof v === "string" && v.length >= 32;

export function createConfigStore(configPath: string, options: AgentGatewayOptions, follower?: FollowerConfig): ConfigStore {
  // Redaction must not switch itself off because somebody left a comma in config.json: while the file
  // cannot be read, the last good settings stay in force (at startup: on, with the defaults).
  let lastRedaction: RedactionConfig | undefined;
  const redactionFallback = (): RedactionConfig => {
    console.error(`config.json could not be read. In-flight redaction ${lastRedaction ? "keeps its last settings" : "is ON with its default settings"} until it can.`);
    return (lastRedaction ??= { ...DEFAULT_CONFIG.redaction, enabled: true });
  };

  /** Loud on purpose: every setting in the file, security settings included, is out of force until it is fixed. */
  function reportBroken(problem: string): void {
    if (follower) return; // the primary reports it once for the whole cluster
    console.error(
      [
        "",
        "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!",
        "  CONFIG ERROR: config.json is not valid JSON",
        `  File:    ${configPath}`,
        `  Problem: ${problem}`,
        "  None of its settings are in force until this is fixed. Defaults",
        "  apply instead: agent keys are NOT required, SSO trust is off, and the",
        "  static admin tokens, upstream target, rate limit and mode in this file",
        "  are ignored. Access rules (rules.json) are not affected.",
        "  Fix the syntax (often a missing or extra comma); it is re-read at once.",
        "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!",
        "",
      ].join("\n")
    );
  }

  const cache = createFileCache<ParsedConfig>(configPath, (text) => {
    if (text === null) return { raw: {}, parseError: false, redaction: lastRedaction || fs.existsSync(configPath) ? redactionFallback() : DEFAULT_CONFIG.redaction };
    try {
      const parsed: unknown = JSON.parse(text);
      if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
        reportBroken("the file must contain one JSON object, like { ... }");
        return { raw: {}, parseError: true, redaction: redactionFallback() };
      }
      const mode = (parsed as { mode?: unknown }).mode;
      if (mode !== undefined && !isPolicyMode(mode)) {
        console.error('config.json "mode" must be "enforce" or "monitor"; it is ignored.');
      }
      for (const p of parseMcpSecurity((parsed as { mcpSecurity?: unknown }).mcpSecurity).problems) {
        console.error(`config.json: ${p}; it is ignored.`);
      }
      const redaction = parseRedaction((parsed as { redaction?: unknown }).redaction);
      for (const p of redaction.problems) console.error(`[agent-gateway] CONFIG ERROR in config.json: ${p}.`);
      lastRedaction = redaction.config;
      return { raw: parsed as RawConfigFile, parseError: false, redaction: redaction.config };
    } catch (err) {
      reportBroken(jsonProblem(err));
      return { raw: {}, parseError: true, redaction: redactionFallback() };
    }
  }, follower?.recheckMs);

  // Used only if the generated secret cannot be written to disk.
  let memorySecret: string | undefined;

  function persist(merged: RawConfigFile): void {
    // `merged` starts from what could be read: writing it over a broken file would erase its settings.
    if (cache.get().parseError) throw new Error(`${configPath} is not valid JSON, so it was not changed. Fix the file first.`);
    writeJsonAtomic(configPath, merged);
    cache.invalidate();
  }

  function load(): GatewayConfig {
    const { raw, parseError, redaction } = cache.get();
    const trust = Boolean(raw.ssoTrustProxyHeader);

    let secret = validSecret(raw.ssoSharedSecret) ? raw.ssoSharedSecret : "";
    if (trust && !secret) {
      // SSO trust was switched on without a secret (or the file was edited by
      // hand): create one now so the headers are never trusted unauthenticated.
      secret = memorySecret ?? newSecret();
      if (!parseError && !follower) {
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
      redaction,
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
    if (JSON.stringify(config.redaction) !== JSON.stringify(parseRedaction(raw.redaction).config)) merged.redaction = config.redaction;
    if (secret) merged.ssoSharedSecret = secret;
    persist(merged);
    memorySecret = undefined;
  }

  let memoryReplayKey: string | undefined;
  const validKey = (v: unknown): v is string => typeof v === "string" && /^[0-9a-f]{64}$/i.test(v);

  function replayEncryptionKey(): string {
    const { raw, parseError } = cache.get();
    if (validKey(raw.replayEncryptionKey)) return raw.replayEncryptionKey;
    if (follower) return follower.replayEncryptionKey;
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

  return {
    load,
    save,
    rotateSsoSharedSecret,
    replayEncryptionKey,
    resolveStaticTokens,
    workersSetting: () => cache.get().raw.workers,
    invalidate: () => cache.invalidate(),
  };
}
