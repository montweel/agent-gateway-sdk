"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.cleanRedactKeys = cleanRedactKeys;
exports.parseMcpSecurity = parseMcpSecurity;
exports.createConfigStore = createConfigStore;
const constants_1 = require("./constants");
const crypto_1 = require("./crypto");
const fileCache_1 = require("./fileCache");
const utils_1 = require("./utils");
const policyMode_1 = require("./policyMode");
const complianceTemplates_1 = require("./complianceTemplates");
function cleanHeaderName(value, fallback) {
    if (typeof value !== "string")
        return fallback;
    const v = value.trim().toLowerCase();
    return constants_1.HEADER_NAME_REGEX.test(v) ? v : fallback;
}
const MAX_REDACT_KEYS = 200;
/** A redact key as typed (trimmed). Keys that are empty, too long or not a string are dropped. */
function cleanRedactKeys(value) {
    if (!Array.isArray(value))
        return null;
    const out = [];
    for (const k of value) {
        if (typeof k !== "string")
            continue;
        const t = k.trim();
        if (t && t.length <= 128 && !out.includes(t))
            out.push(t);
        if (out.length >= MAX_REDACT_KEYS)
            break;
    }
    return out;
}
function parseAuditConfig(value) {
    const d = constants_1.DEFAULT_CONFIG.audit;
    const raw = typeof value === "object" && value !== null && !Array.isArray(value) ? value : {};
    const out = {
        capturePayloads: typeof raw.capturePayloads === "boolean" ? raw.capturePayloads : d.capturePayloads,
        redactKeys: cleanRedactKeys(raw.redactKeys) ?? [...d.redactKeys],
    };
    if (typeof raw.activeTemplate === "string" && complianceTemplates_1.COMPLIANCE_TEMPLATE_IDS.includes(raw.activeTemplate)) {
        out.activeTemplate = raw.activeTemplate;
    }
    const frameworks = (0, complianceTemplates_1.cleanFrameworks)(raw.complianceFrameworks);
    if (frameworks)
        out.complianceFrameworks = frameworks;
    return out;
}
const plainObject = (v) => typeof v === "object" && v !== null && !Array.isArray(v);
/**
 * config.json "mcpSecurity" over `base`. A missing key keeps the base value; an invalid or unknown one
 * is listed in `problems` and otherwise ignored.
 */
function parseMcpSecurity(value, base = constants_1.DEFAULT_CONFIG.mcpSecurity) {
    const config = { rugPull: { ...base.rugPull }, toolPoisoning: { ...base.toolPoisoning } };
    const problems = [];
    const section = (parent, name, keys) => {
        if (parent === undefined)
            return {};
        if (!plainObject(parent)) {
            problems.push(`${name} must be an object`);
            return {};
        }
        for (const k of Object.keys(parent))
            if (!keys.includes(k))
                problems.push(`${name}.${k} is not a known setting`);
        return parent;
    };
    const choice = (v, name, allowed, fallback) => {
        if (v === undefined)
            return fallback;
        if (allowed.includes(v))
            return v;
        problems.push(`${name} must be one of ${allowed.join(", ")}`);
        return fallback;
    };
    const root = section(value, "mcpSecurity", ["rugPull", "toolPoisoning"]);
    const rug = section(root.rugPull, "mcpSecurity.rugPull", ["trustOnFirstUse", "onChange"]);
    const poison = section(root.toolPoisoning, "mcpSecurity.toolPoisoning", ["action"]);
    if (typeof rug.trustOnFirstUse === "boolean")
        config.rugPull.trustOnFirstUse = rug.trustOnFirstUse;
    else if (rug.trustOnFirstUse !== undefined)
        problems.push("mcpSecurity.rugPull.trustOnFirstUse must be true or false");
    config.rugPull.onChange = choice(rug.onChange, "mcpSecurity.rugPull.onChange", ["quarantine", "alert", "approve"], config.rugPull.onChange);
    config.toolPoisoning.action = choice(poison.action, "mcpSecurity.toolPoisoning.action", ["quarantine", "sanitize", "monitor"], config.toolPoisoning.action);
    return { config, problems };
}
const newSecret = () => (0, crypto_1.randomHex)(32);
const validSecret = (v) => typeof v === "string" && v.length >= 32;
function createConfigStore(configPath, options) {
    const cache = (0, fileCache_1.createFileCache)(configPath, (text) => {
        if (text === null)
            return { raw: {}, parseError: false };
        try {
            const parsed = JSON.parse(text);
            if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
                return { raw: {}, parseError: true };
            }
            const mode = parsed.mode;
            if (mode !== undefined && !(0, policyMode_1.isPolicyMode)(mode)) {
                console.error('config.json "mode" must be "enforce" or "monitor"; it is ignored.');
            }
            for (const p of parseMcpSecurity(parsed.mcpSecurity).problems) {
                console.error(`config.json: ${p}; it is ignored.`);
            }
            return { raw: parsed, parseError: false };
        }
        catch (err) {
            console.error("Could not parse config.json:", err);
            return { raw: {}, parseError: true };
        }
    });
    // Used only if the generated secret cannot be written to disk.
    let memorySecret;
    function persist(merged) {
        (0, utils_1.writeJsonAtomic)(configPath, merged);
        cache.invalidate();
    }
    function load() {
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
                }
                catch (err) {
                    console.error("Could not save the generated SSO shared secret:", err);
                    memorySecret = secret;
                }
            }
            else {
                memorySecret = secret;
            }
        }
        return {
            ...((0, policyMode_1.isPolicyMode)(raw.mode) ? { mode: raw.mode } : {}),
            targetUrl: typeof raw.targetUrl === "string" ? raw.targetUrl.trim().replace(/\/+$/, "") : "",
            rateLimitPerMinute: typeof raw.rateLimitPerMinute === "number" &&
                Number.isInteger(raw.rateLimitPerMinute) &&
                raw.rateLimitPerMinute > 0
                ? raw.rateLimitPerMinute
                : constants_1.DEFAULT_CONFIG.rateLimitPerMinute,
            requireAgentApiKey: raw.requireAgentApiKey === true,
            ssoTrustProxyHeader: trust,
            ssoSharedSecret: secret,
            ssoUserHeader: cleanHeaderName(raw.ssoUserHeader, constants_1.DEFAULT_CONFIG.ssoUserHeader),
            ssoRoleHeader: cleanHeaderName(raw.ssoRoleHeader, constants_1.DEFAULT_CONFIG.ssoRoleHeader),
            audit: parseAuditConfig(raw.audit),
            mcpSecurity: parseMcpSecurity(raw.mcpSecurity).config,
        };
    }
    function save(config) {
        const { raw } = cache.get();
        const secret = config.ssoTrustProxyHeader && !validSecret(config.ssoSharedSecret) ? newSecret() : config.ssoSharedSecret;
        const merged = {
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
        if (JSON.stringify(config.mcpSecurity) !== JSON.stringify(parseMcpSecurity(raw.mcpSecurity).config))
            merged.mcpSecurity = config.mcpSecurity;
        if (secret)
            merged.ssoSharedSecret = secret;
        persist(merged);
        memorySecret = undefined;
    }
    let memoryReplayKey;
    const validKey = (v) => typeof v === "string" && /^[0-9a-f]{64}$/i.test(v);
    function replayEncryptionKey() {
        const { raw, parseError } = cache.get();
        if (validKey(raw.replayEncryptionKey))
            return raw.replayEncryptionKey;
        if (memoryReplayKey)
            return memoryReplayKey;
        const key = newSecret(); // 32 random bytes as hex
        if (parseError) {
            // Never overwrite a config file we could not read. Keep the key in memory
            // (queued requests will not survive a restart, which is the safe failure).
            memoryReplayKey = key;
            return key;
        }
        try {
            persist({ ...raw, replayEncryptionKey: key });
        }
        catch (err) {
            console.error("Could not save the replay encryption key:", err);
            memoryReplayKey = key;
        }
        return key;
    }
    function rotateSsoSharedSecret() {
        const { raw } = cache.get();
        const secret = newSecret();
        persist({ ...raw, ssoSharedSecret: secret });
        return secret;
    }
    function resolveStaticTokens() {
        const { raw, parseError } = cache.get();
        const cfgAdmin = typeof raw.adminToken === "string" && raw.adminToken.trim() !== "" ? raw.adminToken.trim() : undefined;
        const cfgViewer = typeof raw.viewerToken === "string" && raw.viewerToken.trim() !== "" ? raw.viewerToken.trim() : undefined;
        return {
            adminToken: options.adminToken ?? process.env.ADMIN_TOKEN ?? cfgAdmin,
            viewerToken: options.viewerToken ?? process.env.VIEWER_TOKEN ?? cfgViewer,
            configCorrupted: parseError,
        };
    }
    return { load, save, rotateSsoSharedSecret, replayEncryptionKey, resolveStaticTokens };
}
