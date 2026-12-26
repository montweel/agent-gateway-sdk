import type { AgentGatewayOptions, GatewayConfig, McpSecurityConfig, RedactionConfig } from "./types";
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
/** A redact key as typed (trimmed). Keys that are empty, too long or not a string are dropped. */
export declare function cleanRedactKeys(value: unknown): string[] | null;
/**
 * config.json "mcpSecurity" over `base`. A missing key keeps the base value; an invalid or unknown one
 * is listed in `problems` and otherwise ignored.
 */
export declare function parseMcpSecurity(value: unknown, base?: McpSecurityConfig): {
    config: McpSecurityConfig;
    problems: string[];
};
/**
 * config.json "redaction" over `base`. A missing key keeps the base value. An invalid one is listed in
 * `problems` and replaced by the choice that protects more: on rather than off, "redact" for an unknown
 * action. An unusable pattern is left out while everything else keeps working.
 */
export declare function parseRedaction(value: unknown, base?: RedactionConfig): {
    config: RedactionConfig;
    problems: string[];
};
export declare function createConfigStore(configPath: string, options: AgentGatewayOptions, follower?: FollowerConfig): ConfigStore;
