import type { AgentGatewayOptions, GatewayConfig, McpSecurityConfig } from "./types";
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
export declare function createConfigStore(configPath: string, options: AgentGatewayOptions): ConfigStore;
