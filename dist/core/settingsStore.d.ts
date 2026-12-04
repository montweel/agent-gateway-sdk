import type { Db } from "./db";
import type { GatewaySettings, PrivacySettings } from "./types";
export declare function defaultSettings(): GatewaySettings;
export declare function isValidTimeZone(tz: unknown): tz is string;
export declare const HHMM: RegExp;
/** Fills in anything missing or mistyped so a hand-edited or older row never crashes a reader. */
export declare function coerceSettings(raw: unknown): GatewaySettings;
export interface SettingsStore {
    /** Reads (and creates, on first boot) the settings and the approval signing secret. Call after db.init(). */
    load(): Promise<void>;
    /** Synchronous cached copy (deep clone). Throws if load() has not completed. */
    get(): GatewaySettings;
    /** Persists the full settings object, then updates the cache. */
    save(next: GatewaySettings): Promise<GatewaySettings>;
    /** HMAC key for one-click approval links. 32 random bytes, hex. */
    approvalSigningSecret(): string;
    /** Hot-path read of the privacy toggles (no cloning). Defaults to masking everything before load(). */
    privacy(): PrivacySettings;
    /** Hot-path read-only view of the cached settings (no cloning). Do not mutate. */
    peek(): Readonly<GatewaySettings>;
    /** Called after every save (used to restart the Telegram / Slack workers with new credentials). */
    onChange(listener: () => void): void;
}
export declare function createSettingsStore(db: Db): SettingsStore;
/**
 * Reads the persisted listen port without starting the gateway (the CLI needs the port
 * before it can create the gateway). Returns null when the database or the row does not exist.
 */
export declare function readPersistedListenPort(dbPath: string): Promise<number | null>;
