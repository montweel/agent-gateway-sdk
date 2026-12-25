/**
 * The key used to count a client. IPv4 is used as is. IPv6 is reduced to its
 * /64 prefix, because one subscriber normally owns a whole /64 and can rotate
 * through billions of addresses inside it to dodge a per-address limit.
 */
export declare function bucketIp(ip: string): string;
export interface RateVerdict {
    limited: boolean;
    /** True only on the first rejected request of a window (log once, not per request). */
    firstLimited: boolean;
    retryAfterSec: number;
}
/**
 * The counters agent traffic needs. In a cluster worker they live in the primary process, so every
 * worker counts against the same limits, and the answers are promises.
 */
export interface SharedLimiters {
    checkRateLimit(ip: string, limit: number, scope?: string): RateVerdict | Promise<RateVerdict>;
    checkLoginLockout(key: string, max?: number): {
        locked: boolean;
        retryAfterSec: number;
    } | Promise<{
        locked: boolean;
        retryAfterSec: number;
    }>;
    recordLoginFailure(key: string): void;
}
export interface Limiters extends SharedLimiters {
    checkRateLimit(ip: string, limit: number, scope?: string): RateVerdict;
    /** `max` defaults to LOGIN_MAX_FAILURES. */
    checkLoginLockout(key: string, max?: number): {
        locked: boolean;
        retryAfterSec: number;
    };
    recordLoginFailure(key: string): void;
    clearLoginFailures(key: string): void;
    /** Drops expired entries. Call on a timer. */
    sweep(now?: number): void;
}
export declare function createLimiters(): Limiters;
