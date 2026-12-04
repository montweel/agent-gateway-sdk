/**
 * The key used to count a client. IPv4 is used as is. IPv6 is reduced to its
 * /64 prefix, because one subscriber normally owns a whole /64 and can rotate
 * through billions of addresses inside it to dodge a per-address limit.
 */
export declare function bucketIp(ip: string): string;
export interface Limiters {
    /** `firstLimited` is true only on the first rejected request of a window (log once, not per request). */
    checkRateLimit(ip: string, limit: number, scope?: string): {
        limited: boolean;
        firstLimited: boolean;
        retryAfterSec: number;
    };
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
