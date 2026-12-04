import type { Db } from "./db";
export interface UserCountCache {
    /** Number of users. Cached in memory; call invalidate() after creating or deleting users. */
    get(): Promise<number>;
    invalidate(): void;
}
export declare function createUserCountCache(db: Db): UserCountCache;
