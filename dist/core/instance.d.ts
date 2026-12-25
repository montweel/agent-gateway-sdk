import type { Db } from "./db";
/** "<hostname>:<pid>:<nonce>" for this process. */
export declare function newInstanceId(): string;
/**
 * True unless we can prove the owning process is gone. Owners on another host (a shared
 * database file over a network share) are assumed alive: we cannot check them.
 */
export declare function ownerAlive(owner: string | null): boolean;
/**
 * Held MCP calls whose owning process has died can never be executed: expire (PENDING) or
 * fail (EXECUTING) them. Calls held by other live processes sharing this database are left alone.
 * `dead`: only the calls of that owner, which the caller knows is gone (a cluster worker).
 */
export declare function reapOrphanedMcp(db: Db, selfId: string, dead?: string): Promise<number>;
