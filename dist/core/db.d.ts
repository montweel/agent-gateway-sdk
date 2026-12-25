export interface Db {
    run(sql: string, params?: unknown[]): Promise<{
        lastID: number;
        changes: number;
    }>;
    all<T>(sql: string, params?: unknown[]): Promise<T[]>;
    get<T>(sql: string, params?: unknown[]): Promise<T | undefined>;
    close(): Promise<void>;
    /** Creates / migrates every table. Resolves when the database is ready. */
    init(): Promise<void>;
}
export declare const isBusy: (err: unknown) => boolean;
/**
 * Repeats `attempt` while the database is busy, for `totalMs` at most. A busy statement was not
 * applied, so repeating it is safe. The pauses are short and random, so that several processes
 * do not collide again and again.
 */
export declare function retryBusy<T>(attempt: () => Promise<T>, totalMs: number): Promise<T>;
export declare function createDatabase(dbPath: string): Db;
