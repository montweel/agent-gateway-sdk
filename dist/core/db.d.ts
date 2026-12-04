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
export declare function createDatabase(dbPath: string): Db;
