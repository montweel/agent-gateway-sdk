import type { Request } from "express";
import type { Db } from "./db";
export interface AgentKeyInfo {
    id: number;
    name: string;
}
export interface AgentKeyStore {
    /** Pulls a raw key out of `x-agent-key` or `Authorization: Bearer agk_...`. */
    extract(req: Request): string | undefined;
    /** Returns the key's identity if it exists, else null. */
    verify(raw: string): Promise<AgentKeyInfo | null>;
    list(): Promise<Array<{
        id: number;
        name: string;
        keyPrefix: string;
        createdAt: string;
        lastUsedAt: string | null;
    }>>;
    /** Creates a key. The raw value is returned once and only its SHA-256 is stored. */
    create(name: string): Promise<{
        id: number;
        name: string;
        key: string;
        keyPrefix: string;
        createdAt: string;
    }>;
    remove(id: number): Promise<boolean>;
    /** Forget verified keys (another process created or revoked one). */
    invalidate(): void;
}
export declare function createAgentKeyStore(db: Db): AgentKeyStore;
