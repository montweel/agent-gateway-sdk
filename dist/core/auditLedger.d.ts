import type { Db } from "./db";
/**
 * Tamper-evident, hash-chained audit ledger over agent_logs.
 *
 *   row_hash = SHA-256( prev_hash || "\n" || canonical JSON of
 *                [id, timestamp, caller, route, decision, redacted_payload, amount, workspace_id,
 *                 action_id, user_agent, shadow, original_payload, modified_payload] )
 *
 *   caller           = agent_key | caller_ip
 *   route            = "<METHOD> <path>"
 *   decision         = status (ALLOWED, BLOCKED, QUEUED, APPROVED, ...)
 *   redacted_payload = detail + request_snapshot (both redacted before they were stored)
 *
 * Compliance attribution (v2.1): when a row has end_user, approved_by or response_payload, the
 * canonical array gets a 14th element [end_user, approved_by, response_payload]. Rows without
 * them hash exactly as before, so a ledger sealed by an older version still verifies. When the end
 * user was vouched for by the identity proxy (end_user_verified = 1), `true` is appended to that
 * element, so turning an agent-claimed user into a "verified" one breaks the chain.
 *
 * Monitor mode (v2.3): a row decided in monitor mode has policy_mode = "monitor" and the canonical
 * array gets one more element, ["policy_mode", "monitor"]. It is tagged and has two items, so it
 * cannot be confused with the attribution element (three or four). Enforced rows have policy_mode
 * NULL and hash exactly as in v2.2, so older ledgers still verify; setting or clearing the column
 * on a sealed row breaks the chain. (A pre-2.3 process does not know the column: do not let one
 * share the database once monitor mode is in use.)
 *
 * MCP tool pinning (v2.3): a row with tool_schema_hash gets one more tagged element,
 * ["tool_schema_hash", "<sha256>"]. Rows without it (HTTP, tools never listed, everything written
 * before v2.3) hash exactly as before. The same warning applies: every process sharing the database
 * must know the column, or it seals such rows with a hash that does not verify.
 *
 * In-flight redaction (v2.3): a row with findings gets ["redaction", "<the column's JSON>"], under the
 * same rules: rows without findings hash as before, and older processes must not share the database.
 *
 * Response capture: an ALLOWED row is written BEFORE the request is forwarded (fail-closed), so its
 * response arrives later. Such a row is written with response_pending = 1; the sealer stops at it
 * (rows are always sealed in id order) until the response lands or RESPONSE_CAPTURE_GRACE_MS
 * passes, after which it is sealed without one and a late response is dropped.
 *
 * prev_hash of the first row is 64 zeros (or the retention checkpoint, below). Editing any field
 * of any row changes its hash; deleting a row breaks the next row's prev_hash link; deleting rows
 * from the end is caught by the stored head; truncating old rows is only allowed through the
 * retention checkpoint, which records the hash of the last row removed.
 *
 * Any number of gateway processes sharing one SQLite file can seal concurrently. Sealing a batch is
 * one compare-and-swap UPDATE: it applies to all of its rows, and only while every one of them is
 * unsealed AND the hash the first links to is that of the row really before it (see SEAL_SQL). SQLite
 * runs an UPDATE under its write lock, so
 * a process working from an outdated view changes nothing and reads again. Rows are written unsealed
 * by the request path (no extra latency, no lock) and sealed within about a second. (Processes older
 * than v2.3 lack the second condition: do not let one share the database.)
 *
 * Limits (also in the README): an attacker with write access to the database file can rewrite the
 * whole chain AND the head. To make that detectable too, the head hash is included in the daily
 * digest sent to your phone / Slack: an off-box copy of the chain's state.
 */
export declare const GENESIS_HASH: string;
/** Retention deletes this many rows per write, then pauses: one big DELETE holds up every audit insert. */
export declare const PRUNE_BATCH = 250;
export interface LedgerRow {
    id: number;
    timestamp: string;
    method: string;
    path: string;
    status: string;
    user_agent: string | null;
    agent_key: string | null;
    action_id: number | null;
    caller_ip: string | null;
    detail: string | null;
    amount: number | null;
    workspace_id: number | null;
    shadow: string | null;
    request_snapshot: string | null;
    original_payload: string | null;
    modified_payload: string | null;
    end_user: string | null;
    end_user_verified: number | null;
    approved_by: string | null;
    response_payload: string | null;
    policy_mode: string | null;
    tool_schema_hash: string | null;
    redaction: string | null;
    /** Not hashed: 1 while the row waits for its response (see the header comment). */
    response_pending: number | null;
    prev_hash: string | null;
    row_hash: string | null;
}
type Attribution = "end_user" | "end_user_verified" | "approved_by" | "response_payload" | "policy_mode" | "tool_schema_hash" | "redaction";
type HashInput = Omit<LedgerRow, "prev_hash" | "row_hash" | "response_pending" | Attribution> & Partial<Pick<LedgerRow, Attribution>>;
export declare function computeRowHash(prevHash: string, r: HashInput): string;
export interface ChainPoint {
    id: number;
    hash: string;
}
export interface VerifyReport {
    ok: boolean;
    /** Rows whose hash and link were checked. */
    checked: number;
    /** Newest rows not sealed yet (written in the last moment); not a failure. */
    unsealed: number;
    firstId: number | null;
    lastId: number | null;
    /** Hash of the newest verified row: write it down / it is in the daily digest. */
    headHash: string;
    checkpoint: ChainPoint | null;
    storedHead: ChainPoint | null;
    /** First row where verification failed. */
    brokenAt: number | null;
    reason: string | null;
    verifiedAt: string;
}
export interface AuditLedger {
    /** Seal soon (debounced). Called after every audit insert. */
    kick(): void;
    /** Seals every unsealed row now. Resolves with how many rows were sealed. */
    sealPending(): Promise<number>;
    verify(): Promise<VerifyReport>;
    /**
     * Deletes all but the newest `keep` rows, oldest first and in small batches, recording a checkpoint
     * first. Only sealed rows are removed. A call while one is running joins it; stop() ends it early.
     */
    prune(keep: number): Promise<number>;
    head(): Promise<ChainPoint | null>;
    start(intervalMs?: number): void;
    stop(): void;
}
export declare function createAuditLedger(db: Db): AuditLedger;
export {};
