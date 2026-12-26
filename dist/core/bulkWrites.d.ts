/**
 * Many audit writes as one SQL statement.
 *
 * Every forwarded request writes twice: its audit row before it is forwarded, and its response after.
 * As statements of their own, each is prepared, bound, sent to a thread, answered and finalized, and
 * nearly all of that happens on the main thread. Under load that was most of what the audit writer's
 * process did. Here all writes of one kind that are waiting go to SQLite as one JSON parameter: one
 * prepared statement, one trip, for any number of rows.
 *
 *   INSERT INTO agent_logs (a, b) VALUES (?, ?)    -> INSERT ... SELECT ... FROM json_each(?) RETURNING id
 *   RECORD_RESPONSE_SQL                            -> UPDATE ... FROM json_each(?) RETURNING id
 *
 * Every caller still gets its own lastID and changes. What JSON cannot carry exactly as a bound parameter
 * would (binary data, NUL, half a surrogate pair, infinite numbers) is written one by one as before.
 */
/** Attaches a response to its audit row, unless the row is sealed already. Parameters: response, id. */
export declare const RECORD_RESPONSE_SQL = "UPDATE agent_logs SET response_payload = ?, response_pending = NULL WHERE id = ? AND row_hash IS NULL";
export interface Result {
    lastID: number;
    changes: number;
}
interface Write {
    sql: string;
    params?: unknown[];
}
export interface Bulk<W extends Write> {
    sql: string;
    /** Its only parameter. */
    json: string;
    writes: W[];
    /** What each write gets back, in order, from the rows the statement returned. */
    results(rows: {
        id: number;
    }[]): Result[];
}
/** Sorts a group of writes into bulk statements (audit rows first: requests wait for them) and the rest. */
export declare function bulkOf<W extends Write>(group: W[]): {
    bulks: Bulk<W>[];
    rest: W[];
};
export {};
