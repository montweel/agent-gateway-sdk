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
export const RECORD_RESPONSE_SQL = "UPDATE agent_logs SET response_payload = ?, response_pending = NULL WHERE id = ? AND row_hash IS NULL";

const BULK_RESPONSE_SQL = `
  UPDATE agent_logs SET response_payload = json_extract(b.value, '$[0]'), response_pending = NULL
  FROM json_each(?) b
  WHERE agent_logs.id = json_extract(b.value, '$[1]') AND agent_logs.row_hash IS NULL
  RETURNING id`;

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
  results(rows: { id: number }[]): Result[];
}

interface Form {
  sql: string;
  params: number;
  insert: boolean;
}

/** Bulk forms by statement text. Anything that is not built from fixed text in the code stays out. */
const forms = new Map<string, Form | null>();

function formOf(sql: string): Form | null {
  let form = forms.get(sql);
  if (form === undefined) {
    form = null;
    if (sql === RECORD_RESPONSE_SQL) form = { sql: BULK_RESPONSE_SQL, params: 2, insert: false };
    else {
      const m = /^\s*INSERT INTO agent_logs \(([\w\s,]+)\)\s+VALUES \(\s*\?((?:\s*,\s*\?)*)\s*\)\s*$/.exec(sql);
      const columns = m ? m[1].split(",").map((c) => c.trim()) : [];
      // With an id of its own, lastID would no longer follow from the order.
      if (m && columns.length === m[2].split(",").length && !columns.includes("id")) {
        const values = columns.map((_, i) => `json_extract(value, '$[${i}]')`).join(", ");
        // Ids are given in the order of the rows.
        form = { sql: `INSERT INTO agent_logs (${columns.join(", ")}) SELECT ${values} FROM json_each(?) ORDER BY key RETURNING id`, params: columns.length, insert: true };
      }
    }
    if (forms.size < 1_000) forms.set(sql, form);
  }
  return form;
}

const plain = (v: unknown): boolean => v === null || typeof v === "string" || (typeof v === "number" && Number.isFinite(v));

/** \u0000 or half of a surrogate pair, as JSON.stringify writes them. (Also matches "\\u0000", which only costs speed.) */
const INEXACT = /\\u(?:0000|d[89a-f])/;

function insertResults(rows: { id: number }[], count: number): Result[] {
  if (rows.length !== count) throw new Error(`${count} audit rows were written, ${rows.length} reported.`);
  // SQLite does not promise an order for RETURNING.
  return rows.map((r) => r.id).sort((a, b) => a - b).map((lastID) => ({ lastID, changes: 1 }));
}

/** Sorts a group of writes into bulk statements (audit rows first: requests wait for them) and the rest. */
export function bulkOf<W extends Write>(group: W[]): { bulks: Bulk<W>[]; rest: W[] } {
  const rest: W[] = [];
  const kinds = new Map<Form, W[]>();
  for (const w of group) {
    const form = formOf(w.sql);
    if (!form || w.params?.length !== form.params || !w.params.every(plain) || (!form.insert && typeof w.params[1] !== "number")) {
      rest.push(w);
      continue;
    }
    const same = kinds.get(form);
    if (same) same.push(w);
    else kinds.set(form, [w]);
  }
  const bulks: Bulk<W>[] = [];
  for (const [form, writes] of kinds) {
    const ids = form.insert ? null : writes.map((w) => w.params![1] as number);
    const json = JSON.stringify(writes.map((w) => w.params));
    // Two responses for one row: only one by one is it clear which one stays.
    if (INEXACT.test(json) || (ids && new Set(ids).size !== ids.length)) {
      rest.push(...writes);
      continue;
    }
    const bulk: Bulk<W> = {
      sql: form.sql,
      json,
      writes,
      results: (rows) => {
        if (!ids) return insertResults(rows, writes.length);
        const changed = new Set(rows.map((r) => r.id));
        return ids.map((id) => ({ lastID: 0, changes: changed.has(id) ? 1 : 0 }));
      },
    };
    if (form.insert) bulks.unshift(bulk);
    else bulks.push(bulk);
  }
  return { bulks, rest };
}
