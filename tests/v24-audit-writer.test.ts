/**
 * v2.4 audit writer: many audit rows go to SQLite as one statement. Nothing about the result may differ
 * from writing them one by one: values, ids, errors, what is refused and what the hash chain says.
 *
 * Run with: npm test
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { after, describe, test } from "node:test";
import { onCleanup, runCleanups, sqliteAll, tempDir, waitFor } from "./helpers";
import { createAuditLedger } from "../src/core/auditLedger";
import { RECORD_RESPONSE_SQL, bulkOf } from "../src/core/bulkWrites";
import type { GatewayContext } from "../src/core/context";
import { createDatabase, isBusy } from "../src/core/db";
import type { Db } from "../src/core/db";
import { createAudit } from "../src/core/pendingQueue";

after(runCleanups);

const INSERT = "INSERT INTO agent_logs (timestamp, method, path, status, detail, amount, workspace_id, response_pending) VALUES (?, ?, ?, ?, ?, ?, ?, ?)";
const row = (detail: unknown, o: { status?: string; amount?: unknown; pending?: 1 | null } = {}): unknown[] => [new Date().toISOString(), "POST", "/api/x", o.status ?? "ALLOWED", detail, o.amount ?? null, 1, o.pending ?? null];
const times = <T>(n: number, fn: (i: number) => T): T[] => Array.from({ length: n }, (_, i) => fn(i));

async function connections(count: number): Promise<{ dbs: Db[]; dbPath: string }> {
  const dir = tempDir();
  const dbPath = path.join(dir, "logs.db");
  const dbs = times(count, () => createDatabase(dbPath));
  for (const d of dbs) await d.init();
  onCleanup(async () => {
    for (const d of dbs) await d.close();
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  });
  return { dbs, dbPath };
}

describe("which writes go together", () => {
  test("the gateway's own audit row and response do", async () => {
    const writes: { sql: string; params?: unknown[] }[] = [];
    const db = { run: async (sql: string, params?: unknown[]) => (writes.push({ sql, params }), { lastID: 1, changes: 1 }) } as unknown as Db;
    const redactor = { text: (s: string) => s } as unknown as GatewayContext["redactor"];
    const audit = createAudit({ db, redactor, dbTimeoutMs: 1000, ledger: { kick: () => undefined } as unknown as GatewayContext["ledger"] });
    await audit.logStrict({ method: "POST", path: "/x", status: "ALLOWED", userAgent: "a", responsePending: true } as Parameters<typeof audit.logStrict>[0]);
    writes.push({ sql: RECORD_RESPONSE_SQL, params: ["{}", 1] });
    const { bulks, rest } = bulkOf([...writes].reverse());
    assert.deepEqual([bulks.length, rest.length], [2, 0]);
    assert.match(bulks[0].sql, /^INSERT/, "requests wait for the audit rows: they go first");
  });

  test("everything that is not exactly such a write, or does not survive JSON, stays by itself", () => {
    const alone: { sql: string; params?: unknown[] }[] = [
      { sql: INSERT, params: row(Buffer.from("x")) },
      { sql: INSERT, params: row("nul \u0000 inside") },
      { sql: INSERT, params: row("cut in half \ud83d") },
      { sql: INSERT, params: row("\udE00 the other half") },
      { sql: INSERT, params: row("x", { amount: Infinity }) },
      { sql: INSERT, params: row(undefined) },
      { sql: INSERT, params: row("one too few").slice(1) },
      { sql: INSERT },
      { sql: "INSERT INTO agent_logs (id, detail) VALUES (?, ?)", params: [1, "x"] },
      { sql: "INSERT INTO agent_logs (timestamp, method) VALUES (?, 'POST')", params: ["t"] },
      { sql: "INSERT INTO agent_logs (timestamp, method) VALUES (?, ?), (?, ?)", params: ["t", "a", "t", "b"] },
      { sql: "INSERT INTO guard_ledger (rule_key, kind) VALUES (?, ?)", params: ["a", "b"] },
      { sql: "UPDATE agent_logs SET response_payload = ? WHERE id = ?", params: ["{}", 1] },
      { sql: RECORD_RESPONSE_SQL, params: ["{}", "1"] },
    ];
    for (const w of alone) assert.deepEqual(bulkOf([w]), { bulks: [], rest: [w] }, JSON.stringify(w));
    const twice = times(2, (i) => ({ sql: RECORD_RESPONSE_SQL, params: [`{"n":${i}}`, 7] }));
    assert.deepEqual(bulkOf(twice), { bulks: [], rest: twice });
  });
});

describe("the same result as one by one", () => {
  test("every value is stored identically, and every caller gets the id of its own row", async () => {
    const { dbs: [a], dbPath } = await connections(1);
    const values: [unknown, unknown][] = [
      ['quotes " and \' and \\ and \\u0041 and $[0]', 0], ["Zoë 日本 😀 \u2028", -1], ["\n\t\u0001\u001f\u007f", 0.1 + 0.2], ["", 1e21], [null, 5e-324],
      ["{\"json\":[1,2]}", 2 ** 53], ["[1]", 1.5], ["null", null], ["cut \ud83d", 3], ["nul\u0000x", 4], ["123", 9_007_199_254_740_991], ["x".repeat(200_000), 1],
    ];
    const columns = "path, status, detail, hex(detail) AS bytes, typeof(detail) AS t1, amount, typeof(amount) AS t2, workspace_id, response_pending";
    for (const [d, n] of values) await a.run(INSERT, row(d, { amount: n }));
    const many = times(20, () => values).flat();
    const results = await Promise.all(many.map(([d, n]) => a.run(INSERT, row(d, { amount: n }))));
    const stored = new Map((await sqliteAll<{ id: number }>(dbPath, `SELECT id, ${columns} FROM agent_logs`)).map(({ id, ...r }) => [id, r]));
    assert.equal(new Set(results.map((r) => r.lastID)).size, many.length);
    results.forEach((r, i) => {
      assert.equal(r.changes, 1);
      assert.deepEqual(stored.get(r.lastID), stored.get((i % values.length) + 1));
    });
  });

  test("a row that breaks a constraint fails alone; its neighbours are committed when they are acknowledged", async () => {
    const { dbs: [a, b] } = await connections(2);
    const results = await Promise.allSettled(
      times(250, async (i) => {
        const r = await a.run(INSERT, row(`r${i}`, { status: i % 50 === 7 ? "NONSENSE" : "ALLOWED" }));
        // Read through the other connection: committed, not just visible to the writer.
        assert.equal((await b.get<{ detail: string }>("SELECT detail FROM agent_logs WHERE id = ?", [r.lastID]))?.detail, `r${i}`);
      })
    );
    results.forEach((r, i) => assert.equal(r.status, i % 50 === 7 ? "rejected" : "fulfilled", `${i}: ${(r as PromiseRejectedResult).reason}`));
    assert.match(String((results[7] as PromiseRejectedResult).reason), /CHECK/);
    assert.equal((await b.get<{ n: number }>("SELECT COUNT(*) AS n FROM agent_logs"))!.n, 245);
  });

  test("responses: each on its own row, 0 changes for a sealed or missing one, among other writes", async () => {
    const { dbs: [a, b] } = await connections(2);
    const ledger = createAuditLedger(a);
    const sealed = await Promise.all(times(20, () => a.run(INSERT, row("old"))));
    await ledger.sealPending();
    const open = await Promise.all(times(120, () => a.run(INSERT, row("new", { pending: 1 }))));
    const ids = [...open.map((r) => r.lastID), ...sealed.map((r) => r.lastID), 999_999];
    const settings = times(30, (i) => a.run("INSERT INTO system_settings (key, value) VALUES (?, ?)", [`k${i}`, "v"]));
    const results = await Promise.all(ids.map((id) => a.run(RECORD_RESPONSE_SQL, [`{"for":${id}}`, id])));
    await Promise.all(settings);
    assert.deepEqual(results.map((r) => r.changes), ids.map((_, i) => (i < 120 ? 1 : 0)));
    const rows = await b.all<{ id: number; response_payload: string | null; response_pending: number | null }>("SELECT id, response_payload, response_pending FROM agent_logs ORDER BY id");
    assert.deepEqual(rows, rows.map(({ id }) => ({ id, response_payload: id > 20 ? `{"for":${id}}` : null, response_pending: null })));
    assert.equal((await b.get<{ n: number }>("SELECT COUNT(*) AS n FROM system_settings WHERE key LIKE 'k%'"))!.n, 30);
    await ledger.sealPending();
    const v = await ledger.verify();
    assert.deepEqual([v.ok, v.checked, v.unsealed], [true, 140, 0]);
  });
});

describe("several processes on one logs.db", () => {
  test("full requests from three connections with a sealer each: every row once, the chain whole", async () => {
    const { dbs } = await connections(3);
    const ledgers = dbs.map((d) => createAuditLedger(d));
    let on = true;
    const sealers = ledgers.map(async (l) => {
      while (on) await l.sealPending();
    });
    const ids: number[] = [];
    await Promise.all(
      dbs.flatMap((d, k) =>
        times(20, async (c) => {
          for (let i = 0; i < 10; i++) {
            const { lastID } = await d.run(INSERT, row(`${k}-${c}-${i}`, { pending: 1 }));
            ids.push(lastID);
            assert.equal((await d.run(RECORD_RESPONSE_SQL, [`{"of":"${k}-${c}-${i}"}`, lastID])).changes, 1);
          }
        })
      )
    );
    on = false;
    await Promise.all(sealers);
    await ledgers[0].sealPending();
    const rows = await dbs[0].all<{ id: number; detail: string; response_payload: string }>("SELECT id, detail, response_payload FROM agent_logs ORDER BY id");
    assert.deepEqual(rows.map((r) => r.id), ids.sort((x, y) => x - y));
    assert.ok(rows.every((r) => r.response_payload === `{"of":"${r.detail}"}`));
    const v = await ledgers[1].verify();
    assert.deepEqual([v.ok, v.reason, v.checked, v.unsealed], [true, null, 600, 0]);
  });

  test("while another process holds the lock they wait, then all fail as busy, and none is written later", async () => {
    const { dbs: [a, b] } = await connections(2);
    await b.run("BEGIN IMMEDIATE");
    const soon = Promise.all(times(150, () => a.run(INSERT, row("waited"))));
    await new Promise((r) => setTimeout(r, 400));
    await b.run("COMMIT");
    await soon;
    await b.run("BEGIN IMMEDIATE");
    const from = Date.now();
    const results = await Promise.allSettled(times(150, () => a.run(INSERT, row("refused"))));
    const took = Date.now() - from;
    await b.run("COMMIT");
    assert.ok(results.every((r) => r.status === "rejected" && isBusy(r.reason)));
    assert.ok(took > 4500 && took < 8000, `${took} ms`);
    await Promise.all(times(5, () => a.run(INSERT, row("after"))));
    assert.deepEqual(await b.all("SELECT detail, COUNT(*) AS n FROM agent_logs GROUP BY detail ORDER BY detail"), [{ detail: "after", n: 5 }, { detail: "waited", n: 150 }]);
  });

  test("close() writes what is in line and closes; a burst after it is refused", async () => {
    const dir = tempDir();
    onCleanup(async () => fs.rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 }));
    const dbPath = path.join(dir, "logs.db");
    const db = createDatabase(dbPath);
    await db.init();
    const writes = Promise.all(times(250, (i) => db.run(INSERT, row(`${i}`))));
    await db.close(); // fails if a prepared statement is still open
    await writes;
    const late = await Promise.allSettled(times(5, () => db.run(INSERT, row("late"))));
    assert.ok(late.every((r) => r.status === "rejected" && /SQLITE_MISUSE/.test(String(r.reason))));
    await waitFor(async () => (await sqliteAll(dbPath, "SELECT id FROM agent_logs")).length === 250, 2000, "250 rows");
  });
});
