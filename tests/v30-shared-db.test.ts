/**
 * v2.3 shared database and start-up: several gateways on one logs.db never break the hash chain or fail
 * with SQLITE_BUSY, simultaneous first starts and upgrades work, an unopenable database fails closed at
 * once, and mcp-stdio takes its server down when it is told to stop.
 *
 * Run with: npm test
 */
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import type { ChildProcess } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { after, describe, test } from "node:test";
import express from "express";
import sqlite3 from "sqlite3";
import { closeServer, listen, makeHarness, onCleanup, postJson, runCleanups, sqliteAll, sqliteGet, sqliteRun, tempDir, waitFor } from "./helpers";
import { PRUNE_BATCH, createAuditLedger } from "../src/core/auditLedger";
import { createDatabase, isBusy, retryBusy } from "../src/core/db";
import type { Db } from "../src/core/db";
import { createSettingsStore } from "../src/core/settingsStore";
import { createAgentGateway } from "../src/gateway";

after(runCleanups);

const ROOT = path.resolve(__dirname, "..");
const removeDir = (dir: string): void => fs.rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });

/** `count` initialised connections to one new database, like `count` processes. */
async function connections(count: number): Promise<{ dbs: Db[]; dbPath: string }> {
  const dir = tempDir();
  const dbPath = path.join(dir, "logs.db");
  const dbs = Array.from({ length: count }, () => createDatabase(dbPath));
  await dbs[0].init();
  for (const d of dbs.slice(1)) await d.init();
  onCleanup(async () => {
    for (const d of dbs) await d.close();
    removeDir(dir);
  });
  return { dbs, dbPath };
}

async function addRows(db: Db, count: number, extra: { pending?: boolean } = {}): Promise<void> {
  for (let i = 0; i < count; i++) {
    await db.run("INSERT INTO agent_logs (timestamp, method, path, status, response_pending) VALUES (?, 'POST', '/api/x', 'ALLOWED', ?)", [new Date().toISOString(), extra.pending ? 1 : null]);
  }
}

/** `db` whose sealer is interrupted once, between reading the newest sealed row and the unsealed ones. */
function interrupted(db: Db, between: () => Promise<unknown>): Db {
  let armed = true;
  return {
    ...db,
    all: async <T>(sql: string, params?: unknown[]) => {
      if (armed && sql.includes("row_hash IS NULL AND id >")) {
        armed = false;
        await between();
      }
      return db.all<T>(sql, params);
    },
  };
}

const unsealed = async (db: Db): Promise<number> => (await db.get<{ n: number }>("SELECT COUNT(*) AS n FROM agent_logs WHERE row_hash IS NULL"))!.n;

async function assertSealed(db: Db, rows: number): Promise<void> {
  const v = await createAuditLedger(db).verify();
  assert.deepEqual([v.ok, v.reason, v.checked, v.unsealed], [true, null, rows, 0]);
}

describe("sealing from several processes", () => {
  test("another process seals between the two reads: the chain stays whole", async () => {
    const { dbs: [a, b] } = await connections(2);
    const other = createAuditLedger(b);
    await addRows(a, 3);
    await other.sealPending();
    await addRows(a, 2);
    await createAuditLedger(interrupted(a, async () => {
      await other.sealPending();
      await addRows(b, 2);
    })).sealPending();
    await assertSealed(a, 7);
  });

  test("the same on an empty chain (genesis row)", async () => {
    const { dbs: [a, b] } = await connections(2);
    await addRows(a, 2);
    await createAuditLedger(interrupted(a, async () => {
      await createAuditLedger(b).sealPending();
      await addRows(b, 2);
    })).sealPending();
    await assertSealed(a, 4);
  });

  test("another process seals and prunes everything before the row: it links to the new checkpoint", async () => {
    const { dbs: [a, b] } = await connections(2);
    const other = createAuditLedger(b);
    await addRows(a, 3);
    await createAuditLedger(interrupted(a, async () => {
      await other.sealPending();
      await addRows(b, 1);
      assert.equal(await other.prune(1), 3);
    })).sealPending();
    assert.deepEqual((await a.all<{ id: number }>("SELECT id FROM agent_logs")).map((r) => r.id), [4]);
    await assertSealed(a, 1);
  });

  test("gaps in the ids do not stop sealing", async () => {
    const { dbs: [a] } = await connections(1);
    const ledger = createAuditLedger(a);
    await addRows(a, 2);
    await a.run("INSERT INTO agent_logs (id, timestamp, method, path, status) VALUES (50, ?, 'POST', '/api/x', 'ALLOWED')", [new Date().toISOString()]);
    await addRows(a, 2); // 51, 52
    await ledger.sealPending();
    await assertSealed(a, 5);
    await addRows(a, 1);
    assert.equal(await ledger.prune(2), 4);
    await a.run("DELETE FROM agent_logs WHERE id = 53 AND row_hash IS NULL"); // a row that never made it
    await addRows(a, 2);
    await ledger.sealPending();
    assert.equal(await unsealed(a), 0);
    assert.equal((await ledger.verify()).ok, true);
  });

  test("rows behind one that waits for its response stay unsealed, whoever tries", async () => {
    const { dbs: [a, b] } = await connections(2);
    await addRows(a, 1);
    await addRows(a, 1, { pending: true });
    await addRows(a, 2);
    await Promise.all([createAuditLedger(a).sealPending(), createAuditLedger(b).sealPending()]);
    assert.equal(await unsealed(a), 3);
    await a.run("UPDATE agent_logs SET response_payload = '{}', response_pending = NULL WHERE id = 2");
    await Promise.all([createAuditLedger(a).sealPending(), createAuditLedger(b).sealPending()]);
    await waitFor(async () => (await createAuditLedger(a).sealPending(), (await unsealed(a)) === 0), 5000, "sealed");
    await assertSealed(a, 4);
  });

  test("four sealers racing over a stream of inserts", async () => {
    const { dbs } = await connections(4);
    const ledgers = dbs.map((d) => createAuditLedger(d));
    let writing = true;
    const sealers = ledgers.map(async (l) => {
      while (writing) await l.sealPending();
    });
    await Promise.all(dbs.map((d) => addRows(d, 150)));
    writing = false;
    await Promise.all(sealers);
    await ledgers[0].sealPending();
    await assertSealed(dbs[0], 600);
  });

  test("a write that reported success is never lost to a busy one next to it", async () => {
    const { dbs } = await connections(4);
    const acked: number[] = [];
    await Promise.all(
      dbs.flatMap((d) =>
        Array.from({ length: 5 }, async () => {
          for (let i = 0; i < 40; i++) {
            const r = await d.run("INSERT INTO agent_logs (timestamp, method, path, status) VALUES ('t', 'POST', '/api/x', 'ALLOWED')");
            acked.push(r.lastID);
          }
        })
      )
    );
    const stored = (await dbs[0].all<{ id: number }>("SELECT id FROM agent_logs ORDER BY id")).map((r) => r.id);
    assert.equal(stored.length, 800);
    assert.deepEqual(acked.sort((x, y) => x - y), stored);
  });
});

describe("retention", () => {
  /** `count` sealed rows of about `size` bytes each. */
  async function fill(db: Db, count: number, size = 10): Promise<void> {
    await db.run(
      `WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?)
       INSERT INTO agent_logs (timestamp, method, path, status, detail) SELECT '2026-01-01T00:00:00.000Z', 'POST', '/api/x', 'ALLOWED', ? FROM n`,
      [count, "x".repeat(size)]
    );
    await createAuditLedger(db).sealPending();
  }
  /** `db` that runs `after` once each retention DELETE is done. */
  function watched(db: Db, after: (deleted: number) => Promise<unknown> | void): Db {
    return {
      ...db,
      run: async (sql, params) => {
        const r = await db.run(sql, params);
        if (sql.startsWith("DELETE FROM agent_logs")) await after(r.changes);
        return r;
      },
    };
  }
  const ids = async (db: Db): Promise<{ low: number; n: number }> => (await db.get<{ low: number; n: number }>("SELECT MIN(id) AS low, COUNT(*) AS n FROM agent_logs"))!;

  test("small batches, oldest first; the chain verifies after each one, while rows are written and sealed", async () => {
    const { dbs: [a, b] } = await connections(2);
    await fill(a, 2000);
    const other = createAuditLedger(b);
    const sizes: number[] = [];
    let added = 0;
    const deleted = await createAuditLedger(
      watched(a, async (n) => {
        sizes.push(n);
        const { low, n: left } = await ids(b);
        const gone = sizes.reduce((x, y) => x + y, 0);
        assert.deepEqual([low, left], [gone + 1, 2000 + added - gone]); // no gap in the middle
        await addRows(b, 3);
        added += 3;
        await other.sealPending();
        const v = await other.verify();
        assert.deepEqual([v.ok, v.reason, v.checked, v.unsealed], [true, null, 300 + added, 0]);
      })
    ).prune(300);
    assert.equal(deleted, 1700);
    assert.ok(sizes.length > 1 && sizes.every((n) => n <= PRUNE_BATCH), String(sizes));
    await assertSealed(b, 300 + added);
  });

  test("a second call joins the running one; two processes pruning together delete no more than they should", async () => {
    const { dbs: [a, b] } = await connections(2);
    await fill(a, 1500);
    let deletes = 0;
    const ledger = createAuditLedger(watched(a, () => void deletes++));
    const first = ledger.prune(200);
    assert.equal(ledger.prune(200), first);
    const [mine, theirs] = await Promise.all([first, createAuditLedger(b).prune(200)]);
    assert.equal(mine + theirs, 1300);
    assert.ok(deletes <= Math.ceil(1300 / PRUNE_BATCH) + 1);
    await assertSealed(a, 200);
    assert.equal(await ledger.prune(100), 100); // and a later one runs again
  });

  test("stop() between batches ends it at once; the chain is whole and the next start finishes the job", async () => {
    const dir = tempDir();
    onCleanup(async () => removeDir(dir));
    const dbPath = path.join(dir, "logs.db");
    const db = createDatabase(dbPath);
    await db.init();
    await fill(db, 3000);
    let batches = 0;
    let stoppedAt = 0;
    const ledger = createAuditLedger(
      watched(db, () => {
        if (++batches === 2) setTimeout(() => ((stoppedAt = performance.now()), ledger.stop()), 1); // during the pause
      })
    );
    assert.equal(await ledger.prune(100), 2 * PRUNE_BATCH);
    assert.ok(performance.now() - stoppedAt < 500);
    assert.equal(await ledger.prune(100), 0); // stopped
    await db.close();

    const again = createDatabase(dbPath);
    await again.init();
    await assertSealed(again, 100);
    assert.equal(await createAuditLedger(again).prune(100), 2900 - 2 * PRUNE_BATCH);
    await assertSealed(again, 100);
    await again.close();
  });

  test("closing the database during a prune neither hangs nor fails", async () => {
    const dir = tempDir();
    onCleanup(async () => removeDir(dir));
    const db = createDatabase(path.join(dir, "logs.db"));
    await db.init();
    await fill(db, 3000);
    const ledger = createAuditLedger(db);
    const pruning = ledger.prune(100);
    await new Promise((r) => setTimeout(r, 40));
    ledger.stop();
    await db.close();
    assert.ok((await pruning) < 2900);
  });

  test("verify() that overlaps a prune raises no false alarm; a deleted row is still reported", async () => {
    const { dbs: [a, b] } = await connections(2);
    await fill(a, 1000);
    let armed = true;
    const slow: Db = {
      ...a,
      all: async <T>(sql: string, params?: unknown[]) => {
        if (armed && sql.includes("FROM agent_logs WHERE id >")) {
          armed = false;
          await createAuditLedger(b).prune(100); // after verify() read the checkpoint, before it reads the rows
        }
        return a.all<T>(sql, params);
      },
    };
    const v = await createAuditLedger(slow).verify();
    assert.deepEqual([armed, v.ok, v.reason, v.checked], [false, true, null, 100]);
    await a.run("DELETE FROM agent_logs WHERE id = 950");
    assert.equal((await createAuditLedger(a).verify()).brokenAt, 951);
  });

  test("a large backlog does not stall audit writes, and the WAL stays small", async () => {
    const { dbs: [a], dbPath } = await connections(1);
    await fill(a, 40_000, 1500);
    await a.all("PRAGMA wal_checkpoint(TRUNCATE)"); // the bulk insert's own WAL
    const waits: number[] = [];
    let pruning = true;
    const pruned = createAuditLedger(a).prune(10_000).finally(() => (pruning = false));
    while (pruning) {
      const t = performance.now();
      await addRows(a, 1);
      waits.push(performance.now() - t);
      await new Promise((r) => setTimeout(r, 5));
    }
    assert.equal(await pruned, 30_000);
    waits.sort((x, y) => x - y);
    const [p99, max] = [waits[Math.floor(waits.length * 0.99)], waits[waits.length - 1]];
    const mb = fs.statSync(`${dbPath}-wal`).size / 1048576;
    console.log(`      ${waits.length} writes during the prune: p99 ${p99.toFixed(1)} ms, max ${max.toFixed(1)} ms; WAL ${mb.toFixed(1)} MB`);
    assert.ok(mb < 20, `WAL is ${mb.toFixed(1)} MB`);
    assert.ok(waits.length > 50, `only ${waits.length} writes got through`);
    assert.ok(p99 < 100 && max < 300, `p99 ${p99.toFixed(0)} ms, max ${max.toFixed(0)} ms`);
    await createAuditLedger(a).sealPending();
    await assertSealed(a, 10_000 + waits.length);
  });
});

describe("SQLITE_BUSY", () => {
  test("get() leaves no read open: a write right after another process's write works", async () => {
    const { dbs: [a, b] } = await connections(2);
    for (let i = 0; i < 100; i++) {
      // Overlapping reads and writes on one connection, while the other one commits.
      await Promise.all([
        a.get("SELECT value FROM system_settings WHERE key = 'trial_started_at'"),
        b.run("INSERT OR REPLACE INTO system_settings (key, value) VALUES ('b', ?)", [String(i)]),
        a.run("INSERT OR REPLACE INTO system_settings (key, value) VALUES ('a', ?)", [String(i)]),
        a.get("SELECT value FROM system_settings WHERE key = 'b'"),
      ]);
    }
    assert.equal((await a.get<{ value: string }>("SELECT value FROM system_settings WHERE key = 'a'"))!.value, "99");
  });

  test("writes grouped in one transaction: one failing undoes only itself, and each gets its own result", async () => {
    const { dbs: [a, b] } = await connections(2);
    const insert = (key: string) => a.run("INSERT INTO system_settings (key, value) VALUES (?, 'v')", [key]);
    const results = await Promise.allSettled(["k0", "k1", "k1", "k2", "k3"].map(insert));
    assert.equal(results.filter((r) => r.status === "rejected" && /SQLITE_CONSTRAINT/.test(String(r.reason))).length, 1);
    assert.equal(results.filter((r) => r.status === "fulfilled").length, 4);
    // Seen from the other connection: committed, not just visible to the writer.
    assert.deepEqual((await b.all<{ key: string }>("SELECT key FROM system_settings WHERE key LIKE 'k_' ORDER BY key")).map((r) => r.key), ["k0", "k1", "k2", "k3"]);
    const [x, y, z] = await Promise.all([insert("k4"), a.run("UPDATE system_settings SET value = 'w' WHERE key LIKE 'k_' AND key < 'k3'"), a.run("DELETE FROM system_settings WHERE key = 'none'")]);
    assert.deepEqual([x.changes, y.changes, z.changes], [1, 3, 0]);
  });

  test("every kind of failing statement in a group leaves its siblings committed", async () => {
    const { dbs: [a, b] } = await connections(2);
    const row = "INSERT INTO agent_logs (timestamp, method, path, status, detail) VALUES";
    const bad: [string, RegExp][] = [
      ["INSERT INTO system_settings (key, value) VALUES ('trial_started_at', 'x')", /UNIQUE/],
      ["INSERT INTO system_settings (key, value) VALUES ('n', NULL)", /NOT NULL/],
      [`${row} ('t', 'GET', '/x', 'NONSENSE', 'bad')`, /CHECK/],
      [`${row} ('t', 'GET', '/x', 'ALLOWED', 'bad'), ('t', 'GET', '/x', 'NONSENSE', 'bad')`, /CHECK/], // its first row must go too
      ["INSERT INTO no_such_table VALUES (1)", /no such table/],
      ["THIS IS NOT SQL", /syntax error/],
    ];
    const good = (i: number) => a.run(`${row} ('t', 'GET', '/x', 'ALLOWED', ?)`, [`good-${i}`]);
    await b.run("BEGIN IMMEDIATE"); // so that they all line up and share groups
    const goods: Promise<{ lastID: number; changes: number }>[] = [];
    const bads: Promise<unknown>[] = [];
    for (let i = 0; i < 60; i++) {
      goods.push(good(i));
      const [sql, reason] = bad[i % bad.length];
      bads.push(assert.rejects(a.run(sql), reason));
    }
    await b.run("COMMIT");
    await Promise.all([...goods, ...bads]);
    const stored = await b.all<{ detail: string }>("SELECT detail FROM agent_logs ORDER BY detail");
    assert.deepEqual(stored.map((r) => r.detail), Array.from({ length: 60 }, (_, i) => `good-${i}`).sort());
  });

  test("lastID and changes belong to the caller's own statement", async () => {
    const { dbs: [a, b] } = await connections(2);
    for (let n = 1; n <= 9; n++) for (let i = 0; i < n; i++) await a.run("INSERT INTO system_settings (key, value) VALUES (?, '')", [`g${n}-${i}`]);
    const inserts: Promise<void>[] = [];
    const others: Promise<void>[] = [];
    const seen = new Set<number>();
    for (let i = 0; i < 400; i++) {
      inserts.push(
        a.run("INSERT INTO agent_logs (timestamp, method, path, status, detail) VALUES ('t', 'GET', '/x', 'ALLOWED', ?)", [`mine-${i}`]).then(async (r) => {
          assert.equal(r.changes, 1);
          seen.add(r.lastID);
          // Read through the other connection: also proves that the write was committed when it was acknowledged.
          assert.equal((await b.get<{ detail: string }>("SELECT detail FROM agent_logs WHERE id = ?", [r.lastID]))?.detail, `mine-${i}`);
        })
      );
      const n = i % 10; // rows in group g<n>; there is no g0
      others.push(a.run("UPDATE system_settings SET value = ? WHERE key LIKE ?", [String(i), `g${n}-%`]).then((r) => assert.equal(r.changes, n)));
    }
    await Promise.all([...inserts, ...others]);
    assert.equal(seen.size, 400);
  });

  test("close() while another process holds the lock still writes what is in line; later writes are refused", async () => {
    const dir = tempDir();
    onCleanup(async () => removeDir(dir));
    const dbPath = path.join(dir, "logs.db");
    const [a, b] = [createDatabase(dbPath), createDatabase(dbPath)];
    await a.init();
    await b.init();
    await b.run("BEGIN IMMEDIATE");
    const writes = Promise.all(Array.from({ length: 150 }, () => addRows(a, 1)));
    let closed = false;
    const closing = a.close().then(() => (closed = true));
    await new Promise((r) => setTimeout(r, 300));
    assert.equal(closed, false);
    await b.run("COMMIT");
    await Promise.all([writes, closing]);
    assert.equal((await b.get<{ n: number }>("SELECT COUNT(*) AS n FROM agent_logs"))!.n, 150);
    await assert.rejects(addRows(a, 1), /SQLITE_MISUSE/);
    await b.close();
  });

  test("while another process holds the lock, writes wait, then fail as busy; none is half-applied", async () => {
    const { dbs: [a, b] } = await connections(2);
    const insert = (key: string) => a.run("INSERT INTO system_settings (key, value) VALUES (?, 'v')", [key]);
    const count = async () => (await b.get<{ n: number }>("SELECT COUNT(*) AS n FROM system_settings WHERE key LIKE 'k_'"))!.n;
    await b.run("BEGIN IMMEDIATE");
    const waited = Promise.all(["k0", "k1", "k2"].map(insert));
    await new Promise((r) => setTimeout(r, 500));
    await b.run("COMMIT");
    await waited;
    assert.equal(await count(), 3);

    await b.run("BEGIN IMMEDIATE");
    const start = Date.now();
    const results = await Promise.allSettled(["k4", "k5", "k6"].map(insert));
    const took = Date.now() - start;
    await b.run("COMMIT");
    assert.ok(results.every((r) => r.status === "rejected" && isBusy(r.reason)));
    assert.ok(took > 4500 && took < 7000, `${took} ms`);
    assert.equal(await count(), 3);
    await insert("k7");
    assert.equal(await count(), 4);
  });

  test("close() finishes the writes still in line", async () => {
    const dir = tempDir();
    onCleanup(async () => removeDir(dir));
    const db = createDatabase(path.join(dir, "logs.db"));
    await db.init();
    const writes = Promise.all(Array.from({ length: 250 }, () => addRows(db, 1)));
    await db.close();
    await writes;
    assert.equal((await sqliteGet<{ n: number }>(path.join(dir, "logs.db"), "SELECT COUNT(*) AS n FROM agent_logs"))!.n, 250);
  });

  test("the WAL stays small while the main thread is busy and reads overlap", async () => {
    const { dbs: [a], dbPath } = await connections(1);
    const pad = "x".repeat(4000);
    let writing = true;
    const readers = Array.from({ length: 60 }, async () => {
      while (writing) {
        await a.get("SELECT value FROM system_settings WHERE key = 'trial_started_at'");
        for (const until = performance.now() + 0.2; performance.now() < until; ); // the request's own work
      }
    });
    await Promise.all(
      Array.from({ length: 40 }, async () => {
        for (let i = 0; i < 100; i++) await a.run("INSERT INTO agent_logs (timestamp, method, path, status, detail) VALUES ('t', 'POST', '/api/x', 'ALLOWED', ?)", [pad]);
      })
    );
    writing = false;
    await Promise.all(readers);
    const mb = fs.statSync(`${dbPath}-wal`).size / 1048576; // 16 MB of rows were written
    assert.ok(mb < 10, `WAL is ${mb.toFixed(1)} MB`);
  });
  test("a busy statement is retried within its limit; other errors are not", async () => {
    const busy = Object.assign(new Error("SQLITE_BUSY: database is locked"), { code: "SQLITE_BUSY" });
    let n = 0;
    assert.equal(await retryBusy(async () => (++n < 4 ? Promise.reject(busy) : "done"), 2000), "done");
    assert.equal(n, 4);
    await assert.rejects(retryBusy(() => Promise.reject(busy), 60), isBusy);
    n = 0;
    await assert.rejects(retryBusy(() => (n++, Promise.reject(new Error("SQLITE_CONSTRAINT"))), 2000), /CONSTRAINT/);
    assert.equal(n, 1);
  });

  test("two gateways under a burst: no 503, every response recorded, chain whole", async () => {
    const dir = tempDir();
    onCleanup(async () => removeDir(dir));
    const rules = { "POST /api/orders": { mode: "ALLOW" as const, description: "" } };
    const a = await makeHarness({ dir, rules, rateLimitPerMinute: 100_000 });
    const b = await makeHarness({ dir, rateLimitPerMinute: 100_000 });
    const statuses: number[] = [];
    await Promise.all(
      [a, b].flatMap((h) =>
        Array.from({ length: 20 }, async () => {
          for (let i = 0; i < 15; i++) {
            const r = await postJson(`${h.base}/api/orders`, { amount: 1 });
            statuses.push(r.status);
            await r.arrayBuffer();
          }
        })
      )
    );
    assert.deepEqual([statuses.length, statuses.filter((s) => s !== 200).length], [600, 0]);
    await waitFor(async () => (await sqliteGet<{ n: number }>(a.dbPath, "SELECT COUNT(*) AS n FROM agent_logs WHERE row_hash IS NULL"))!.n === 0, 15_000, "sealed");
    assert.equal((await sqliteGet<{ n: number }>(a.dbPath, "SELECT COUNT(*) AS n FROM agent_logs WHERE response_payload IS NULL"))!.n, 0);
    const v = (await a.admin("GET", "/audit/verify")).data;
    assert.deepEqual([v.ok, v.checked], [true, 600]);
  });
});

// ---------------------------------------------------------------------------
// Start-up
// ---------------------------------------------------------------------------
interface Cli {
  child: ChildProcess;
  output(): string;
  exit: Promise<number | null>;
}

function cli(dir: string, args: string[], preload: string[] = []): Cli {
  const env: NodeJS.ProcessEnv = { ...process.env, USERPROFILE: dir, HOME: dir };
  for (const k of ["PORT", "ADMIN_PORT", "UPSTREAM_URL", "MONT_MODE"]) delete env[k];
  const child = spawn(process.execPath, [...preload, "--import", "tsx", path.join(ROOT, "src", "cli.ts"), ...args], { cwd: ROOT, env, stdio: ["pipe", "pipe", "pipe", "ipc"], windowsHide: true });
  let text = "";
  child.stdout!.on("data", (c: Buffer) => (text += c.toString()));
  child.stderr!.on("data", (c: Buffer) => (text += c.toString()));
  const exit = new Promise<number | null>((resolve) => child.on("exit", resolve));
  onCleanup(async () => {
    if (child.exitCode === null && child.signalCode === null) child.kill("SIGKILL");
    await exit;
  });
  return { child, output: () => text, exit };
}

async function freePort(): Promise<number> {
  const s = http.createServer();
  const port = await listen(s);
  await closeServer(s);
  return port;
}

describe("command line", () => {
  test("every subcommand answers --help and -h with its own usage and exit code 0, and starts nothing", async () => {
    for (const [args, expected] of [
      [["start", "--help"], /Usage: agent-gateway-sdk start [\s\S]*--target <url>/],
      [["start", "--port", "1", "-h"], /--target <url>/],
      [["mcp-http", "--help"], /Usage: agent-gateway-sdk mcp-http [\s\S]*--upstream <url>/],
      [["mcp-stdio", "--help"], /Usage: agent-gateway-sdk mcp-stdio [\s\S]*--no-admin/],
      [["tools", "--help"], /Usage: agent-gateway-sdk tools list[\s\S]*tools approve/],
    ] as const) {
      const dir = tempDir();
      const c = cli(dir, [...args]);
      assert.equal(await c.exit, 0, c.output());
      assert.match(c.output(), expected);
      assert.doesNotMatch(c.output(), /Unknown option/);
      assert.deepEqual(fs.readdirSync(dir), []);
      removeDir(dir);
    }
  });

  test("--help after -- belongs to the MCP server's command", async () => {
    const dir = tempDir();
    onCleanup(async () => removeDir(dir));
    const c = cli(dir, ["mcp-stdio", "--no-admin", "--data-dir", dir, "--", "node", "--help"]);
    await c.exit;
    assert.doesNotMatch(c.output(), /Usage: agent-gateway-sdk/);
  });

  test("start --target refuses to overwrite a config.json it cannot read", async () => {
    const dir = tempDir();
    onCleanup(async () => removeDir(dir));
    const file = path.join(dir, "config.json");
    fs.writeFileSync(file, '{ "requireAgentApiKey": true, }');
    const c = cli(dir, ["start", "--data-dir", dir, "--target", "http://127.0.0.1:9", "--port", String(await freePort()), "--admin-port", String(await freePort())]);
    assert.equal(await c.exit, 1);
    assert.match(c.output(), /CONFIG ERROR[\s\S]*so it was not changed/);
    assert.equal(fs.readFileSync(file, "utf8"), '{ "requireAgentApiKey": true, }');
  });
});

describe("a database that cannot be opened", () => {
  function unopenable(): string {
    const dir = tempDir();
    fs.mkdirSync(path.join(dir, "logs.db"));
    fs.writeFileSync(path.join(dir, "rules.json"), JSON.stringify({ "POST /api/x": { mode: "ALLOW", description: "" } }));
    onCleanup(async () => removeDir(dir));
    return dir;
  }

  test("middleware answers 503 at once and never calls next()", async () => {
    const dir = unopenable();
    const gateway = createAgentGateway({ rulesPath: path.join(dir, "rules.json"), configPath: path.join(dir, "config.json"), dbPath: path.join(dir, "logs.db"), licenseAnchorFile: path.join(dir, "anchor.json") });
    await assert.rejects(gateway.ready, /Could not open .*logs\.db.*SQLITE_CANTOPEN/);
    const app = express();
    let reached = 0;
    app.use("/api", gateway.agentGateway);
    app.use((_req, res) => {
      reached++;
      res.json({});
    });
    const server = http.createServer(app);
    const port = await listen(server);
    onCleanup(() => closeServer(server));
    const start = Date.now();
    const statuses = await Promise.all(Array.from({ length: 10 }, async () => (await postJson(`http://127.0.0.1:${port}/api/x`, {})).status));
    assert.ok(Date.now() - start < 2000);
    assert.deepEqual([new Set(statuses), reached], [new Set([503]), 0]);
    await gateway.close(); // must not hang either
  });

  test("the CLI says why and exits with code 1", async () => {
    const dir = unopenable();
    const c = cli(dir, ["start", "--data-dir", dir, "--port", String(await freePort()), "--admin-port", String(await freePort())]);
    assert.equal(await c.exit, 1);
    assert.match(c.output(), /Could not open .*logs\.db/);
  });
});

describe("starting together", () => {
  test("eight connections create one new database, with one approval signing secret", async () => {
    for (let round = 0; round < 5; round++) {
      const dir = tempDir();
      const dbs = Array.from({ length: 8 }, () => createDatabase(path.join(dir, "logs.db")));
      const stores = dbs.map((d) => createSettingsStore(d));
      await Promise.all(dbs.map((d, i) => d.init().then(() => stores[i].load())));
      assert.equal(new Set(stores.map((s) => s.approvalSigningSecret())).size, 1);
      for (const d of dbs) await d.close();
      removeDir(dir);
    }
  });

  test("an unusable signing secret is replaced, a good one is kept", async () => {
    const { dbs: [a, b] } = await connections(2);
    await a.run("INSERT INTO system_settings (key, value) SELECT 'x', 'x'");
    const first = createSettingsStore(a);
    await first.load();
    const second = createSettingsStore(b);
    await second.load();
    assert.equal(second.approvalSigningSecret(), first.approvalSigningSecret());
    await a.run("UPDATE system_settings SET value = 'broken' WHERE value = ?", [first.approvalSigningSecret()]);
    await second.load();
    assert.match(second.approvalSigningSecret(), /^[0-9a-f]{64}$/);
    assert.notEqual(second.approvalSigningSecret(), first.approvalSigningSecret());
  });

  test("a v1.x table layout is upgraded once by six connections, keeping its rows", async () => {
    const dir = tempDir();
    onCleanup(async () => removeDir(dir));
    const dbPath = path.join(dir, "logs.db");
    await new Promise<void>((resolve) => new sqlite3.Database(dbPath, function (this: sqlite3.Database) { this.close(() => resolve()); }));
    await sqliteRun(dbPath, "CREATE TABLE agent_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL, method TEXT NOT NULL, path TEXT NOT NULL, status TEXT NOT NULL CHECK (status IN ('ALLOWED', 'BLOCKED')), user_agent TEXT)");
    await sqliteRun(dbPath, "INSERT INTO agent_logs (timestamp, method, path, status) VALUES ('2025-01-01T00:00:00.000Z', 'GET', '/api/old', 'BLOCKED')");
    const dbs = Array.from({ length: 6 }, () => createDatabase(dbPath));
    await Promise.all(dbs.map((d) => d.init()));
    assert.deepEqual(await sqliteAll(dbPath, "SELECT id, path, status, workspace_id FROM agent_logs"), [{ id: 1, path: "/api/old", status: "BLOCKED", workspace_id: 1 }]);
    assert.deepEqual(await sqliteAll(dbPath, "SELECT name FROM sqlite_master WHERE name LIKE '%\\_old' ESCAPE '\\'"), []);
    await createAuditLedger(dbs[0]).sealPending();
    await assertSealed(dbs[5], 1);
    for (const d of dbs) await d.close();
  });

  test("a failed setup leaves nothing half-done", async () => {
    const dir = tempDir();
    onCleanup(async () => removeDir(dir));
    const dbPath = path.join(dir, "logs.db");
    await new Promise<void>((resolve) => new sqlite3.Database(dbPath, function (this: sqlite3.Database) { this.close(() => resolve()); }));
    await sqliteRun(dbPath, "CREATE VIEW users AS SELECT 1 AS id"); // clashes late in the setup
    const db = createDatabase(dbPath);
    await assert.rejects(db.init());
    await db.close();
    assert.deepEqual(await sqliteAll(dbPath, "SELECT name FROM sqlite_master"), [{ name: "users" }]);
  });

  test("four gateway processes start at once on a new data folder", async () => {
    const dir = tempDir();
    onCleanup(async () => removeDir(dir));
    const started = await Promise.all(
      Array.from({ length: 4 }, async () => cli(dir, ["start", "--data-dir", dir, "--port", String(await freePort()), "--admin-port", String(await freePort())]))
    );
    for (const c of started) {
      await waitFor(() => c.output().includes("Data folder:") || c.child.exitCode !== null, 25_000, "a gateway to start");
      assert.equal(c.child.exitCode, null, c.output());
    }
    for (const c of started) c.child.kill("SIGKILL");
    await Promise.all(started.map((c) => c.exit));
  });
});

describe("mcp-stdio told to stop", () => {
  const alive = (pid: number): boolean => {
    try {
      process.kill(pid, 0);
      return true;
    } catch {
      return false;
    }
  };

  for (const [signal, code] of [["SIGTERM", 143], ["SIGINT", 130]] as const) {
    test(`${signal} ends a server that ignores its closed stdin`, async () => {
      const dir = tempDir();
      onCleanup(async () => removeDir(dir));
      const pidFile = path.join(dir, "server.pid");
      const quote = (s: string): string => (process.platform === "win32" ? `"${s}"` : s); // runs through cmd.exe there
      const c = cli(dir, ["mcp-stdio", "--no-admin", "--data-dir", dir, "--", "node", quote(path.join(__dirname, "fixtures", "stubborn-mcp-server.mjs")), quote(pidFile)], ["--require", path.join(__dirname, "fixtures", "emit-signal.cjs")]);
      await waitFor(() => fs.existsSync(pidFile) && fs.readFileSync(pidFile, "utf8") !== "", 20_000, "the MCP server");
      const pid = Number(fs.readFileSync(pidFile, "utf8"));
      onCleanup(async () => {
        if (alive(pid)) process.kill(pid, "SIGKILL");
      });
      assert.ok(alive(pid));
      c.child.send(signal);
      assert.equal(await c.exit, code, c.output());
      await waitFor(() => !alive(pid), 2000, "the MCP server to end");
    });
  }
});
