import fs from "fs";
import sqlite3 from "sqlite3";
import { bulkOf } from "./bulkWrites";
import type { Bulk } from "./bulkWrites";
import { PENDING_TTL_MS } from "./constants";

const CREATE_AGENT_LOGS_SQL = `
  CREATE TABLE agent_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('ALLOWED', 'BLOCKED', 'QUEUED', 'RATE_LIMITED', 'APPROVED', 'REJECTED', 'RESPONSE_BLOCKED', 'RESPONSE_SCRUBBED', 'WOULD_BLOCK', 'WOULD_REQUIRE_APPROVAL', 'WOULD_REDACT', 'TOOL_EVENT')),
    user_agent TEXT,
    agent_key TEXT,
    action_id INTEGER,
    caller_ip TEXT,
    detail TEXT,
    amount REAL,
    workspace_id INTEGER,
    shadow TEXT,
    request_snapshot TEXT,
    original_payload TEXT,
    modified_payload TEXT,
    prev_hash TEXT,
    row_hash TEXT,
    end_user TEXT,
    approved_by TEXT,
    response_payload TEXT,
    response_pending INTEGER,
    end_user_verified INTEGER,
    policy_mode TEXT,
    tool_schema_hash TEXT,
    redaction TEXT
  )
`;

// v2.3 MCP tool pinning: one row per tool of each MCP server. See toolPins.ts.
const CREATE_TOOL_PINS_SQL = `
  CREATE TABLE IF NOT EXISTS tool_schema_pins (
    server_id TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    schema_hash TEXT NOT NULL,
    raw_descriptor TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('approved', 'quarantined', 'flagged')),
    first_seen_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    pending_hash TEXT,
    pending_descriptor TEXT,
    observed_hash TEXT NOT NULL,
    findings TEXT NOT NULL,
    approved_by TEXT,
    PRIMARY KEY (server_id, tool_name)
  )
`;

/** Every status the code writes must be in the table's CHECK. */
const AGENT_LOG_STATUSES = ["QUEUED", "RATE_LIMITED", "APPROVED", "REJECTED", "RESPONSE_BLOCKED", "RESPONSE_SCRUBBED", "WOULD_BLOCK", "WOULD_REQUIRE_APPROVAL", "WOULD_REDACT", "TOOL_EVENT"];
const agentLogsCurrent = (sql: string): boolean => AGENT_LOG_STATUSES.every((s) => sql.includes(`'${s}'`));

// v2.0 multi-tenant workspaces. Row 1 is the "default" workspace: rules.json, config.json's
// targetUrl and the global notification settings, so a v1.x install keeps working unchanged.
const CREATE_WORKSPACES_SQL = `
  CREATE TABLE IF NOT EXISTS workspaces (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    slug TEXT NOT NULL UNIQUE,
    api_key_hash TEXT UNIQUE,
    api_key_prefix TEXT,
    require_key INTEGER NOT NULL DEFAULT 1,
    upstream_url TEXT,
    mode TEXT NOT NULL DEFAULT 'normal' CHECK (mode IN ('normal', 'approval_only', 'lockdown')),
    mode_reason TEXT,
    mode_changed_by TEXT,
    mode_changed_at TEXT,
    telegram_chat_id TEXT,
    slack_channel TEXT,
    rules_json TEXT,
    timezone TEXT,
    schedule_json TEXT,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
  )
`;

// Budgets (kind 'spend') and duplicate fingerprints (kind 'dedupe'). See guards.ts.
const CREATE_GUARD_LEDGER_SQL = `
  CREATE TABLE IF NOT EXISTS guard_ledger (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_key TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('spend', 'dedupe')),
    caller TEXT,
    fingerprint TEXT,
    amount REAL,
    action_id INTEGER,
    ts INTEGER NOT NULL
  )
`;

// Columns added after the first release. Added with ALTER TABLE when missing.
const AGENT_LOGS_EXTRA_COLUMNS: Record<string, string> = {
  agent_key: "TEXT",
  action_id: "INTEGER",
  caller_ip: "TEXT",
  detail: "TEXT",
  amount: "REAL",
  workspace_id: "INTEGER",
  shadow: "TEXT",
  request_snapshot: "TEXT",
  original_payload: "TEXT",
  modified_payload: "TEXT",
  prev_hash: "TEXT",
  row_hash: "TEXT",
  // Compliance audit trail. end_user / approved_by / response_payload are part of the row hash;
  // response_pending (1 while the response is still in flight) only tells the sealer to wait.
  end_user: "TEXT",
  approved_by: "TEXT",
  response_payload: "TEXT",
  response_pending: "INTEGER",
  // 1 = the identity proxy vouched for end_user (SSO shared secret), 0 = agent-claimed. Hashed.
  end_user_verified: "INTEGER",
  // v2.3: "monitor" on rows decided in monitor mode, else NULL (enforced). Hashed when set.
  policy_mode: "TEXT",
  // v2.3: SHA-256 of the MCP tool definition that was active. NULL for HTTP and unlisted tools. Hashed when set.
  tool_schema_hash: "TEXT",
  // v2.3: what in-flight redaction found: JSON with direction, detector names, paths and counts, never
  // a value. NULL when nothing was found. Hashed when set.
  redaction: "TEXT",
};

const PENDING_EXTRA_COLUMNS: Record<string, string> = {
  expires_at: "INTEGER",
  agent_key: "TEXT",
  encrypted_payload: "TEXT",
  query_json: "TEXT",
  caller_ip: "TEXT",
  caller_ua: "TEXT",
  agent_key_id: "INTEGER",
  agent_key_prefix: "TEXT",
  agent_reason: "TEXT",
  matched_policy: "TEXT",
  revoked_at: "TEXT",
  revoked_by: "TEXT",
  rollback_status: "TEXT",
  kind: "TEXT",
  owner: "TEXT",
  workspace_id: "INTEGER",
  modified_body: "TEXT",
  modified_query: "TEXT",
  patch_encrypted: "TEXT",
  end_user: "TEXT",
  end_user_verified: "INTEGER",
  // v2.3: "monitor" when the emergency switch held a request whose rule was in monitor mode; NULL =
  // held while enforced. approvals.ts only waives a rule's BLOCK for the former.
  policy_mode: "TEXT",
  // v2.3: which MCP server a held call is for, and the tool definition active when it was held.
  mcp_server_id: "TEXT",
  tool_schema_hash: "TEXT",
};

const CREATE_BLOCKED_CALLERS_SQL = `
  CREATE TABLE IF NOT EXISTS blocked_callers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL CHECK (kind IN ('agent_key', 'ip')),
    value TEXT NOT NULL,
    label TEXT,
    reason TEXT,
    source_action_id INTEGER,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (kind, value)
  )
`;

const CREATE_PENDING_ACTIONS_SQL = `
  CREATE TABLE pending_actions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    headers TEXT,
    body TEXT,
    status TEXT NOT NULL CHECK (status IN ('PENDING', 'EXECUTING', 'APPROVED', 'REJECTED', 'FAILED', 'EXPIRED')),
    response_preview TEXT,
    decided_by TEXT,
    expires_at INTEGER,
    agent_key TEXT,
    encrypted_payload TEXT,
    query_json TEXT,
    caller_ip TEXT,
    caller_ua TEXT,
    agent_key_id INTEGER,
    agent_key_prefix TEXT,
    agent_reason TEXT,
    matched_policy TEXT,
    revoked_at TEXT,
    revoked_by TEXT,
    rollback_status TEXT,
    kind TEXT,
    owner TEXT,
    workspace_id INTEGER,
    modified_body TEXT,
    modified_query TEXT,
    patch_encrypted TEXT,
    end_user TEXT,
    end_user_verified INTEGER,
    policy_mode TEXT,
    mcp_server_id TEXT,
    tool_schema_hash TEXT
  )
`;

const CREATE_USERS_SQL = `
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin', 'viewer')),
    must_change_password INTEGER NOT NULL DEFAULT 0,
    otp_expires_at INTEGER,
    created_at TEXT NOT NULL
  )
`;

const CREATE_SESSIONS_SQL = `
  CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  )
`;

const CREATE_AGENT_KEYS_SQL = `
  CREATE TABLE IF NOT EXISTS agent_keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    key_prefix TEXT NOT NULL,
    key_hash TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL,
    last_used_at TEXT
  )
`;

const CREATE_SYSTEM_SETTINGS_SQL = `
  CREATE TABLE IF NOT EXISTS system_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
  )
`;

export interface Db {
  run(sql: string, params?: unknown[]): Promise<{ lastID: number; changes: number }>;
  all<T>(sql: string, params?: unknown[]): Promise<T[]>;
  get<T>(sql: string, params?: unknown[]): Promise<T | undefined>;
  close(): Promise<void>;
  /** Creates / migrates every table. Resolves when the database is ready. */
  init(): Promise<void>;
}

/** How long a statement waits for another process's write lock, all in all. */
const BUSY_TIMEOUT_MS = 5_000;
/**
 * How much of that SQLite itself waits at a time. It waits on one of Node's few worker threads, which
 * the lock's holder may need to finish, so the rest is spent in retryBusy, where no thread is held.
 */
const SQLITE_WAIT_MS = 50;
/** Writes per transaction, at most: bounds how long other processes wait for the lock. */
const MAX_WRITE_GROUP = 100;
/** First start and migrations: several processes may be queueing up to do the same. */
const INIT_LOCK_TIMEOUT_MS = 15_000;

export const isBusy = (err: unknown): boolean => (err as { code?: unknown } | null)?.code === "SQLITE_BUSY";

/**
 * Repeats `attempt` while the database is busy, for `totalMs` at most. A busy statement was not
 * applied, so repeating it is safe. The pauses are short and random, so that several processes
 * do not collide again and again.
 */
export async function retryBusy<T>(attempt: () => Promise<T>, totalMs: number): Promise<T> {
  const deadline = Date.now() + totalMs;
  for (let pause = 5; ; pause = Math.min(100, pause * 2)) {
    try {
      return await attempt();
    } catch (err) {
      if (!isBusy(err) || Date.now() >= deadline) throw err;
      await new Promise((r) => setTimeout(r, pause * (0.5 + Math.random())));
    }
  }
}

export function createDatabase(dbPath: string): Db {
  // sqlite3 holds back statements sent before the file is open, for good if it cannot be opened.
  // So nothing is sent until it is, and a failure rejects every statement.
  let isOpen = false;
  let openError: Error | null = null;
  let opened!: () => void;
  const opening = new Promise<void>((resolve) => (opened = resolve));
  const db = new sqlite3.Database(dbPath, (err: Error | null) => {
    if (err) {
      openError = Object.assign(new Error(`Could not open ${dbPath}: ${err.message}`), { code: (err as { code?: unknown }).code });
      console.error(openError.message);
    } else isOpen = true;
    opened();
  });

  /** How long a busy statement is retried. Longer while init() runs. */
  let retryMs = BUSY_TIMEOUT_MS;
  async function whenOpen<T>(statement: () => Promise<T>): Promise<T> {
    if (!isOpen) await opening;
    if (openError) throw openError;
    return retryBusy(statement, retryMs);
  }

  /**
   * Two writes never overlap on this connection unless it already holds the write lock. A write that
   * fails with SQLITE_BUSY stays active in SQLite until sqlite3 finalizes it on the main thread;
   * another write finishing meanwhile reports success but is not committed, and is rolled back with
   * the busy one: a lost row.
   *
   * So a lone write runs by itself, and writes that arrive while one is running go together:
   *
   *   - Audit rows, then their responses, by far the most frequent: one statement each (bulkWrites.ts).
   *     A statement of its own is its own transaction: all of its rows are committed, or none. They go
   *     first, because requests wait for them and sealing, for example, takes far longer.
   *   - Everything else after that, in one short transaction. BEGIN IMMEDIATE is then the only
   *     statement that can be busy.
   *
   * Nobody is told "written" before it is committed.
   */
  interface Write {
    sql: string;
    params?: unknown[];
    deadline: number;
    resolve(result: { lastID: number; changes: number }): void;
    reject(err: unknown): void;
  }
  let waiting: Write[] = [];
  let writing: Promise<void> | null = null;
  /** Off until init() is done: it runs a transaction of its own. */
  let grouping = false;
  /** sqlite3 finalizes a failed statement right after its callback: before this resolves. */
  const finalized = (): Promise<void> => new Promise((r) => setImmediate(r));

  const run: Db["run"] = (sql, params) =>
    new Promise((resolve, reject) => {
      waiting.push({ sql, params, deadline: Date.now() + retryMs, resolve, reject });
      writing ??= writeAll();
    });

  async function writeAll(): Promise<void> {
    await opening;
    while (waiting.length > 0) {
      const group = waiting.splice(0, openError || grouping ? MAX_WRITE_GROUP : 1);
      if (openError) for (const w of group) w.reject(openError);
      else if (group.length === 1) await writeOne(group[0]);
      else await writeGroup(group);
    }
    writing = null;
  }

  async function writeOne(w: Write): Promise<void> {
    try {
      w.resolve(await retryBusy(() => runOnce(w.sql, w.params), w.deadline - Date.now()));
    } catch (err) {
      await finalized();
      w.reject(err);
    }
  }

  async function writeGroup(group: Write[]): Promise<void> {
    const { bulks, rest } = bulkOf(group);
    for (const b of bulks) await writeBulk(b);
    if (rest.length === 1) await writeOne(rest[0]);
    else if (rest.length > 1) await writeTransaction(rest);
  }

  async function writeBulk(b: Bulk<Write>): Promise<void> {
    let rows: { id: number }[];
    try {
      rows = await retryBusy(() => reused(b.sql, [b.json]), b.writes[0].deadline - Date.now());
    } catch (err) {
      if (isBusy(err)) requeue(b.writes, err);
      else await writeTransaction(b.writes); // nothing was written: find out which one is to blame
      return;
    }
    try {
      const results = b.results(rows);
      b.writes.forEach((w, i) => w.resolve(results[i]));
    } catch (err) {
      for (const w of b.writes) w.reject(err); // committed, so never write it again
    }
  }

  /** Out of time while another process held the lock. The writes that still have some keep their place in line. */
  function requeue(group: Write[], err: unknown): void {
    const now = Date.now();
    waiting = [...group.filter((w) => w.deadline > now), ...waiting];
    for (const w of group) if (w.deadline <= now) w.reject(err);
  }

  async function writeTransaction(group: Write[]): Promise<void> {
    try {
      await retryBusy(() => reused("BEGIN IMMEDIATE"), group[0].deadline - Date.now());
    } catch (err) {
      if (isBusy(err)) requeue(group, err);
      else for (const w of group) w.reject(err);
      return;
    }
    // One failing (a constraint, say) undoes only itself.
    const results = await Promise.allSettled(group.map((w) => runOnce(w.sql, w.params)));
    try {
      await reused("COMMIT");
    } catch (err) {
      await runOnce("ROLLBACK").catch(() => undefined); // SQLite may have done it already
      for (const w of group) w.reject(err);
      return;
    }
    results.forEach((r, i) => (r.status === "fulfilled" ? group[i].resolve(r.value) : group[i].reject(r.reason)));
  }

  /**
   * The few statements that run for every group are prepared once. Only the writer uses them, one call
   * at a time each. One that fails is finalized before this rejects, so it cannot stay active.
   */
  const statements = new Map<string, sqlite3.Statement>();
  async function reused(sql: string, params: unknown[] = []): Promise<{ id: number }[]> {
    let s = statements.get(sql);
    if (!s) {
      s = await new Promise<sqlite3.Statement>((resolve, reject) => {
        const made: sqlite3.Statement = db.prepare(sql, (err: Error | null) => (err ? reject(err) : resolve(made)));
      });
      statements.set(sql, s);
    }
    const statement = s;
    try {
      return await new Promise((resolve, reject) => {
        statement.all(params, (err: Error | null, rows: unknown[]) => (err ? reject(err) : resolve(rows as { id: number }[])));
      });
    } catch (err) {
      statements.delete(sql);
      await finalize(statement);
      throw err;
    }
  }
  const finalize = (s: sqlite3.Statement): Promise<void> => new Promise((r) => s.finalize(() => r()));

  const all: Db["all"] = <T>(sql: string, params?: unknown[]) => whenOpen(() => allOnce<T>(sql, params));
  /**
   * Not sqlite3's own get(): that stops at the first row and leaves the read open until the main
   * thread gets to clean it up. While a read is open, a write after another process's write fails
   * with SQLITE_BUSY at once (busy_timeout does not apply), and the WAL file cannot be reused, so it
   * grows without limit under load. all() reads to the end, which closes the read. Queries passed
   * here must therefore match a single row: by a unique key, an aggregate, or LIMIT 1.
   */
  const get: Db["get"] = async <T>(sql: string, params?: unknown[]) => (await all<T>(sql, params))[0];

  function runOnce(sql: string, params: unknown[] = []): Promise<{ lastID: number; changes: number }> {
    return new Promise((resolve, reject) => {
      db.run(sql, params, function (this: sqlite3.RunResult, err: Error | null) {
        if (err) reject(err);
        else resolve({ lastID: this.lastID, changes: this.changes });
      });
    });
  }

  function allOnce<T>(sql: string, params: unknown[] = []): Promise<T[]> {
    return new Promise((resolve, reject) => {
      db.all(sql, params, (err: Error | null, rows: unknown[]) => {
        if (err) reject(err);
        else resolve(rows as T[]);
      });
    });
  }

  /**
   * SQLite cannot change a CHECK constraint in place, so a table whose schema is
   * out of date is rebuilt: rename, create the new one, copy the shared columns, drop.
   * `extra` supplies values for columns the old table did not have (name -> SQL literal).
   * Runs inside init()'s transaction.
   */
  async function rebuildTable(table: string, createSql: string, extra: Record<string, string> = {}): Promise<void> {
    console.log(`Migrating ${table} to the new schema...`);
    const oldCols = (await all<{ name: string }>(`PRAGMA table_info(${table})`)).map((c) => c.name);
    await run(`ALTER TABLE ${table} RENAME TO ${table}_old`);
    await run(createSql);
    const newCols = (await all<{ name: string }>(`PRAGMA table_info(${table})`)).map((c) => c.name);
    const shared = newCols.filter((c) => oldCols.includes(c));
    const extraKeys = Object.keys(extra).filter((k) => !shared.includes(k));
    const cols = [...shared, ...extraKeys];
    const values = [...shared, ...extraKeys.map((k) => extra[k])];
    await run(`INSERT INTO ${table} (${cols.join(", ")}) SELECT ${values.join(", ")} FROM ${table}_old`);
    await run(`DROP TABLE ${table}_old`);
  }

  async function tableSql(name: string): Promise<string | undefined> {
    const row = await get<{ sql: string | null }>(
      "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ? LIMIT 1",
      [name]
    );
    return row ? (row.sql ?? "") : undefined;
  }

  async function hasColumn(table: string, column: string): Promise<boolean> {
    return (await all<{ name: string }>(`PRAGMA table_info(${table})`)).some((c) => c.name === column);
  }

  /** Adds a missing column. Runs inside init()'s transaction. */
  async function addColumn(table: string, column: string, type: string): Promise<void> {
    if (!(await hasColumn(table, column))) await run(`ALTER TABLE ${table} ADD COLUMN ${column} ${type}`);
  }

  async function init(): Promise<void> {
    // WAL lets readers and the single writer work at the same time, NORMAL
    // sync is safe with WAL. While starting, no thread waits for the lock at all: another gateway in
    // this process may be holding it for a whole transaction.
    retryMs = INIT_LOCK_TIMEOUT_MS;
    await run("PRAGMA busy_timeout = 0");
    await run("PRAGMA journal_mode = WAL");
    await run("PRAGMA synchronous = NORMAL");
    await run("PRAGMA foreign_keys = ON");

    // One write transaction for the whole schema: processes starting together do this one after the
    // other, and each sees what the one before it created or migrated.
    await run("BEGIN IMMEDIATE");
    try {
      await createSchema();
      await run("COMMIT");
    } catch (err) {
      await run("ROLLBACK").catch(() => undefined);
      throw err;
    }
    await run(`PRAGMA busy_timeout = ${SQLITE_WAIT_MS}`);
    retryMs = BUSY_TIMEOUT_MS;
    grouping = true;

    // The database holds password hashes and request bodies: keep it owner-only
    // (including the WAL side files, which hold the same data).
    for (const file of [dbPath, `${dbPath}-wal`, `${dbPath}-shm`]) {
      try {
        fs.chmodSync(file, 0o600);
      } catch {
        // not fatal (the side files may not exist yet, or this is Windows)
      }
    }
  }

  async function createSchema(): Promise<void> {

    // ---- agent_logs: the CHECK must list every status the code writes ----
    const logsSql = await tableSql("agent_logs");
    if (logsSql === undefined) {
      await run(CREATE_AGENT_LOGS_SQL);
    } else if (!agentLogsCurrent(logsSql)) {
      // Values are copied unchanged (row hashes included), so a sealed ledger still verifies.
      await rebuildTable("agent_logs", CREATE_AGENT_LOGS_SQL);
    }
    for (const [column, type] of Object.entries(AGENT_LOGS_EXTRA_COLUMNS)) {
      await addColumn("agent_logs", column, type);
    }

    // ---- pending_actions: approval state machine + expiry ----
    const pendingSql = await tableSql("pending_actions");
    if (pendingSql === undefined) {
      await run(CREATE_PENDING_ACTIONS_SQL);
    } else if (!pendingSql.includes("'EXECUTING'") || !pendingSql.includes("'EXPIRED'") || !pendingSql.includes("'FAILED'")) {
      // Rows that predate expiry get a fresh 24 hour window.
      await rebuildTable("pending_actions", CREATE_PENDING_ACTIONS_SQL, {
        expires_at: String(Date.now() + PENDING_TTL_MS),
      });
    }
    for (const [column, type] of Object.entries(PENDING_EXTRA_COLUMNS)) {
      await addColumn("pending_actions", column, type);
    }

    // Kill-switch list (Revoke & Block Caller).
    await run(CREATE_BLOCKED_CALLERS_SQL);
    await run(CREATE_GUARD_LEDGER_SQL);
    await run(CREATE_TOOL_PINS_SQL);
    await run("CREATE INDEX IF NOT EXISTS idx_guard_ledger_lookup ON guard_ledger(rule_key, kind, ts)");
    await run("CREATE INDEX IF NOT EXISTS idx_guard_ledger_fp ON guard_ledger(rule_key, fingerprint)");

    // A decided or expired action must not keep its secrets.
    await run(
      "UPDATE pending_actions SET encrypted_payload = NULL, patch_encrypted = NULL WHERE (encrypted_payload IS NOT NULL OR patch_encrypted IS NOT NULL) AND status IN ('APPROVED', 'REJECTED', 'EXPIRED')"
    );

    // A request that was mid-replay when the process died has an unknown outcome.
    // (Held MCP calls belong to whichever process holds them; index.ts reaps only orphaned ones.)
    await run(
      "UPDATE pending_actions SET status = 'FAILED', response_preview = 'Interrupted: the gateway restarted while this action was executing. Check the target before retrying.' WHERE status = 'EXECUTING' AND (kind IS NULL OR kind != 'mcp')"
    );

    await run("CREATE INDEX IF NOT EXISTS idx_agent_logs_timestamp ON agent_logs(timestamp DESC)");
    await run("CREATE INDEX IF NOT EXISTS idx_agent_logs_status ON agent_logs(status)");
    await run("CREATE INDEX IF NOT EXISTS idx_agent_logs_method ON agent_logs(method)");
    await run("CREATE INDEX IF NOT EXISTS idx_agent_logs_status_ts ON agent_logs(status, timestamp)");
    await run("CREATE INDEX IF NOT EXISTS idx_pending_status ON pending_actions(status)");
    await run("CREATE INDEX IF NOT EXISTS idx_pending_caller_ip ON pending_actions(caller_ip)");
    await run("CREATE INDEX IF NOT EXISTS idx_pending_agent_key_id ON pending_actions(agent_key_id)");
    await run("CREATE INDEX IF NOT EXISTS idx_pending_workspace ON pending_actions(workspace_id, status)");
    await run("CREATE INDEX IF NOT EXISTS idx_agent_logs_workspace ON agent_logs(workspace_id, timestamp)");
    // The hash-chain sealer looks for the oldest unsealed rows.
    await run("CREATE INDEX IF NOT EXISTS idx_agent_logs_unsealed ON agent_logs(id) WHERE row_hash IS NULL");

    // ---- v2.0 workspaces (row 1 = default workspace, always present) ----
    await run(CREATE_WORKSPACES_SQL);
    await run("INSERT OR IGNORE INTO workspaces (id, name, slug, require_key, created_at) VALUES (1, 'Default', 'default', 0, ?)", [
      new Date().toISOString(),
    ]);
    // Rows written before workspaces existed belong to the default workspace. Sealed rows are
    // never touched (their workspace_id is part of the hash).
    await run("UPDATE agent_logs SET workspace_id = 1 WHERE workspace_id IS NULL AND row_hash IS NULL");
    await run("UPDATE pending_actions SET workspace_id = 1 WHERE workspace_id IS NULL");

    await run(CREATE_USERS_SQL);
    if (!(await hasColumn("users", "otp_expires_at"))) {
      await run("ALTER TABLE users ADD COLUMN otp_expires_at INTEGER");
    }
    await run(CREATE_SESSIONS_SQL);
    await run("CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id)");
    await run("DELETE FROM sessions WHERE expires_at <= ?", [Date.now()]);
    await run(CREATE_AGENT_KEYS_SQL);

    // The free Pro trial starts the first time this database boots, and never restarts.
    await run(CREATE_SYSTEM_SETTINGS_SQL);
    await run("INSERT OR IGNORE INTO system_settings (key, value) VALUES ('trial_started_at', ?)", [
      String(Date.now()),
    ]);
  }

  return {
    run,
    all,
    get,
    init,
    close: async () => {
      if (!isOpen) await opening;
      if (openError) return;
      while (writing) await writing; // writes still in line
      await Promise.all([...statements.values()].map(finalize)); // SQLite does not close while one is open
      statements.clear();
      await new Promise<void>((resolve, reject) => {
        db.close((err: Error | null) => (err ? reject(err) : resolve()));
      });
    },
  };
}
