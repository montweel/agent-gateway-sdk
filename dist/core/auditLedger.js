"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.PRUNE_BATCH = exports.GENESIS_HASH = void 0;
exports.computeRowHash = computeRowHash;
exports.createAuditLedger = createAuditLedger;
const crypto_1 = __importDefault(require("crypto"));
const constants_1 = require("./constants");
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
exports.GENESIS_HASH = "0".repeat(64);
const CHECKPOINT_KEY = "audit_chain_checkpoint";
const HEAD_KEY = "audit_chain_head";
const SEAL_BATCH = 500;
const VERIFY_PAGE = 2000;
/** Retention deletes this many rows per write, then pauses: one big DELETE holds up every audit insert. */
exports.PRUNE_BATCH = 250;
const PRUNE_PAUSE_MS = 25;
/** Attempts in a row that sealed nothing because another process was faster, before the next kick. */
const MAX_STALE_ROUNDS = 10;
const LEDGER_COLUMNS = "id, timestamp, method, path, status, user_agent, agent_key, action_id, caller_ip, detail, amount, workspace_id, shadow, request_snapshot, original_payload, modified_payload, end_user, end_user_verified, approved_by, response_payload, policy_mode, tool_schema_hash, redaction, response_pending, prev_hash, row_hash";
function computeRowHash(prevHash, r) {
    const caller = `${r.agent_key ?? ""}|${r.caller_ip ?? ""}`;
    const route = `${r.method} ${r.path}`;
    const payload = [r.detail ?? null, r.request_snapshot ?? null];
    const fields = [
        r.id,
        r.timestamp,
        caller,
        route,
        r.status,
        payload,
        r.amount ?? null,
        r.workspace_id ?? null,
        r.action_id ?? null,
        r.user_agent ?? null,
        r.shadow ?? null,
        r.original_payload ?? null,
        r.modified_payload ?? null,
    ];
    const attribution = [r.end_user ?? null, r.approved_by ?? null, r.response_payload ?? null];
    if (attribution.some((v) => v !== null)) {
        if (r.end_user_verified === 1)
            attribution.push(true);
        fields.push(attribution);
    }
    if (r.policy_mode)
        fields.push(["policy_mode", r.policy_mode]);
    if (r.tool_schema_hash)
        fields.push(["tool_schema_hash", r.tool_schema_hash]);
    if (r.redaction)
        fields.push(["redaction", r.redaction]);
    const canonical = JSON.stringify(fields);
    return crypto_1.default.createHash("sha256").update(`${prevHash}\n${canonical}`, "utf8").digest("hex");
}
/**
 * Seals a batch: all of its rows or none. ?1 = JSON [[id, response_pending as read, prev, hash], ...],
 * ?2 = number of rows, ?3 = id of the first, ?4 = the hash the first links to.
 *
 * The count is short if a row was sealed, pruned, or changed after we read it (its response landed),
 * so no hash is ever computed over stale content. The last condition compares ?4 with what the chain
 * really ends in just before the first row: the hash of the nearest lower id (ids can have gaps),
 * which is NULL, so never equal, while that row is unsealed; or, for the oldest row, the retention
 * checkpoint or the genesis hash.
 */
const SEAL_SQL = `
  WITH batch AS MATERIALIZED (
    SELECT json_extract(value, '$[0]') AS id, json_extract(value, '$[1]') AS pending, json_extract(value, '$[2]') AS prev, json_extract(value, '$[3]') AS hash
    FROM json_each(?1)
  )
  UPDATE agent_logs SET prev_hash = batch.prev, row_hash = batch.hash, response_pending = NULL
  FROM batch
  WHERE agent_logs.id = batch.id
    AND ?2 = (SELECT COUNT(*) FROM batch b JOIN agent_logs a ON a.id = b.id WHERE a.row_hash IS NULL AND a.response_pending IS b.pending)
    AND ?4 = CASE WHEN EXISTS (SELECT 1 FROM agent_logs p WHERE p.id < ?3)
          THEN (SELECT p.row_hash FROM agent_logs p WHERE p.id = (SELECT MAX(id) FROM agent_logs WHERE id < ?3))
          ELSE COALESCE((SELECT json_extract(value, '$.hash') FROM system_settings WHERE key = '${CHECKPOINT_KEY}'), '${exports.GENESIS_HASH}')
        END`;
function parsePoint(value) {
    if (!value)
        return null;
    try {
        const p = JSON.parse(value);
        return typeof p.id === "number" && typeof p.hash === "string" && /^[0-9a-f]{64}$/.test(p.hash) ? { id: p.id, hash: p.hash } : null;
    }
    catch {
        return null;
    }
}
function createAuditLedger(db) {
    let sealing = null;
    let again = false;
    let kickTimer;
    let interval;
    let stopped = false;
    let pruning = null;
    let endPause;
    async function setting(key) {
        return (await db.get("SELECT value FROM system_settings WHERE key = ?", [key]))?.value;
    }
    /** Stores a chain point, only ever moving it forward (other processes may race us). */
    async function advance(key, point) {
        await db.run(`INSERT INTO system_settings (key, value) VALUES (?, ?)
       ON CONFLICT(key) DO UPDATE SET value = excluded.value
       WHERE CAST(json_extract(system_settings.value, '$.id') AS INTEGER) < CAST(json_extract(excluded.value, '$.id') AS INTEGER)`, [key, JSON.stringify(point)]);
    }
    async function sealOnce() {
        let total = 0;
        let staleRounds = 0;
        for (;;) {
            if (stopped)
                return total;
            const checkpoint = parsePoint(await setting(CHECKPOINT_KEY));
            const last = await db.get("SELECT id, row_hash FROM agent_logs WHERE row_hash IS NOT NULL ORDER BY id DESC LIMIT 1");
            const start = last?.row_hash ?? checkpoint?.hash ?? exports.GENESIS_HASH;
            const after = last?.id ?? checkpoint?.id ?? 0;
            const rows = await db.all(`SELECT ${LEDGER_COLUMNS} FROM agent_logs WHERE row_hash IS NULL AND id > ? ORDER BY id LIMIT ?`, [after, SEAL_BATCH]);
            if (rows.length === 0)
                return total;
            const graceCutoff = Date.now() - constants_1.RESPONSE_CAPTURE_GRACE_MS;
            const batch = [];
            let prev = start;
            for (const r of rows) {
                // Its response is still in flight: everything from here on waits (rows seal in id order).
                if (r.response_pending && Date.parse(r.timestamp) > graceCutoff)
                    break;
                const hash = computeRowHash(prev, r);
                batch.push([r.id, r.response_pending, prev, hash]);
                prev = hash;
            }
            if (batch.length === 0)
                return total; // the next kick / tick retries
            const u = await db.run(SEAL_SQL, [JSON.stringify(batch), batch.length, batch[0][0], start]);
            if (u.changes === 0) {
                // Another process sealed first, or a row changed after we read it: start over from the new tail.
                if (++staleRounds >= MAX_STALE_ROUNDS)
                    return total; // the next kick / tick retries
                continue;
            }
            staleRounds = 0;
            total += batch.length;
            await advance(HEAD_KEY, { id: batch[batch.length - 1][0], hash: prev });
            if (batch.length < rows.length)
                return total; // the next kick / tick seals the rest, in one batch again
            if (rows.length < SEAL_BATCH)
                return total;
            // Long backlog (first start after an upgrade): let request traffic in between batches.
            await new Promise((r) => setImmediate(r));
        }
    }
    function sealPending() {
        if (sealing) {
            again = true;
            return sealing.then(() => (again ? sealPending() : 0));
        }
        again = false;
        sealing = sealOnce().finally(() => {
            sealing = null;
        });
        return sealing;
    }
    /** Retention may remove rows while they are being read, which looks like tampering: then look again. */
    async function verify() {
        for (let attempt = 1;; attempt++) {
            const report = await verifyOnce();
            if (report.ok || attempt === 3)
                return report;
            const now = parsePoint(await setting(CHECKPOINT_KEY));
            if (now?.id === report.checkpoint?.id)
                return report;
        }
    }
    async function verifyOnce() {
        const checkpoint = parsePoint(await setting(CHECKPOINT_KEY));
        const storedHead = parsePoint(await setting(HEAD_KEY));
        const report = {
            ok: true,
            checked: 0,
            unsealed: 0,
            firstId: null,
            lastId: null,
            headHash: checkpoint?.hash ?? exports.GENESIS_HASH,
            checkpoint,
            storedHead,
            brokenAt: null,
            reason: null,
            verifiedAt: new Date().toISOString(),
        };
        const fail = (id, reason) => ({ ...report, ok: false, brokenAt: id, reason });
        let prev = checkpoint?.hash ?? exports.GENESIS_HASH;
        let after = checkpoint?.id ?? 0;
        let sawUnsealed = false;
        let headSeen = false;
        for (;;) {
            const rows = await db.all(`SELECT ${LEDGER_COLUMNS} FROM agent_logs WHERE id > ? ORDER BY id LIMIT ?`, [after, VERIFY_PAGE]);
            if (rows.length === 0)
                break;
            for (const r of rows) {
                after = r.id;
                if (r.row_hash === null) {
                    sawUnsealed = true;
                    report.unsealed++;
                    continue;
                }
                if (sawUnsealed)
                    return fail(r.id, `Row #${r.id} is sealed but an older row is not: rows were inserted or re-ordered by hand.`);
                if (r.prev_hash !== prev) {
                    return fail(r.id, report.checked === 0 && checkpoint === null
                        ? `The oldest row (#${r.id}) does not start the chain: older rows were deleted outside the retention process.`
                        : `Row #${r.id} does not link to the row before it: a row was deleted or replaced just before #${r.id}.`);
                }
                if (computeRowHash(prev, r) !== r.row_hash)
                    return fail(r.id, `Row #${r.id} was modified after it was written (its content no longer matches its hash).`);
                if (storedHead && r.id === storedHead.id) {
                    headSeen = true;
                    if (r.row_hash !== storedHead.hash)
                        return fail(r.id, `Row #${r.id} does not match the recorded chain head: the chain was rewritten.`);
                }
                prev = r.row_hash;
                report.checked++;
                report.firstId ?? (report.firstId = r.id);
                report.lastId = r.id;
            }
        }
        report.headHash = prev;
        if (storedHead && !headSeen && storedHead.id > (checkpoint?.id ?? 0)) {
            return fail(report.lastId, `The recorded chain head is row #${storedHead.id}, but ${report.lastId === null ? "no sealed rows remain" : `the newest sealed row is #${report.lastId}`}: rows were deleted from the end of the log.`);
        }
        return report;
    }
    function prune(keep) {
        pruning ?? (pruning = pruneOnce(keep).finally(() => {
            pruning = null;
        }));
        return pruning;
    }
    async function pruneOnce(keep) {
        if (stopped)
            return 0;
        // The newest row that will be deleted; everything after it stays.
        const cutoff = await db.get("SELECT id, row_hash FROM agent_logs ORDER BY id DESC LIMIT 1 OFFSET ?", [keep]);
        if (!cutoff || stopped)
            return 0;
        if (!cutoff.row_hash) {
            await sealPending();
            return 0; // next cleanup round
        }
        // Checkpoint first, at the final cutoff: verify starts after it, so the chain is whole at every
        // moment from here on, also if the process dies between two batches (the next round continues).
        await advance(CHECKPOINT_KEY, { id: cutoff.id, hash: cutoff.row_hash });
        let total = 0;
        while (!stopped) {
            // Oldest first, so the cutoff row, which the sealer may still link to, goes last.
            const r = await db.run("DELETE FROM agent_logs WHERE id IN (SELECT id FROM agent_logs WHERE id <= ? AND row_hash IS NOT NULL ORDER BY id LIMIT ?)", [cutoff.id, exports.PRUNE_BATCH]);
            total += r.changes;
            if (r.changes < exports.PRUNE_BATCH || stopped)
                break;
            await new Promise((resolve) => {
                const timer = setTimeout(resolve, PRUNE_PAUSE_MS);
                endPause = () => {
                    clearTimeout(timer);
                    resolve();
                };
            });
            endPause = undefined;
        }
        return total;
    }
    return {
        kick() {
            if (stopped || kickTimer)
                return;
            kickTimer = setTimeout(() => {
                kickTimer = undefined;
                sealPending().catch((err) => console.error("Audit ledger sealing failed:", err));
            }, 200);
            kickTimer.unref();
        },
        sealPending,
        verify,
        prune,
        head: async () => parsePoint(await setting(HEAD_KEY)),
        start(intervalMs = 5000) {
            stopped = false;
            if (interval)
                return;
            interval = setInterval(() => {
                sealPending().catch((err) => console.error("Audit ledger sealing failed:", err));
            }, intervalMs);
            interval.unref();
        },
        stop() {
            stopped = true;
            if (interval)
                clearInterval(interval);
            interval = undefined;
            if (kickTimer)
                clearTimeout(kickTimer);
            kickTimer = undefined;
            endPause?.();
        },
    };
}
