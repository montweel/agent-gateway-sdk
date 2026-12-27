/**
 * v2.5 license tier alignment (matches montweel.com/#pricing):
 *
 *   Community (free, no key)  core proxy, rate limiting, payload redaction, compliance presets,
 *                             end-user / approver attribution, local approvals: zero friction
 *   Pro                       Auditor Evidence Pack, ledger verification, Prometheus metrics,
 *                             team accounts, >2 agent keys, extra workspaces... -> 402 without a key
 *   Agency                    All-Clients Overview, per-client Telegram / Slack routing -> 402 on Pro
 *
 * Run: npm test
 */
import { after, describe, test } from "node:test";
import assert from "node:assert/strict";
import crypto from "crypto";
import fs from "fs";
import path from "path";
import { TEST_PRIVATE_KEY, testLicense } from "./testLicense";
import { ADMIN_TOKEN, makeHarness, postJson, runCleanups, sleep, sqliteGet, waitFor } from "./helpers";

after(runCleanups);

/** A gateway on the free Community tier: no key, and the 7-day instant trial already over. */
async function communityHarness(opts: Parameters<typeof makeHarness>[0] = {}) {
  const h = await makeHarness({ ...opts, license: null });
  const st = await h.admin("POST", "/license/simulate-trial-expiry?state=expired");
  assert.equal(st.data.tier, "COMMUNITY");
  return h;
}

async function raw(base: string, p: string) {
  const res = await fetch(`${base}/api/agent-admin${p}`, { headers: { "x-admin-token": ADMIN_TOKEN } });
  return { status: res.status, text: await res.text() };
}

describe("Community tier: core features are open without a license key", () => {
  test("proxy decisions, rate limiting, redaction, compliance presets, attribution and local approvals all work", async () => {
    const h = await communityHarness({
      rateLimitPerMinute: 1000,
      rules: {
        "POST /api/pay": { mode: "ALLOW", description: "" },
        "POST /api/refund": { mode: "REQUIRE_APPROVAL", description: "" },
        "DELETE /api/*": { mode: "BLOCK", description: "" },
      },
    });

    // Core proxy: allow / block / hold.
    assert.equal((await postJson(`${h.base}/api/pay`, { amount: 1 })).status, 200);
    assert.equal((await fetch(`${h.base}/api/customers/1`, { method: "DELETE" })).status, 403);

    // Industry compliance presets + PII redaction.
    assert.equal((await h.admin("GET", "/compliance/templates")).status, 200);
    const applied = await h.admin("POST", "/compliance/apply-template", { template: "fintech" });
    assert.equal(applied.status, 200, "compliance presets are Community");
    assert.ok(applied.data.config.audit.redactKeys.includes("routing_number"));
    await sleep(1100); // redact-key set refreshes within a second
    assert.equal((await postJson(`${h.base}/api/pay`, { routing_number: "021000021" }, { "x-forwarded-user": "alice" })).status, 200);
    const row = await waitFor(
      async () => sqliteGet<{ request_snapshot: string }>(h.dbPath, "SELECT request_snapshot FROM agent_logs WHERE request_snapshot LIKE '%routing_number%'"),
      5000,
      "redacted row"
    );
    assert.ok(!row.request_snapshot.includes("021000021"), "PII is redacted on Community");

    // Local approvals + approver attribution.
    const held = (await (await postJson(`${h.base}/api/refund`, { amount: 9 }, { "x-forwarded-user": "bob" })).json()) as { approvalId: number };
    const decided = await h.admin("POST", `/approvals/${held.approvalId}/decide`, { decision: "APPROVE" });
    assert.equal(decided.status, 200, "local dashboard approvals are Community");

    // The 2 free agent keys.
    assert.equal((await h.admin("POST", "/agent-keys", { name: "bot-1" })).status, 201);
    assert.equal((await h.admin("POST", "/agent-keys", { name: "bot-2" })).status, 201);
  });

  test("rate limiting is enforced on Community", async () => {
    const h = await communityHarness({ rateLimitPerMinute: 3, rules: { "POST /api/pay": { mode: "ALLOW", description: "" } } });
    const statuses: number[] = [];
    for (let i = 0; i < 6; i++) statuses.push((await postJson(`${h.base}/api/pay`, { i })).status);
    assert.ok(statuses.includes(200));
    assert.ok(statuses.includes(429), `expected a 429 in ${statuses.join(",")}`);
  });
});

describe("Pro gates: 402 Payment Required on Community, open with a valid Pro key", () => {
  test("GET /audit/export-pack is 402 on Community and 200 once a Pro key is active", async () => {
    const h = await communityHarness({ rules: { "POST /api/pay": { mode: "ALLOW", description: "" } } });
    await postJson(`${h.base}/api/pay`, { amount: 1 });

    const denied = await raw(h.base, "/audit/export-pack?format=json");
    assert.equal(denied.status, 402);
    const body = JSON.parse(denied.text);
    assert.equal(body.proRequired, true);
    assert.equal(body.error, "Payment Required");
    assert.equal(body.feature, "auditVerification");

    // Every other paid endpoint answers 402 too (never 200 with an upgrade flag).
    assert.equal((await raw(h.base, "/audit/verify")).status, 402);
    assert.equal((await raw(h.base, "/metrics")).status, 402);
    assert.equal((await h.admin("POST", "/users", { username: "auditor", role: "viewer" })).status, 402);
    await h.admin("POST", "/agent-keys", { name: "bot-1" });
    await h.admin("POST", "/agent-keys", { name: "bot-2" });
    const third = await h.admin("POST", "/agent-keys", { name: "bot-3" });
    assert.equal(third.status, 402, "a 3rd agent key needs Pro");
    assert.equal(third.data.proRequired, true);
    assert.equal((await h.admin("POST", "/workspaces", { name: "Acme" })).status, 402);

    // Activate a valid Pro key: unlocked instantly, no restart.
    const act = await h.admin("POST", "/license", { licenseKey: testLicense("PRO") });
    assert.equal(act.status, 200);
    assert.equal(act.data.tier, "PRO");

    const ok = await raw(h.base, "/audit/export-pack?format=json");
    assert.equal(ok.status, 200);
    assert.ok(JSON.parse(ok.text).bundleSha256);
    assert.equal((await raw(h.base, "/audit/export-pack?format=report")).status, 200);
    assert.equal((await raw(h.base, "/audit/verify")).status, 200);
    const metrics = await raw(h.base, "/metrics");
    assert.equal(metrics.status, 200);
    assert.match(metrics.text, /agent_gateway_requests_total/);
    assert.equal((await h.admin("POST", "/users", { username: "auditor", role: "viewer" })).status, 201);
    assert.equal((await h.admin("POST", "/agent-keys", { name: "bot-3" })).status, 201);

    // Removing the key relocks it.
    await h.admin("DELETE", "/license");
    assert.equal((await raw(h.base, "/audit/export-pack?format=json")).status, 402);
  });

  test("an invalid or forged key never unlocks a Pro endpoint", async () => {
    const h = await communityHarness();
    assert.equal((await h.admin("POST", "/license", { licenseKey: "MONT-V2.abc.def" })).status, 400);
    assert.equal((await raw(h.base, "/audit/export-pack")).status, 402);
  });
});

describe("Activating a key: checked before anything is stored", () => {
  const DAY = 24 * 3600_000;
  /** A free 90-day trial key as montweel.com issues it (v1 format, trial: true). */
  function trialKey(email: string, exp = Date.now() + 90 * DAY): string {
    const payload = Buffer.from(JSON.stringify({ org: "Acme", email, tier: "PRO", trial: true, iat: exp - 90 * DAY, exp })).toString("base64url");
    return `MONT-${payload}.${crypto.sign(null, Buffer.from(payload), TEST_PRIVATE_KEY).toString("base64url")}`;
  }
  const storedKey = (dir: string): unknown => JSON.parse(fs.readFileSync(path.join(dir, "mont-state.json"), "utf8")).licenseKey;

  test("a second trial key, an expired key and a forged key are refused with the reason and keep the working license", async () => {
    const h = await communityHarness();
    const first = trialKey("first@example.com");
    const activated = await h.admin("POST", "/license", { licenseKey: first });
    assert.deepEqual([activated.status, activated.data.tier, activated.data.valid], [200, "PRO", true]);

    for (const [key, why] of [
      [trialKey("second@example.com"), /already used its free 90-day trial key/],
      [trialKey("first@example.com", Date.now() - DAY), /has expired/],
      [`${first.slice(0, -4)}AAAA`, /signature is not valid/],
    ] as const) {
      const refused = await h.admin("POST", "/license", { licenseKey: key });
      assert.equal(refused.status, 400);
      assert.match(refused.data.message, why);
      const now = (await h.admin("GET", "/license")).data;
      assert.deepEqual([now.tier, now.valid, now.email], ["PRO", true, "first@example.com"]);
      assert.equal(storedKey(h.dir), first);
      assert.equal((await sqliteGet<{ value: string }>(h.dbPath, "SELECT value FROM system_settings WHERE key = 'license_key'"))?.value, first);
    }
    // The first key may always be entered again, and a paid key replaces it.
    assert.equal((await h.admin("POST", "/license", { licenseKey: first })).status, 200);
    assert.equal((await h.admin("POST", "/license", { licenseKey: testLicense("AGENCY") })).data.tier, "AGENCY");
  });

  test("a refused trial key that is already configured is not reported as expired", async () => {
    const h = await communityHarness();
    assert.equal((await h.admin("POST", "/license", { licenseKey: trialKey("first@example.com") })).status, 200);
    process.env.MONT_LICENSE_KEY = trialKey("second@example.com");
    try {
      await h.admin("DELETE", "/license");
      const st = (await h.admin("GET", "/license")).data;
      assert.deepEqual([st.tier, st.valid, st.expired, st.source], ["COMMUNITY", false, false, "ENV"]);
      assert.match(st.reason, /already used its free 90-day trial key/);
    } finally {
      delete process.env.MONT_LICENSE_KEY;
    }
  });

  test("simulate-trial-expiry does not exist outside NODE_ENV=test", async () => {
    try {
      for (const env of [undefined, "production", "development"]) {
        if (env === undefined) delete process.env.NODE_ENV;
        else process.env.NODE_ENV = env;
        const h = await makeHarness({ license: null });
        const before = (await h.admin("GET", "/license")).data;
        const unknown = await h.admin("POST", "/license/no-such-route");
        assert.ok(unknown.status === 403 || unknown.status === 404, `${unknown.status}`);
        for (const state of ["active", "expired"]) {
          const res = await h.admin("POST", `/license/simulate-trial-expiry?state=${state}`);
          assert.equal(res.status, unknown.status, `NODE_ENV=${env}: must answer like a route that never existed`);
        }
        const after = (await h.admin("GET", "/license")).data;
        assert.deepEqual([after.tier, after.isTrial, after.expired, after.expiresAt], [before.tier, before.isTrial, before.expired, before.expiresAt]);
      }
    } finally {
      process.env.NODE_ENV = "test";
    }
  });
});

describe("Agency gates: 402 on Pro, open with an Agency key", () => {
  test("All-Clients Overview and per-client Telegram / Slack routing need Agency", async () => {
    // Activated from the dashboard API (a host-option key would outrank the later Agency upgrade).
    const h = await communityHarness({ rules: {} });
    assert.equal((await h.admin("POST", "/license", { licenseKey: testLicense("PRO") })).data.tier, "PRO");

    const overview = await h.admin("GET", "/workspaces/overview");
    assert.equal(overview.status, 402);
    assert.equal(overview.data.proRequired, true);
    assert.equal(overview.data.agencyRequired, true);
    assert.equal(overview.data.feature, "allClientsOverview");

    // Pro still gets its 3 workspaces, just without per-client chat routing.
    const routed = await h.admin("POST", "/workspaces", { name: "Acme", telegramChatId: "-1001234567890" });
    assert.equal(routed.status, 402);
    assert.equal(routed.data.agencyRequired, true);
    const plain = await h.admin("POST", "/workspaces", { name: "Acme" });
    assert.equal(plain.status, 201, "Pro covers extra workspaces");
    assert.equal((await h.admin("PATCH", "/workspaces/acme", { slackChannel: "C0123ABCD" })).status, 402);
    assert.equal((await h.admin("PATCH", "/workspaces/acme", { name: "Acme Co", slackChannel: null })).status, 200, "clearing routing is always allowed");

    const list = (await h.admin("GET", "/workspaces")).data;
    assert.equal(list.license.perClientRouting, false);
    assert.equal(list.license.allClientsOverview, false);

    // Upgrade to Agency: both unlock.
    assert.equal((await h.admin("POST", "/license", { licenseKey: testLicense("AGENCY") })).data.tier, "AGENCY");
    assert.equal((await h.admin("GET", "/workspaces/overview")).status, 200);
    assert.equal((await h.admin("PATCH", "/workspaces/acme", { slackChannel: "C0123ABCD" })).status, 200);
    assert.equal((await h.admin("GET", "/workspaces")).data.license.perClientRouting, true);
  });
});
