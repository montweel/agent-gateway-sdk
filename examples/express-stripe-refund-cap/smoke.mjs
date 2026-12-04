// Plays the part of an AI agent against the running app (npm run dev in another terminal).
//   npm run smoke
const BASE = process.env.BASE_URL || "http://127.0.0.1:4242";

async function call(method, path, body) {
  const res = await fetch(BASE + path, {
    method,
    headers: { "content-type": "application/json", "x-mont-justification": "Customer reported a damaged item" },
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  return { status: res.status, data };
}

const run = Date.now().toString(36);
const steps = [
  ["$30 refund (auto-allowed)", "POST", "/api/refunds", { charge: `ch_${run}a`, amount: 30 }],
  ["same charge again (duplicate)", "POST", "/api/refunds", { charge: `ch_${run}a`, amount: 30 }],
  ["$120 refund (needs a human)", "POST", "/api/refunds", { charge: `ch_${run}b`, amount: 120 }],
  ["$900 refund (over the $500 ceiling)", "POST", "/api/refunds", { charge: `ch_${run}c`, amount: 900 }],
  ['"amount": "40" as text (fail-closed)', "POST", "/api/refunds", { charge: `ch_${run}d`, amount: "40" }],
  ["transfer out (blocked route)", "POST", "/api/transfers", { amount: 10 }],
  ["unknown route (default deny)", "POST", "/api/customers/delete", {}],
];
for (let i = 0; i < 6; i++) steps.push([`$45 refund #${i + 1} (budget: $200/hour)`, "POST", "/api/refunds", { charge: `ch_${run}e${i}`, amount: 45 }]);

for (const [label, method, path, body] of steps) {
  const { status, data } = await call(method, path, body);
  const note = data.approvalId ? `approvalId=${data.approvalId}` : data.message || data.error || data.id || "";
  console.log(`${String(status).padEnd(4)} ${label.padEnd(42)} ${note}`);
}
console.log("\nPending approvals: GET /api/agent-admin/approvals (header x-admin-token), or your Telegram / Slack chat.");
