/**
 * Express + agent-gateway-sdk: per-route refund caps, a hard spending budget and human approvals
 * for an AI agent, with zero external infrastructure (embedded SQLite WAL, no Redis).
 *
 *   npm install
 *   npm run dev              # http://127.0.0.1:4242
 *
 * The refund handler is a mock: it never calls Stripe. Swap the body of POST /api/refunds for
 * `stripe.refunds.create({ charge, amount })` once you are happy with the rules in rules.json.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import express from "express";
import type { NextFunction, Request, Response } from "express";
import { createAgentGateway } from "agent-gateway-sdk";

const PORT = Number(process.env.PORT) || 4242;
const HOST = process.env.HOST || "127.0.0.1";
const DATA_DIR = path.resolve(process.env.MONT_DATA_DIR || path.join(__dirname, ".mont-data"));

// Admin API token: set ADMIN_TOKEN yourself, or a random one is generated and printed once.
const ADMIN_TOKEN = process.env.ADMIN_TOKEN || crypto.randomBytes(24).toString("hex");

interface Refund {
  id: string;
  charge: string;
  amount: number;
  reason: string;
  createdAt: string;
}
const refunds: Refund[] = [];

async function main(): Promise<void> {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  // rules.json is read from the data folder; seed it from the starter rules on first run.
  const rulesPath = path.join(DATA_DIR, "rules.json");
  if (!fs.existsSync(rulesPath)) fs.copyFileSync(path.join(__dirname, "rules.json"), rulesPath);

  const gateway = createAgentGateway({
    // The port this app listens on: approved requests are replayed to http://127.0.0.1:<port>.
    port: PORT,
    rulesPath,
    configPath: path.join(DATA_DIR, "config.json"),
    dbPath: path.join(DATA_DIR, "logs.db"),
    adminToken: ADMIN_TOKEN,
  });
  await gateway.ready; // SQLite opened (WAL) and migrated

  const app = express();
  app.disable("x-powered-by");

  app.use(gateway.discoveryRouter); //                      GET /.well-known/agent.json
  app.use(gateway.approvalCallbackRouter); //               signed Approve / Reject links
  app.use("/api/agent-admin", gateway.adminRouter); //      admin API: mount BEFORE the firewall
  app.use("/api", gateway.agentGateway); //                 the firewall: default deny for /api/*

  // ---- Your routes. They only run after Mont has allowed (or a human has approved) the call. ----
  const api = express.Router();
  api.use(express.json());

  api.get("/refunds", (_req: Request, res: Response) => {
    res.json({ refunds });
  });

  api.post("/refunds", (req: Request, res: Response) => {
    const { charge, amount, reason } = (req.body ?? {}) as { charge?: unknown; amount?: unknown; reason?: unknown };
    if (typeof charge !== "string" || !/^ch_[A-Za-z0-9]+$/.test(charge)) {
      res.status(400).json({ error: "charge must look like ch_123" });
      return;
    }
    if (typeof amount !== "number" || !Number.isFinite(amount) || amount <= 0) {
      res.status(400).json({ error: "amount must be a positive number (dollars)" });
      return;
    }
    // Mock Stripe call. In production: await stripe.refunds.create({ charge, amount: Math.round(amount * 100) })
    const refund: Refund = {
      id: `re_${crypto.randomBytes(6).toString("hex")}`,
      charge,
      amount,
      reason: typeof reason === "string" ? reason.slice(0, 200) : "",
      createdAt: new Date().toISOString(),
    };
    refunds.push(refund);
    console.log(`[mock-stripe] refunded $${amount.toFixed(2)} on ${charge} (${refund.id})`);
    res.status(201).json(refund);
  });

  api.post("/transfers", (_req: Request, res: Response) => {
    // Never reached: rules.json blocks this route for agents.
    res.status(201).json({ ok: true });
  });

  app.use("/api", api);
  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    console.error(err);
    res.status(500).json({ error: "Internal Server Error" });
  });

  const server = app.listen(PORT, HOST, () => {
    console.log("");
    console.log(`  Express app + Mont firewall: http://${HOST}:${PORT}`);
    console.log(`  Agent routes:                http://${HOST}:${PORT}/api/refunds`);
    console.log(`  Admin API:                   http://${HOST}:${PORT}/api/agent-admin  (header x-admin-token)`);
    if (!process.env.ADMIN_TOKEN) console.log(`  Generated ADMIN_TOKEN:       ${ADMIN_TOKEN}`);
    console.log(`  Data folder (SQLite WAL):    ${DATA_DIR}`);
    console.log("");
  });

  const shutdown = (): void => {
    server.close();
    void gateway.close().finally(() => process.exit(0));
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}

main().catch((err: unknown) => {
  console.error("Failed to start:", err);
  process.exit(1);
});
