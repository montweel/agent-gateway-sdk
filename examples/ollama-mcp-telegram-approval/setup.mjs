// One-time setup for the Ollama + Mont + Telegram starter.
//
//   cp .env.example .env    # fill in TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID, MONT_DATA_DIR, NOTES_DIR
//   npm install
//   npm run setup
//
// 1. Creates MONT_DATA_DIR and NOTES_DIR, and copies rules.json into the data folder (kept if it exists).
// 2. Saves the Telegram settings (zero-tunnel long-polling) in Mont's SQLite store, through the same
//    admin API the dashboard uses, and sends a test message to your chat.
// 3. Writes servers.generated.json: an mcpServers block with absolute paths for ollmcp, Cline,
//    Continue, Claude Code (ollama launch claude) or any other MCP client.
//
// Your bot token is stored only in MONT_DATA_DIR/logs.db on this machine.
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import express from "express";
import { createAgentGateway } from "agent-gateway-sdk";

const here = path.dirname(fileURLToPath(import.meta.url));
const env = (k, required = true) => {
  const v = (process.env[k] ?? "").trim();
  if (required && !v) {
    console.error(`Missing ${k}. Copy .env.example to .env and fill it in.`);
    process.exit(1);
  }
  return v;
};

const dataDir = path.resolve(env("MONT_DATA_DIR"));
const notesDir = path.resolve(env("NOTES_DIR"));
const botToken = env("TELEGRAM_BOT_TOKEN");
const chatId = env("TELEGRAM_CHAT_ID");
const approverIds = env("TELEGRAM_APPROVER_IDS", false);

fs.mkdirSync(dataDir, { recursive: true });
fs.mkdirSync(notesDir, { recursive: true });
const rulesPath = path.join(dataDir, "rules.json");
if (fs.existsSync(rulesPath)) {
  console.log(`rules.json already in ${dataDir}, keeping yours`);
} else {
  fs.copyFileSync(path.join(here, "rules.json"), rulesPath);
  console.log(`copied rules.json -> ${rulesPath}`);
}

// Start the gateway on the shared data folder just long enough to save the settings.
const adminToken = crypto.randomBytes(24).toString("hex");
const gateway = createAgentGateway({
  port: 0,
  rulesPath,
  configPath: path.join(dataDir, "config.json"),
  dbPath: path.join(dataDir, "logs.db"),
  adminToken,
});
await gateway.ready;

const app = express();
app.use("/api/agent-admin", gateway.adminRouter);
const server = await new Promise((resolve) => {
  const s = app.listen(0, "127.0.0.1", () => resolve(s));
});
const base = `http://127.0.0.1:${server.address().port}/api/agent-admin`;
const admin = async (method, p, body) => {
  const res = await fetch(base + p, {
    method,
    headers: { "x-admin-token": adminToken, ...(body ? { "content-type": "application/json" } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  return { status: res.status, data: await res.json().catch(() => ({})) };
};

let ok = true;
try {
  const saved = await admin("POST", "/setup", {
    notifications: { telegram: { enabled: true, mode: "polling", botToken, chatId, approverIds } },
  });
  if (saved.status !== 200) {
    ok = false;
    console.error(`Could not save the Telegram settings (${saved.status}): ${saved.data.message ?? JSON.stringify(saved.data)}`);
  } else {
    console.log("Telegram approvals saved (mode: polling, no public URL needed)");
    const test = await admin("POST", "/setup/test-notification");
    if (test.status === 200 && test.data.success) console.log("Test message sent: check your Telegram chat");
    else {
      ok = false;
      console.error(`Test message failed (${test.status}): ${JSON.stringify(test.data.results ?? test.data.message ?? test.data)}`);
      const status = test.data.results?.[0]?.status;
      if (status === 401) console.error("Telegram says the bot token is wrong: copy it again from @BotFather.");
      else console.error("Check TELEGRAM_CHAT_ID, and press Start in a chat with your bot (or add it to the group) first.");
    }
  }
} finally {
  await new Promise((r) => server.close(() => r()));
  await gateway.close().catch(() => undefined);
}

// mcpServers block with absolute paths (no "~", which MCP clients do not expand).
const win = process.platform === "win32";
const inner = ["npx", "-y", "agent-gateway-sdk", "mcp-stdio", "--data-dir", dataDir, "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", notesDir];
const entry = win ? { command: "cmd", args: ["/c", ...inner] } : { command: inner[0], args: inner.slice(1) };
const generated = { mcpServers: { "notes-guarded": entry } };
fs.writeFileSync(path.join(here, "servers.generated.json"), JSON.stringify(generated, null, 2) + "\n");
console.log(`wrote ${path.join(here, "servers.generated.json")}`);
console.log("\nNext:  ollmcp --servers-json servers.generated.json --model qwen3:8b");
process.exit(ok ? 0 : 1);
