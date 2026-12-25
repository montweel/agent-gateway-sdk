// Fast 127.0.0.1 upstream: a JSON API under /api/* and an MCP endpoint at /mcp.
// Remembers every id it saw and whether a raw secret ever reached it.
import http from "node:http";

const SECRETS = JSON.parse(process.env.BENCH_SECRETS ?? "[]");
let ids = [];
let leaks = 0;
let connections = 0;

const item = (n) => ({ sku: `sku-${n}`, name: "Merino wool sweater, navy", quantity: 1, status: "in_stock" });
const clean = JSON.stringify({ ok: true, order: { status: "confirmed", items: [item("a"), item("b"), item("c")], note: "Leave the parcel with the front desk if nobody answers." } });
const dirty = JSON.stringify({ ok: true, order: { status: "confirmed", items: [item("a"), item("b")], internal: `sync used ${SECRETS[0]}, paid with ${SECRETS[1]}` } });
const TOOLS = ["search_orders", "get_customer", "create_note"].map((name) => ({
  name,
  description: `${name.replace("_", " ")} in the shop system`,
  inputSchema: { type: "object", properties: { query: { type: "string", description: "What to look for" }, limit: { type: "integer" } }, required: ["query"] },
}));

function rpc(msg) {
  const reply = (result) => JSON.stringify({ jsonrpc: "2.0", id: msg.id, result });
  if (msg.method === "initialize") return reply({ protocolVersion: "2025-06-18", capabilities: { tools: {} }, serverInfo: { name: "bench-mcp", version: "1.0.0" } });
  if (msg.method === "tools/list") return reply({ tools: TOOLS });
  return reply({ content: [{ type: "text", text: "3 orders found: A-1 shipped, A-2 packed, A-3 delivered." }] });
}

const server = http.createServer((req, res) => {
  const chunks = [];
  req.on("data", (c) => chunks.push(c));
  req.on("end", () => {
    const body = Buffer.concat(chunks).toString("utf8");
    if (SECRETS.some((s) => body.includes(s))) leaks++;
    const send = (payload) => {
      res.writeHead(200, { "content-type": "application/json", "content-length": Buffer.byteLength(payload) });
      res.end(payload);
    };
    if (req.url === "/mcp") {
      const msg = JSON.parse(body);
      if (msg.method === "tools/call") ids.push(String(msg.id));
      return send(rpc(msg));
    }
    ids.push(req.url.slice(req.url.lastIndexOf("/") + 1));
    if (req.url.startsWith("/api/slow/")) setTimeout(() => send(clean), 200);
    else send(req.url.startsWith("/api/dirty/") ? dirty : clean);
  });
  req.on("error", () => undefined);
});
server.keepAliveTimeout = 65_000; // the gateway's fetch pool must not find closed sockets between steps
server.on("connection", () => connections++);
server.listen(0, "127.0.0.1", () => process.send({ ready: server.address().port }));

process.on("message", (m) => {
  if (m.cmd === "take") {
    process.send({ id: m.id, value: { ids, leaks, connections } });
    ids = [];
    leaks = 0;
  }
});
process.on("disconnect", () => process.exit(0));
