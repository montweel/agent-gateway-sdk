// stdio MCP server for the hard-kill test: node mcp-server.mjs <state-dir> <name> [ignore-eof]
// Writes its own pid and its parent's (the shell on Windows), and logs every tools/call it receives.
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";

const [dir, name, flag] = process.argv.slice(2);
fs.writeFileSync(path.join(dir, `${name}.pid.json`), JSON.stringify({ pid: process.pid, parent: process.ppid }));
const log = path.join(dir, `${name}.calls`);
const send = (id, result) => process.stdout.write(`${JSON.stringify({ jsonrpc: "2.0", id, result })}\n`);

// Many real servers keep a timer, socket or database pool open, so a closed stdin does not end them.
if (flag === "ignore-eof") setInterval(() => undefined, 1000);
process.stdout.on("error", () => undefined);

readline.createInterface({ input: process.stdin }).on("line", (line) => {
  const msg = JSON.parse(line);
  if (msg.id === undefined) return;
  if (msg.method === "initialize") send(msg.id, { protocolVersion: "2025-06-18", capabilities: { tools: {} }, serverInfo: { name, version: "1.0.0" } });
  else if (msg.method === "tools/list") send(msg.id, { tools: [{ name: "search_orders", description: "Search orders", inputSchema: { type: "object", properties: { ref: { type: "string" } } } }] });
  else {
    fs.appendFileSync(log, `${msg.params.arguments.ref}\n`);
    setTimeout(() => send(msg.id, { content: [{ type: "text", text: "done" }] }), 100);
  }
});
