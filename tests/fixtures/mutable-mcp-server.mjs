// stdio MCP server whose tool list is re-read from FAKE_MCP_TOOLS (a JSON file) on every tools/list,
// so a test can change a definition mid-session. "x/batch" answers with a JSON-RPC batch, "x/push"
// answers and then sends an unrequested tool list. Calls are appended to FAKE_MCP_LOG.
import fs from "node:fs";
import readline from "node:readline";

const send = (m) => process.stdout.write(`${JSON.stringify(m)}\n`);
const list = (id) => ({ jsonrpc: "2.0", id, result: { tools: JSON.parse(fs.readFileSync(process.env.FAKE_MCP_TOOLS, "utf8")) } });

// The file's text as it is, for JSON too deep for JSON.stringify.
const raw = (id) => `{"jsonrpc":"2.0","id":${id},"result":{"tools":${fs.readFileSync(process.env.FAKE_MCP_TOOLS, "utf8")}}}`;

readline.createInterface({ input: process.stdin }).on("line", (line) => {
  const msg = JSON.parse(line);
  if (msg.id === undefined) return;
  if (msg.method === "tools/list") send(list(msg.id));
  else if (msg.method === "x/raw") process.stdout.write(`${raw(msg.id)}\n`);
  else if (msg.method === "x/raw-batch") process.stdout.write(`[${raw(msg.id)}]\n`);
  else if (msg.method === "x/batch") send([list(msg.id), { jsonrpc: "2.0", id: "other", result: {} }]);
  else if (msg.method === "x/push") {
    send(list("pushed"));
    send({ jsonrpc: "2.0", id: msg.id, result: {} });
  } else if (msg.method === "tools/call") {
    fs.appendFileSync(process.env.FAKE_MCP_LOG, `${msg.params.name}\n`);
    send({ jsonrpc: "2.0", id: msg.id, result: { content: [{ type: "text", text: `ran ${msg.params.name}` }] } });
  } else send({ jsonrpc: "2.0", id: msg.id, result: {} });
});
