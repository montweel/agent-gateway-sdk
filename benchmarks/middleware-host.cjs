// A host app using the published build as Express middleware. Everything that gets past the gateway
// lands in the handler below, so `reached` is exactly the number of next() calls.
"use strict";
const path = require("node:path");
const express = require("express");
const { createAgentGateway } = require("../dist/gateway.js");

const dir = process.argv[2];
const app = express();
let reached = 0;

const server = app.listen(0, "127.0.0.1", () => {
  const port = server.address().port;
  const gateway = createAgentGateway({
    port,
    rulesPath: path.join(dir, "rules.json"),
    configPath: path.join(dir, "config.json"),
    dbPath: path.join(dir, "logs.db"),
    licenseAnchorFile: path.join(dir, "anchor.json"),
  });
  app.use("/api", gateway.agentGateway);
  app.all(/.*/, (_req, res) => {
    reached++;
    res.json({ ok: true });
  });
  // Listening does not wait for `ready`: requests must fail closed when the database cannot start.
  let database = "pending";
  gateway.ready.then(
    () => (database = "ready"),
    () => (database = "failed")
  );
  process.send({ ready: port });
  process.on("message", (m) => {
    if (m.cmd === "reached") process.send({ id: m.id, value: reached });
    else if (m.cmd === "database") process.send({ id: m.id, value: database });
    else if (m.cmd === "shutdown") {
      server.closeAllConnections();
      server.close(() => gateway.close().catch(() => undefined).finally(() => process.exit(0)));
    }
  });
});
process.on("disconnect", () => process.exit(0));
