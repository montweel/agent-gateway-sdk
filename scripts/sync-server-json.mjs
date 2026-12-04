#!/usr/bin/env node
// Keeps server.json (Official MCP Registry manifest) in step with package.json.
// Runs automatically from the npm "version" lifecycle (npm version patch|minor|major),
// so the release commit and tag always carry matching versions.
//
//   node scripts/sync-server-json.mjs           rewrite server.json versions
//   node scripts/sync-server-json.mjs --check   exit 1 if they differ (CI)
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const pkg = JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8"));
const serverPath = path.join(root, "server.json");
const server = JSON.parse(fs.readFileSync(serverPath, "utf8"));
const v = pkg.version;

const problems = [];
if (server.name !== pkg.mcpName) problems.push(`server.json name "${server.name}" != package.json mcpName "${pkg.mcpName}"`);
if (typeof server.description !== "string" || server.description.length > 100) {
  problems.push(`server.json description must be 1-100 characters (is ${server.description?.length ?? 0})`);
}

const expectOci = (id) => id.replace(/:[^:/]+$/, "") + ":" + v;
const drift =
  server.version !== v ||
  server.packages.some((p) => (p.registryType === "npm" && p.version !== v) || (p.registryType === "oci" && p.identifier !== expectOci(p.identifier)));

if (process.argv.includes("--check")) {
  if (drift) problems.push(`server.json versions do not match package.json ${v}`);
  if (problems.length) {
    for (const p of problems) console.error("x " + p);
    process.exit(1);
  }
  console.log(`server.json OK (${server.name}@${v})`);
} else {
  if (problems.length) {
    for (const p of problems) console.error("x " + p);
    process.exit(1);
  }
  server.version = v;
  for (const p of server.packages) {
    if (p.registryType === "npm") p.version = v;
    if (p.registryType === "oci") p.identifier = expectOci(p.identifier);
  }
  fs.writeFileSync(serverPath, JSON.stringify(server, null, 2) + "\n");
  console.log(`server.json synced to ${v}`);
}
