#!/usr/bin/env node
/**
 * mont-gateway / agent-gateway-sdk CLI: the no-code standalone reverse proxy.
 *
 *   npx agent-gateway-sdk start --target https://api.mystore.com
 *
 * Two listeners:
 *   proxy  (default 127.0.0.1:8080)  /api/*                 guarded and forwarded to the target
 *                                    /_mont/approvals/*     signed phone Approve / Reject pages
 *                                    /.well-known/agent.json
 *                                    anything else          404 (never forwarded unguarded)
 *   admin  (default 127.0.0.1:3000)  /agent-admin/          dashboard incl. the No-Code Setup tab
 *                                    /api/agent-admin/*     admin API
 *
 * Port precedence for the proxy: --port, then PORT, then the port saved in the Setup tab, then 8080.
 */
import path from "path";
import fs from "fs";
import { parseArgs } from "util";
import type { Server } from "http";
import { createAgentGateway, readPersistedListenPort } from "./gateway";
import type { AgentGatewayOptions } from "./gateway";
import { createConfigStore } from "./core/config";
import { parseTargetUrl } from "./core/utils";
import { installShutdown, listen } from "./host";
import { createAdminApp, createMcpApp, createProxyApp } from "./listeners";
import type { McpAppOptions } from "./listeners";
import { TOOLS_USAGE, toolsCommand } from "./toolsCli";
import { DEFAULT_APPROVAL_WAIT_MS, startMcpStdioProxy } from "./mcpProxy";
import { MAX_AUTO_WORKERS, MAX_WORKERS, requestedWorkers, stdioWorkers } from "./cluster/workers";
import type { WorkerCount } from "./cluster/workers";
import { startCluster } from "./cluster/primary";

const DEFAULT_PROXY_PORT = 8080;
const DEFAULT_ADMIN_PORT = 3000;

function packageVersion(): string {
  try {
    const pkg = JSON.parse(fs.readFileSync(path.resolve(__dirname, "..", "package.json"), "utf8")) as { version?: string };
    return pkg.version ?? "unknown";
  } catch {
    return "unknown";
  }
}

const POLICY_HELP = `Policy mode (start, mcp-http and mcp-stdio):
  --monitor            MONITOR MODE (dry run): evaluate and log every rule, budget and rate limit, but
                       forward the request. Default-deny and rule blocks are BYPASSED. Lockdown,
                       approval-only mode, blocked callers and agent keys are still enforced.
  MONT_MODE            "monitor" or "enforce" (overrides "mode" in config.json; --monitor wins)`;

const CLUSTER_HELP = `Multi-core cluster mode (start and mcp-http; Pro and Agency):
  --workers <n|auto>   worker processes that serve agents on the same port (default 1, at most ${MAX_WORKERS}).
                       "auto" = half of the CPU cores, from 2 to ${MAX_AUTO_WORKERS} (1 on a single core).
                       With 2 or more, one more process owns logs.db, approvals and the admin console.
  MONT_WORKERS         the same, as an environment variable (or "workers" in config.json; the flag wins)`;

const MCP_HTTP_HELP = `Options for mcp-http:
  --upstream <url>     the real MCP endpoint, e.g. http://127.0.0.1:9000/mcp
  --port <n>           proxy port (default 8090); clients connect to http://<host>:<port><path>
  --host <addr>        bind address (default 127.0.0.1)
  --path <p>           endpoint path (default /mcp)
  --wait-seconds <n>   how long a tool call needing approval is held (default 300)
  --workspace <slug>   default workspace for calls that do not name one (header x-mont-workspace,
                       a mws_ key, or the /w/<slug><path> endpoint)
  --server-id <id>     name to pin this server's tools under (default: derived from --upstream)
  --admin-port, --admin-host, --data-dir   as for start
  Legacy MCP clients (HTTP+SSE, 2024-11-05) connect to http://<host>:<port><path>/sse`;

const MCP_STDIO_HELP = `Options for mcp-stdio:
  --wait-seconds <n>   how long a tool call needing approval is held (default 300)
  --admin-port <n>     admin console port (default 3000; skipped if busy, e.g. a second session)
  --no-admin           do not start the admin console
  --data-dir <dir>     as for start (share it between sessions to share rules and approvals)
  --workspace <slug>   the client workspace these tool calls belong to (rules, budgets, approvals)
  --server-id <id>     name to pin this server's tools under (default: derived from the command and its
                       arguments; set it to keep the pins when those change)
  MONT_AGENT_KEY       optional agent key (agk_...) or workspace key (mws_...) identifying this client
  Tool rules use the MCP method: "MCP /api/mcp/tools/<tool name>" (wildcards allowed).`;

const TOOLS_HELP = `Reviewing MCP tools (works while the gateway runs):
  tools list                                     every pinned tool: status, hash and findings
  tools diff <server-id> <tool>                  what changed since the definition was approved
  tools approve <server-id> <tool> --hash <h>    trust exactly the definition with this hash (12+ characters)
  --data-dir <dir>                               the gateway's data folder (default: current folder)`;

const START_HELP = `Options for start:
  --target <url>       upstream API to protect (saved to config.json), e.g. https://api.mystore.com
                       (default: UPSTREAM_URL env; if neither is set, the Setup tab value is kept)
  --port <n>           proxy port (default: PORT env, then the Setup tab value, then ${DEFAULT_PROXY_PORT})
  --host <addr>        proxy bind address (default: HOST env or 127.0.0.1; use 0.0.0.0 to expose it)
  --admin-port <n>     admin console port (default: ADMIN_PORT env or ${DEFAULT_ADMIN_PORT})
  --admin-host <addr>  admin console bind address (default: ADMIN_HOST env or 127.0.0.1)
  --data-dir <dir>     folder for rules.json, config.json and logs.db (default: current folder)`;

/** What \`<command> --help\` prints. */
const COMMAND_HELP = new Map<string, string>([
  ["start", ["Usage: agent-gateway-sdk start [options]", START_HELP, POLICY_HELP, CLUSTER_HELP].join("\n\n")],
  ["mcp-http", ["Usage: agent-gateway-sdk mcp-http --upstream <url> [options]", MCP_HTTP_HELP, POLICY_HELP, CLUSTER_HELP].join("\n\n")],
  ["mcp-stdio", ["Usage: agent-gateway-sdk mcp-stdio [options] -- <command> [args...]", MCP_STDIO_HELP, POLICY_HELP].join("\n\n")],
  ["tools", [TOOLS_USAGE, TOOLS_HELP].join("\n\n")],
]);

/** --help or -h among our own arguments. After "--" they belong to the MCP server's command. */
function wantsHelp(argv: string[]): boolean {
  const sep = argv.indexOf("--");
  return (sep === -1 ? argv : argv.slice(0, sep)).some((a) => a === "--help" || a === "-h");
}

function usage(): string {
  return `Mont Agent Gateway ${packageVersion()}

Usage:
  agent-gateway-sdk start [options]     run the standalone gateway proxy + admin console
  agent-gateway-sdk mcp-http --upstream <url> [options]
                                        guard an MCP server over Streamable HTTP
  agent-gateway-sdk mcp-stdio [options] -- <command> [args...]
                                        guard a local stdio MCP server (use as the command in your MCP client)
  agent-gateway-sdk tools <list|diff|approve> [options]
                                        review MCP tool definitions (pinning, rug-pull and poisoning detection)
  agent-gateway-sdk help                show this help (<command> --help shows one command's options)
  agent-gateway-sdk --version

${POLICY_HELP}

${CLUSTER_HELP}

${MCP_HTTP_HELP}

${MCP_STDIO_HELP}

${TOOLS_HELP}

${START_HELP}

Agents call the proxy at http://<host>:<port>/api/... and the request is forwarded to
<target>/api/... only if your rules allow it. Configure everything else in the browser at
http://127.0.0.1:${DEFAULT_ADMIN_PORT}/agent-admin/ (Gateway Setup tab).`;
}

function parsePort(value: string | undefined, flag: string): number | undefined {
  if (value === undefined || value === "") return undefined;
  const n = Number(value);
  if (!Number.isInteger(n) || n < 1 || n > 65535) throw new Error(`${flag} must be a port number from 1 to 65535.`);
  return n;
}

async function start(argv: string[]): Promise<void> {
  const { values } = parseArgs({
    args: argv,
    options: {
      target: { type: "string" },
      port: { type: "string" },
      host: { type: "string" },
      "admin-port": { type: "string" },
      "admin-host": { type: "string" },
      "data-dir": { type: "string" },
      monitor: { type: "boolean" },
      workers: { type: "string" },
    },
    strict: true,
  });

  const dataDir = path.resolve(values["data-dir"] ?? process.cwd());
  fs.mkdirSync(dataDir, { recursive: true });
  const rulesPath = path.join(dataDir, "rules.json");
  const configPath = path.join(dataDir, "config.json");
  const dbPath = path.join(dataDir, "logs.db");

  const savedPort = fs.existsSync(dbPath) ? await readPersistedListenPort(dbPath) : null;
  const proxyPort = parsePort(values.port, "--port") ?? parsePort(process.env.PORT, "PORT") ?? savedPort ?? DEFAULT_PROXY_PORT;
  const proxyHost = values.host ?? process.env.HOST ?? "127.0.0.1";
  const adminPort = parsePort(values["admin-port"], "--admin-port") ?? parsePort(process.env.ADMIN_PORT, "ADMIN_PORT") ?? DEFAULT_ADMIN_PORT;
  const adminHost = values["admin-host"] ?? process.env.ADMIN_HOST ?? "127.0.0.1";
  if (adminPort === proxyPort) throw new Error(`The admin port and the proxy port are both ${proxyPort}. Pick different ports.`);

  // --target wins over UPSTREAM_URL (handy in Docker); either one is saved to config.json.
  const envTarget = process.env.UPSTREAM_URL?.trim() || undefined;
  const target = values.target ?? envTarget;
  if (target !== undefined) {
    const parsed = parseTargetUrl(target, proxyPort);
    if (!parsed.ok) throw new Error(`${values.target !== undefined ? "--target" : "UPSTREAM_URL"}: ${parsed.message}`);
    const store = createConfigStore(configPath, {});
    store.save({ ...store.load(), targetUrl: parsed.url });
    console.log(`Upstream target set to ${parsed.url}${values.target === undefined ? " (from UPSTREAM_URL)" : ""}`);
  }

  const options: AgentGatewayOptions = { port: proxyPort, rulesPath, configPath, dbPath, adminPort, adminHost, ...monitorOption(values.monitor) };
  await serve({ options, host: proxyHost, adminPort, adminHost, workers: requestedWorkers(values.workers, configPath) });

  console.log("");
  console.log(`  Agents call:     http://${proxyHost}:${proxyPort}/api/...`);
  console.log(`  Admin console:   http://${adminHost}:${adminPort}/agent-admin/`);
  console.log(`  Data folder:     ${dataDir}`);
  console.log("  By using this SDK you agree to TERMS.md (see https://montweel.com).");
  console.log("");
}

/** Starts the agent-facing listener and the admin console, in this process or as a cluster. */
async function serve(o: { options: AgentGatewayOptions; host: string; adminPort: number; adminHost: string; workers: WorkerCount; mcp?: McpAppOptions }): Promise<void> {
  const label = o.mcp ? "Mont MCP proxy" : "Mont gateway proxy";
  if (o.workers.count > 1) {
    await startCluster({ ...o, label });
    return;
  }
  if (o.workers.auto) console.log("Workers: auto = 1 on this machine (a single CPU core): one process, no cluster.");
  const gateway = createAgentGateway(o.options);
  await gateway.ready;
  const servers: Server[] = [
    await listen(o.mcp ? createMcpApp(gateway, o.mcp) : createProxyApp(gateway), o.options.port!, o.host, label),
    await listen(createAdminApp(gateway), o.adminPort, o.adminHost, "Mont admin console"),
  ];
  installShutdown(servers, gateway);
}

/** --monitor overrides MONT_MODE and config.json; without the flag they decide. Never saved to disk. */
function monitorOption(flag: boolean | undefined): { mode?: "monitor" } {
  return flag ? { mode: "monitor" } : {};
}

function dataPaths(dir: string | undefined): { dataDir: string; rulesPath: string; configPath: string; dbPath: string } {
  const dataDir = path.resolve(dir ?? process.cwd());
  fs.mkdirSync(dataDir, { recursive: true });
  return { dataDir, rulesPath: path.join(dataDir, "rules.json"), configPath: path.join(dataDir, "config.json"), dbPath: path.join(dataDir, "logs.db") };
}

function waitMs(value: string | undefined): number {
  if (value === undefined) return DEFAULT_APPROVAL_WAIT_MS;
  const n = Number(value);
  if (!Number.isFinite(n) || n < 5 || n > 24 * 3600) throw new Error("--wait-seconds must be between 5 and 86400.");
  return Math.round(n * 1000);
}

async function mcpHttp(argv: string[]): Promise<void> {
  const { values } = parseArgs({
    args: argv,
    options: {
      upstream: { type: "string" },
      port: { type: "string" },
      host: { type: "string" },
      path: { type: "string" },
      "wait-seconds": { type: "string" },
      "admin-port": { type: "string" },
      "admin-host": { type: "string" },
      "data-dir": { type: "string" },
      workspace: { type: "string" },
      "server-id": { type: "string" },
      monitor: { type: "boolean" },
      workers: { type: "string" },
    },
    strict: true,
  });
  if (!values.upstream) throw new Error("mcp-http needs --upstream <url> (the real MCP server endpoint).");
  const upstream = new URL(values.upstream);
  if (upstream.protocol !== "http:" && upstream.protocol !== "https:") throw new Error("--upstream must be an http(s) URL.");
  const port = parsePort(values.port, "--port") ?? 8090;
  const host = values.host ?? "127.0.0.1";
  const adminPort = parsePort(values["admin-port"], "--admin-port") ?? parsePort(process.env.ADMIN_PORT, "ADMIN_PORT") ?? DEFAULT_ADMIN_PORT;
  const adminHost = values["admin-host"] ?? process.env.ADMIN_HOST ?? "127.0.0.1";
  if (adminPort === port) throw new Error(`The admin port and the MCP proxy port are both ${port}.`);
  const mountPath = values.path ?? "/mcp";
  if (!mountPath.startsWith("/")) throw new Error("--path must start with /.");

  const { dataDir, rulesPath, configPath, dbPath } = dataPaths(values["data-dir"]);
  await serve({
    options: { port, rulesPath, configPath, dbPath, adminPort, adminHost, ...monitorOption(values.monitor) },
    host,
    adminPort,
    adminHost,
    workers: requestedWorkers(values.workers, configPath),
    mcp: { mountPath, upstreamUrl: upstream.toString(), approvalWaitMs: waitMs(values["wait-seconds"]), workspace: values.workspace, serverId: values["server-id"] },
  });
  console.log("");
  console.log(`  MCP clients connect to: http://${host}:${port}${mountPath}   (legacy SSE clients: ${mountPath}/sse)`);
  console.log(`  Per client workspace:   http://${host}:${port}/w/<slug>${mountPath}`);
  console.log(`  Forwarding to:          ${upstream.toString()}`);
  console.log(`  Admin console:          http://${adminHost}:${adminPort}/agent-admin/`);
  console.log(`  Data folder:            ${dataDir}`);
  console.log('  Allow tools with rules like "MCP /api/mcp/tools/search_orders" (unlisted tools are blocked).');
  console.log("");
}

async function mcpStdio(argv: string[]): Promise<void> {
  // stdout carries the MCP protocol: every log line must go to stderr.
  console.log = (...args: unknown[]) => console.error(...args);
  console.info = console.log;

  const sep = argv.indexOf("--");
  if (sep === -1 || sep === argv.length - 1) throw new Error("Usage: agent-gateway-sdk mcp-stdio [options] -- <command> [args...]");
  const { values } = parseArgs({
    args: argv.slice(0, sep),
    options: {
      "wait-seconds": { type: "string" },
      "admin-port": { type: "string" },
      "admin-host": { type: "string" },
      "no-admin": { type: "boolean" },
      "data-dir": { type: "string" },
      workspace: { type: "string" },
      "server-id": { type: "string" },
      monitor: { type: "boolean" },
      workers: { type: "string" },
    },
    strict: true,
  });
  const [command, ...args] = argv.slice(sep + 1);

  const { rulesPath, configPath, dbPath } = dataPaths(values["data-dir"]);
  stdioWorkers(values.workers, configPath);
  const adminPort = parsePort(values["admin-port"], "--admin-port") ?? parsePort(process.env.ADMIN_PORT, "ADMIN_PORT") ?? DEFAULT_ADMIN_PORT;
  const adminHost = values["admin-host"] ?? process.env.ADMIN_HOST ?? "127.0.0.1";
  const gateway = createAgentGateway({ port: adminPort, rulesPath, configPath, dbPath, adminPort, adminHost, ...monitorOption(values.monitor) });
  await gateway.ready;

  const servers: Server[] = [];
  if (!values["no-admin"]) {
    try {
      servers.push(await listen(createAdminApp(gateway), adminPort, adminHost, "Mont admin console"));
    } catch (err) {
      // Another session already serves the console for this data folder; approvals still work
      // from there (and from Telegram / Slack), because they go through the shared database.
      console.error(`[mcp-stdio] admin console not started (${(err as Error).message}); using the existing one.`);
    }
  }

  const proxy = startMcpStdioProxy(gateway, {
    command,
    args,
    shell: process.platform === "win32",
    approvalWaitMs: waitMs(values["wait-seconds"]),
    agentKey: process.env.MONT_AGENT_KEY?.trim() || null,
    workspace: values.workspace ?? null,
    serverId: values["server-id"],
  });
  // Ctrl+C, a service manager's SIGTERM or a closed terminal: take the MCP server down with us.
  // (Nothing can run on SIGKILL: then the server only notices that its stdin was closed.)
  let signalCode: number | undefined;
  for (const [signal, exitCode] of [["SIGINT", 130], ["SIGTERM", 143], ["SIGHUP", 129]] as const) {
    process.on(signal, () => {
      signalCode ??= exitCode;
      setTimeout(() => process.exit(exitCode), 10_000).unref();
      proxy.stop();
    });
  }
  const exitCode = await proxy.exited;
  await Promise.all(servers.map((s) => new Promise<void>((r) => s.close(() => r()))));
  await gateway.close().catch(() => undefined);
  // Let the last protocol lines reach the client before exiting.
  process.stdout.write("", () => process.exit(signalCode ?? exitCode ?? 1));
}

async function main(): Promise<void> {
  const [command, ...rest] = process.argv.slice(2);
  if (command === "--version" || command === "-v") {
    console.log(packageVersion());
    return;
  }
  if (command === undefined || command === "help" || command === "--help" || command === "-h") {
    console.log(usage());
    return;
  }
  const help = COMMAND_HELP.get(command);
  if (help !== undefined && wantsHelp(rest)) {
    console.log(help);
    return;
  }
  if (command === "start") {
    await start(rest);
    return;
  }
  if (command === "mcp-http") {
    await mcpHttp(rest);
    return;
  }
  if (command === "mcp-stdio") {
    await mcpStdio(rest);
    return;
  }
  if (command === "tools") {
    process.exitCode = await toolsCommand(rest);
    return;
  }
  console.error(`Unknown command "${command}".\n`);
  console.log(usage());
  process.exitCode = 1;
}

process.on("unhandledRejection", (reason: unknown) => {
  console.error("Unhandled promise rejection:", reason);
});

main().catch((err: unknown) => {
  console.error(err instanceof Error ? err.message : err);
  process.exit(1);
});
