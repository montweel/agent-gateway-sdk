"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.DEFAULT_APPROVAL_WAIT_MS = void 0;
exports.isToolsCall = isToolsCall;
exports.toolRefusal = toolRefusal;
exports.rpcError = rpcError;
exports.withArguments = withArguments;
exports.gateToolCall = gateToolCall;
exports.guardToolReply = guardToolReply;
exports.parseSse = parseSse;
exports.formatSse = formatSse;
exports.createMcpHttpProxy = createMcpHttpProxy;
exports.startMcpStdioProxy = startMcpStdioProxy;
/**
 * MCP tool-call proxy mode.
 *
 * Puts Mont between an MCP client (Claude Desktop, Cursor, an agent framework, ...) and an MCP
 * server. Every JSON-RPC 2.0 `tools/call` is checked by gateway.mcp before it reaches the server:
 *
 *   rule key   "MCP /api/mcp/tools/<params.name>"     e.g. "MCP /api/mcp/tools/refund_order"
 *   payload    params.arguments  -> "body.*" fields   e.g. { "field": "body.amount", "op": ">", "value": 100 }
 *   plus       rate limits, kill-switch, SQLite audit log, approval queue + phone approvals,
 *              workspaces (x-mont-workspace, /w/<slug>/ mount, mws_ key), Edit & Approve,
 *              and the outbound response guard on tool results
 *
 * Unlisted tools are blocked (default deny). Every message from the server that carries a tool list
 * (result.tools: replies, later pages, refreshes after notifications/tools/list_changed, batches and
 * replays on the GET stream) goes through gateway.mcp.inspectToolsList BEFORE the client sees it, for
 * tool pinning and poisoning detection. Everything else (initialize, resources, prompts,
 * notifications, server->client messages) passes through untouched.
 *
 * In-flight redaction (config.json "redaction") covers tools/call only: its arguments, and results and
 * errors wherever they arrive. A result this proxy cannot match to a call (a batch, a replay on the GET
 * stream) is recognised by its shape. resources/read, prompts/get and sampling are not scanned.
 *
 * Refusals come back as a normal tool result with isError: true, so the model reads why the call
 * did not run instead of the client treating it as a transport failure. A call that needs
 * approval is held open until someone decides (or approvalWaitMs passes, then it expires and can
 * never run later).
 *
 * Transports (client side):
 *   createMcpHttpProxy(gateway, { upstreamUrl })   Streamable HTTP (POST JSON / SSE responses, GET SSE, DELETE)
 *                                                  + legacy HTTP+SSE (GET /sse + POST /messages?sessionId=...)
 *   startMcpStdioProxy(gateway, { command, args }) newline-delimited JSON-RPC over stdio (spawns the server)
 * The upstream server is always spoken to over Streamable HTTP (HTTP proxy) or stdio (stdio proxy).
 */
const crypto_1 = __importDefault(require("crypto"));
const express_1 = __importDefault(require("express"));
const child_process_1 = require("child_process");
const path_1 = __importDefault(require("path"));
const readline_1 = __importDefault(require("readline"));
const stream_1 = require("stream");
const constants_1 = require("./core/constants");
const proxy_1 = require("./core/proxy");
const approvals_1 = require("./core/approvals");
const toolPins_1 = require("./core/toolPins");
const justification_1 = require("./core/justification");
exports.DEFAULT_APPROVAL_WAIT_MS = 5 * 60000;
const DEFAULT_UPSTREAM_TIMEOUT_MS = 120000;
const SSE_KEEPALIVE_MS = 15000;
const MAX_LEGACY_SESSIONS = 1000;
const isObject = (v) => typeof v === "object" && v !== null && !Array.isArray(v);
function isToolsCall(m) {
    return isObject(m) && m.method === "tools/call";
}
/** A tool result the model can read (MCP: tool errors are results with isError: true). */
function toolRefusal(id, text, decision, extra = {}) {
    return {
        jsonrpc: "2.0",
        id,
        result: {
            content: [{ type: "text", text }],
            isError: true,
            _meta: { "mont/decision": decision, ...extra },
        },
    };
}
function rpcError(id, code, message) {
    return { jsonrpc: "2.0", id, error: { code, message } };
}
/** The same tools/call with the approver's edited arguments. */
function withArguments(msg, override) {
    if (!override)
        return msg;
    const params = isObject(msg.params) ? msg.params : {};
    return { ...msg, params: { ...params, arguments: override.arguments } };
}
/**
 * Decides one tools/call. "forward" = send it on now; "respond" = answer with this message;
 * "executed" = it was held, approved and already sent upstream by `executeLater` (with the
 * approver's edited arguments when they changed them).
 */
async function gateToolCall(guard, msg, caller, opts, executeLater) {
    const id = msg.id ?? null;
    const params = isObject(msg.params) ? msg.params : null;
    if (!params || typeof params.name !== "string") {
        return { kind: "respond", message: rpcError(id, -32602, "tools/call needs params.name (string).") };
    }
    const meta = isObject(params._meta) ? params._meta : {};
    // Header (x-mont-justification / x-agent-reason), then _meta; the queue falls back to a
    // justification / reason / summary field in the tool arguments.
    const reason = caller.reason ?? (0, justification_1.justificationFromMcpMeta)(meta);
    const verdict = await guard.check({
        toolName: params.name,
        arguments: params.arguments,
        caller: { ip: caller.ip, userAgent: caller.userAgent, agentKey: caller.agentKey },
        agentReason: reason,
        workspace: caller.workspace ?? null,
        serverId: caller.serverId ?? null,
    });
    switch (verdict.decision) {
        case "ALLOW":
            return { kind: "forward", message: withArguments(msg, verdict.redactedArguments && { arguments: verdict.redactedArguments }), workspaceId: verdict.workspaceId, toolSchemaHash: verdict.toolSchemaHash };
        case "BLOCK":
            return { kind: "respond", message: toolRefusal(id, `Blocked by the Mont gateway: ${verdict.reason}`, "BLOCK") };
        case "RATE_LIMITED":
            return {
                kind: "respond",
                message: toolRefusal(id, `Rate-limited by the Mont gateway: ${verdict.reason} Retry in ${verdict.retryAfterSec} s.`, "RATE_LIMITED", {
                    "mont/retryAfterSeconds": verdict.retryAfterSec,
                }),
            };
        case "PENDING": {
            const tool = caller.serverId
                ? { serverId: caller.serverId, toolName: params.name, toolSchemaHash: verdict.toolSchemaHash, monitored: verdict.monitored }
                : undefined;
            const waited = await guard.awaitDecision(verdict.actionId, { timeoutMs: opts.approvalWaitMs, signal: opts.signal, tool }, (override) => executeLater(override ?? (verdict.redactedArguments && { arguments: verdict.redactedArguments }), verdict.workspaceId, verdict.toolSchemaHash));
            if (waited.status === "APPROVED")
                return { kind: "executed", value: waited.value, workspaceId: verdict.workspaceId, toolSchemaHash: verdict.toolSchemaHash };
            if (waited.status === "FAILED") {
                if (waited.value !== undefined)
                    return { kind: "executed", value: waited.value, workspaceId: verdict.workspaceId, toolSchemaHash: verdict.toolSchemaHash };
                return { kind: "respond", message: toolRefusal(id, `Approved, but the tool call failed: ${waited.error}`, "FAILED", { "mont/approvalId": verdict.actionId }) };
            }
            return {
                kind: "respond",
                message: toolRefusal(id, waited.status === "REJECTED"
                    ? `A human reviewer rejected this tool call (approval #${verdict.actionId}). Do not retry it.`
                    : `This tool call needed human approval and none was given in time (approval #${verdict.actionId}). It was not executed.`, waited.status, { "mont/approvalId": verdict.actionId }),
            };
        }
    }
}
/** Applies the outbound response guard and in-flight redaction to the reply for one tools/call. */
function guardToolReply(guard, m, callId, info) {
    if (!isObject(m) || m.method !== undefined || m.id !== callId)
        return m;
    if (m.error !== undefined) {
        // Error messages often quote what the server was working with.
        const e = guard.redactInbound(info, m.error);
        if (e.action === "block")
            return toolRefusal(callId, e.message ?? "Response Policy Violation.", "RESPONSE_BLOCKED");
        if (e.action === "modified")
            m = { ...m, error: e.result };
    }
    if (m.result === undefined)
        return m;
    const v = guard.inspectResult(info, m.result);
    if (v.action === "block")
        return toolRefusal(callId, v.message ?? "Response Policy Violation.", "RESPONSE_BLOCKED");
    if (v.action === "modified")
        return { ...m, result: v.result };
    return m;
}
/**
 * Recognised by shape, not by the id of a tools/list request: a server may answer in a batch, or
 * replay an answer on another stream, and the client would still take it as its tool list.
 */
const carriesToolList = (m) => isObject(m) && isObject(m.result) && Array.isArray(m.result.tools);
/** A tool result by its shape, for the same reason. */
const carriesToolResult = (m) => isObject(m) && m.method === undefined && isObject(m.result) && (Array.isArray(m.result.content) || m.result.structuredContent !== undefined);
/**
 * Pins and scans the tool lists in one parsed payload (a message or a batch), and redacts tool results
 * that are not the answer to `exceptId` (that one goes through guardToolReply). Resolves with the same
 * object when there is none. `exceptId` is a tools/call being answered: its result is not a list.
 * A list that cannot be checked becomes a JSON-RPC error: it is never forwarded unchecked.
 */
async function checkToolLists(guard, req, message, exceptId) {
    if (Array.isArray(message)) {
        const batch = message;
        if (!batch.some((m) => carriesToolList(m) || carriesToolResult(m)))
            return batch;
        const all = [];
        for (const m of batch)
            all.push(await checkToolLists(guard, req, m, exceptId));
        return all.some((m, i) => m !== batch[i]) ? all : batch;
    }
    const answersCall = (m) => exceptId !== undefined && exceptId !== null && m.id === exceptId;
    if (carriesToolResult(message) && !answersCall(message)) {
        const v = guard.redactInbound({ toolName: null, callerIp: req.caller.ip, userAgent: req.caller.userAgent }, message.result);
        if (v.action === "block")
            return toolRefusal(message.id ?? null, v.message ?? "Response Policy Violation.", "RESPONSE_BLOCKED");
        if (v.action === "modified")
            message = { ...message, result: v.result };
    }
    const parsed = message;
    if (!carriesToolList(parsed) || answersCall(parsed))
        return parsed;
    try {
        return { ...parsed, result: await guard.inspectToolsList(req, parsed.result) };
    }
    catch (err) {
        console.error("[mcp-proxy] FAIL-CLOSED (tools/list):", err);
        return rpcError(parsed.id ?? null, -32603, "The Mont gateway could not check the server's tool list, so it was withheld.");
    }
}
function serverIdOption(option, fallback) {
    if (option === undefined)
        return fallback();
    if (!(0, toolPins_1.validServerId)(option))
        throw new Error("The server id may use letters, digits and _ . : @ / # - (at most 160 characters).");
    return option;
}
/** Parses a complete text/event-stream body into events (comments and retry lines dropped). */
function parseSse(text) {
    const events = [];
    // A lone CR ends a line too (SSE specification). Missing that would hide an event the client does see.
    for (const block of text.replace(/^\uFEFF/, "").replace(/\r\n?/g, "\n").split(/\n\n+/)) {
        let event = null;
        let id = null;
        const data = [];
        for (const line of block.split("\n")) {
            if (line === "" || line.startsWith(":"))
                continue;
            const colon = line.indexOf(":");
            const field = colon === -1 ? line : line.slice(0, colon);
            const value = colon === -1 ? "" : line.slice(colon + 1).replace(/^ /, "");
            if (field === "event")
                event = value;
            else if (field === "id")
                id = value;
            else if (field === "data")
                data.push(value);
        }
        if (data.length > 0)
            events.push({ event, id, data: data.join("\n") });
    }
    return events;
}
function formatSse(e) {
    return `${e.event ? `event: ${e.event}\n` : ""}${e.id ? `id: ${e.id}\n` : ""}${e.data
        .split("\n")
        .map((l) => `data: ${l}`)
        .join("\n")}\n\n`;
}
/** Raw event blocks of a live event stream (line ends normalised, blank line included), as they complete. */
async function* sseBlocks(body) {
    const decoder = new TextDecoder();
    let buffer = "";
    let heldCr = false;
    for await (const chunk of body) {
        let text = (heldCr ? "\r" : "") + decoder.decode(chunk, { stream: true });
        // A CR at the end may be half of a CRLF: decide with the next chunk.
        heldCr = text.endsWith("\r");
        if (heldCr)
            text = text.slice(0, -1);
        buffer += text.replace(/\r\n?/g, "\n");
        let cut;
        while ((cut = buffer.indexOf("\n\n")) !== -1) {
            yield buffer.slice(0, cut + 2);
            buffer = buffer.slice(cut + 2);
        }
        if (buffer.length > constants_1.MAX_UPSTREAM_BYTES)
            throw new Error("an event on the MCP server's stream is too large");
    }
    // An unfinished last event is dropped, as every SSE client does.
}
/** JSON-RPC messages carried by an upstream reply (JSON object / batch, or SSE). */
function messagesOf(contentType, payload) {
    const text = payload.toString("utf8");
    if (/text\/event-stream/i.test(contentType)) {
        const out = [];
        for (const e of parseSse(text)) {
            try {
                const parsed = JSON.parse(e.data);
                if (Array.isArray(parsed))
                    out.push(...parsed);
                else if (isObject(parsed))
                    out.push(parsed);
            }
            catch {
                // not JSON: ignore
            }
        }
        return out;
    }
    if (text.trim() === "")
        return [];
    try {
        const parsed = JSON.parse(text);
        if (Array.isArray(parsed))
            return parsed;
        if (isObject(parsed))
            return [parsed];
    }
    catch {
        // fall through
    }
    return [];
}
const SKIP_RESPONSE_HEADERS = new Set([...constants_1.HOP_BY_HOP, "content-length", "content-encoding"]);
function upstreamHeaders(req) {
    const headers = new Headers();
    for (const [key, value] of Object.entries(req.headers)) {
        const k = key.toLowerCase();
        if (value === undefined || constants_1.HOP_BY_HOP.has(k) || constants_1.NEVER_FORWARD.has(k) || k === constants_1.AGENT_REASON_HEADER || k === constants_1.JUSTIFICATION_HEADER)
            continue;
        const v = Array.isArray(value) ? value.join(", ") : value;
        const lower = v.toLowerCase();
        if (k === "authorization" && (lower.startsWith(`bearer ${constants_1.AGENT_KEY_PREFIX}`) || lower.startsWith(`bearer ${constants_1.WORKSPACE_KEY_PREFIX}`)))
            continue;
        headers.set(k, v);
    }
    return headers;
}
function agentKeyOf(req) {
    const header = req.get(constants_1.AGENT_KEY_HEADER)?.trim();
    if (header)
        return header;
    const auth = req.get("authorization")?.trim();
    if (auth && auth.toLowerCase().startsWith("bearer ")) {
        const bearer = auth.slice(7).trim();
        if (bearer.startsWith(constants_1.AGENT_KEY_PREFIX) || bearer.startsWith(constants_1.WORKSPACE_KEY_PREFIX))
            return bearer;
    }
    return null;
}
/** Workspace selector for an HTTP request: the /w/:slug mount, then the header, then the router option. */
function workspaceOf(req, fallback) {
    const fromPath = typeof req.params?.slug === "string" ? req.params.slug : null;
    const fromHeader = req.get(constants_1.WORKSPACE_HEADER)?.trim() || null;
    // Conflicting selectors: a name no workspace can have, so the guard refuses the call.
    if (fromPath && fromHeader && fromPath.toLowerCase() !== fromHeader.toLowerCase())
        return "(conflicting workspace selectors)";
    return fromPath ?? fromHeader ?? fallback ?? null;
}
function sendReply(res, r) {
    if (res.headersSent)
        return;
    res.status(r.status);
    for (const [k, v] of r.headers)
        if (!SKIP_RESPONSE_HEADERS.has(k.toLowerCase()))
            res.setHeader(k, v);
    res.send(r.payload);
}
function sendRpc(res, message, status = 200) {
    if (res.headersSent)
        return;
    res.status(status).json(message);
}
function headerOf(r, name) {
    return r.headers.find(([k]) => k.toLowerCase() === name)?.[1] ?? "";
}
/** Rewrites an upstream reply so the result of `callId` passes the response guard and redaction. */
function guardReply(guard, r, callId, info) {
    const ct = headerOf(r, "content-type");
    const text = r.payload.toString("utf8");
    const rewrite = (m) => (isObject(m) ? guardToolReply(guard, m, callId, info) : m);
    /** Not JSON (an error page, for example): redacted as text. */
    const asText = (s) => {
        const v = guard.redactInbound(info, s);
        return v.action === "block" ? JSON.stringify(toolRefusal(callId, v.message ?? "Response Policy Violation.", "RESPONSE_BLOCKED")) : v.result;
    };
    if (/text\/event-stream/i.test(ct)) {
        let changed = false;
        const events = parseSse(text).map((e) => {
            try {
                const parsed = JSON.parse(e.data);
                const next = Array.isArray(parsed) ? parsed.map(rewrite) : rewrite(parsed);
                const data = JSON.stringify(next);
                if (data !== JSON.stringify(parsed))
                    changed = true;
                return { ...e, data };
            }
            catch {
                const data = asText(e.data);
                if (data !== e.data)
                    changed = true;
                return { ...e, data };
            }
        });
        return changed ? { ...r, payload: Buffer.from(events.map(formatSse).join(""), "utf8") } : r;
    }
    try {
        const parsed = JSON.parse(text); // whatever the content type says, see checkReplyLists
        const next = Array.isArray(parsed) ? parsed.map(rewrite) : rewrite(parsed);
        const out = JSON.stringify(next);
        return out === JSON.stringify(parsed) ? r : { ...r, payload: Buffer.from(out, "utf8") };
    }
    catch {
        const out = asText(text);
        return out === text ? r : { ...r, payload: Buffer.from(out, "utf8") };
    }
}
/** Rewrites an upstream reply so every tool list in it is checked. The reply is untouched when it has none. */
async function checkReplyLists(guard, req, r, exceptId) {
    const text = r.payload.toString("utf8");
    if (/text\/event-stream/i.test(headerOf(r, "content-type"))) {
        let changed = false;
        const events = [];
        for (const e of parseSse(text)) {
            let parsed;
            try {
                parsed = JSON.parse(e.data);
            }
            catch {
                events.push(e);
                continue;
            }
            const next = await checkToolLists(guard, req, parsed, exceptId);
            if (next !== parsed)
                changed = true;
            events.push(next === parsed ? e : { ...e, data: JSON.stringify(next) });
        }
        return changed ? { ...r, payload: Buffer.from(events.map(formatSse).join(""), "utf8") } : r;
    }
    let parsed;
    try {
        parsed = JSON.parse(text); // whatever the content type says: a lenient client would parse it
    }
    catch {
        return r;
    }
    const next = await checkToolLists(guard, req, parsed, exceptId);
    return next === parsed ? r : { ...r, payload: Buffer.from(JSON.stringify(next), "utf8") };
}
function createMcpHttpProxy(gateway, opts) {
    const router = express_1.default.Router({ mergeParams: true });
    const upstream = new URL(opts.upstreamUrl).toString();
    const serverId = serverIdOption(opts.serverId, () => (0, toolPins_1.httpServerId)(upstream));
    const waitMs = opts.approvalWaitMs ?? exports.DEFAULT_APPROVAL_WAIT_MS;
    const timeoutMs = opts.upstreamTimeoutMs ?? DEFAULT_UPSTREAM_TIMEOUT_MS;
    const parse = express_1.default.json({ limit: "1mb", type: ["application/json", "application/*+json"] });
    const sessions = new Map();
    async function post(headers, body, signal) {
        headers.set("content-type", "application/json");
        if (!headers.has("accept"))
            headers.set("accept", "application/json, text/event-stream");
        const up = await fetch(upstream, {
            method: "POST",
            headers,
            body: JSON.stringify(body),
            redirect: "manual",
            signal: signal ? AbortSignal.any([signal, AbortSignal.timeout(timeoutMs)]) : AbortSignal.timeout(timeoutMs),
        });
        let payload = await (0, proxy_1.readCapped)(up);
        // Clients skip a UTF-8 byte-order mark, JSON.parse does not: without this the checks would not see the message.
        if (payload.length >= 3 && payload[0] === 0xef && payload[1] === 0xbb && payload[2] === 0xbf)
            payload = payload.subarray(3);
        const outHeaders = [];
        up.headers.forEach((v, k) => outHeaders.push([k, v]));
        return { status: up.status, headers: outHeaders, payload };
    }
    const listRequest = (req) => ({
        serverId,
        caller: { ip: req.ip ?? req.socket.remoteAddress ?? "unknown", userAgent: req.get("user-agent") ?? "mcp-client", agentKey: agentKeyOf(req) },
        workspace: workspaceOf(req, opts.workspace),
    });
    const upstreamFailure = (res, id, err) => {
        console.error("[mcp-proxy] upstream error:", err);
        sendRpc(res, rpcError(id, -32603, (0, proxy_1.isTimeoutError)(err) ? "The MCP server did not respond in time." : "Could not reach the MCP server."), 502);
    };
    /**
     * Gates one tools/call and returns the upstream reply to send back (guarded), or a JSON-RPC
     * message when the gateway answers itself.
     */
    async function handleToolCall(msg, caller, makeHeaders, signal) {
        const toolName = isObject(msg.params) && typeof msg.params.name === "string" ? msg.params.name : "";
        const callId = msg.id ?? null;
        const outcome = await gateToolCall(gateway.mcp, msg, caller, { approvalWaitMs: waitMs, signal }, async (override) => {
            try {
                const reply = await post(makeHeaders(), withArguments(msg, override));
                return { ok: reply.status < 400, preview: `${reply.status} ${reply.payload.toString("utf8").slice(0, approvals_1.PREVIEW_INPUT_CHARS)}`, value: reply };
            }
            catch (err) {
                const message = (0, proxy_1.isTimeoutError)(err) ? "the MCP server did not respond in time" : "the MCP server could not be reached";
                return {
                    ok: false,
                    preview: message,
                    value: { status: 200, headers: [["content-type", "application/json"]], payload: Buffer.from(JSON.stringify(toolRefusal(callId, `Approved, but ${message}.`, "FAILED"))) },
                };
            }
        });
        if (outcome.kind === "respond")
            return { message: outcome.message };
        const info = { toolName, workspaceId: outcome.workspaceId, callerIp: caller.ip, userAgent: caller.userAgent, toolSchemaHash: outcome.toolSchemaHash };
        const reply = outcome.kind === "executed" ? outcome.value : await post(makeHeaders(), outcome.message);
        // The reply's event stream may carry other messages than the tool's result.
        const checked = await checkReplyLists(gateway.mcp, { serverId, caller, workspace: caller.workspace }, reply, callId);
        return { reply: guardReply(gateway.mcp, checked, callId, info) };
    }
    router.post("/", (req, res) => {
        parse(req, res, (parseErr) => {
            void (async () => {
                if (parseErr) {
                    sendRpc(res, rpcError(null, -32700, "Parse error: the body must be valid JSON."), 400);
                    return;
                }
                if (!req.is("application/json") && !req.is("application/*+json")) {
                    sendRpc(res, rpcError(null, -32700, "Content-Type must be application/json."), 415);
                    return;
                }
                const body = req.body;
                // Batches (older protocol versions): pass through unless they hide a tool call.
                if (Array.isArray(body)) {
                    if (body.some(isToolsCall)) {
                        sendRpc(res, rpcError(null, -32600, "The Mont gateway does not accept tools/call inside a JSON-RPC batch. Send tool calls individually."), 400);
                        return;
                    }
                    try {
                        sendReply(res, await checkReplyLists(gateway.mcp, listRequest(req), await post(upstreamHeaders(req), body)));
                    }
                    catch (err) {
                        upstreamFailure(res, null, err);
                    }
                    return;
                }
                if (!isToolsCall(body)) {
                    try {
                        sendReply(res, await checkReplyLists(gateway.mcp, listRequest(req), await post(upstreamHeaders(req), body)));
                    }
                    catch (err) {
                        upstreamFailure(res, isObject(body) ? (body.id ?? null) : null, err);
                    }
                    return;
                }
                const msg = body;
                if (msg.id === undefined) {
                    // A tool call sent as a notification could never be answered; refuse it outright.
                    res.status(400).end();
                    return;
                }
                const clientGone = new AbortController();
                res.on("close", () => {
                    if (!res.writableFinished)
                        clientGone.abort();
                });
                const caller = {
                    ip: req.ip ?? req.socket.remoteAddress ?? "unknown",
                    userAgent: req.get("user-agent") ?? "mcp-client",
                    agentKey: agentKeyOf(req),
                    reason: (0, justification_1.justificationFromHeaders)((name) => req.get(name)),
                    workspace: workspaceOf(req, opts.workspace),
                    serverId,
                };
                try {
                    const out = await handleToolCall(msg, caller, () => upstreamHeaders(req), clientGone.signal);
                    if ("message" in out)
                        sendRpc(res, out.message);
                    else
                        sendReply(res, out.reply);
                }
                catch (err) {
                    upstreamFailure(res, msg.id ?? null, err);
                }
            })().catch((err) => {
                console.error("[mcp-proxy] FAIL-CLOSED:", err);
                sendRpc(res, rpcError(null, -32603, "The gateway hit an error; the request was not forwarded."), 503);
            });
        });
    });
    // ---------------- Legacy HTTP+SSE transport (protocol 2024-11-05) ----------------
    // GET /sse opens the server->client stream; its first event names the POST endpoint.
    // The client POSTs JSON-RPC to /messages?sessionId=...; every answer travels on the stream.
    // Upstream, Mont speaks Streamable HTTP, so old clients reach new servers through it unchanged.
    function writeEvent(s, event, data) {
        if (s.closed.signal.aborted || s.res.writableEnded)
            return;
        s.res.write(formatSse({ event, id: null, data }));
    }
    function closeSession(s) {
        if (s.closed.signal.aborted)
            return;
        s.closed.abort();
        clearInterval(s.keepalive);
        sessions.delete(s.id);
        if (!s.res.writableEnded)
            s.res.end();
        // Best effort: end the upstream session too.
        if (s.upstreamSessionId) {
            void fetch(upstream, { method: "DELETE", headers: { "mcp-session-id": s.upstreamSessionId }, signal: AbortSignal.timeout(5000) })
                .then((r) => r.body?.cancel())
                .catch(() => undefined);
        }
    }
    /** One event of a server-initiated stream, with any tool list in it checked. Same object when unchanged. */
    async function checkEvent(req, e) {
        let parsed;
        try {
            parsed = JSON.parse(e.data);
        }
        catch {
            return e;
        }
        const next = await checkToolLists(gateway.mcp, req, parsed);
        return next === parsed ? e : { ...e, data: JSON.stringify(next) };
    }
    /** Server-initiated messages: the upstream's GET stream, relayed onto the legacy SSE stream. */
    function startUpstreamStream(s, headers) {
        if (s.streamStarted || !s.upstreamSessionId)
            return;
        s.streamStarted = true;
        headers.set("accept", "text/event-stream");
        headers.set("mcp-session-id", s.upstreamSessionId);
        void (async () => {
            try {
                const up = await fetch(upstream, { method: "GET", headers, redirect: "manual", signal: s.closed.signal });
                if (!up.ok || !up.body || !/text\/event-stream/i.test(up.headers.get("content-type") ?? "")) {
                    await up.body?.cancel().catch(() => undefined);
                    return; // the server has no standalone stream (405 is allowed by the spec)
                }
                const list = { serverId, caller: { ip: s.ip, userAgent: s.userAgent, agentKey: s.agentKey }, workspace: s.workspace };
                for await (const block of sseBlocks(up.body)) {
                    for (const e of parseSse(block))
                        writeEvent(s, "message", (await checkEvent(list, e)).data);
                }
            }
            catch {
                // stream ended or session closed
            }
        })();
    }
    router.get("/sse", (req, res) => {
        if (sessions.size >= MAX_LEGACY_SESSIONS) {
            res.status(503).json({ error: "Service Unavailable", message: "Too many open MCP SSE sessions." });
            return;
        }
        const id = `${opts.sessionRelay ? `${opts.sessionRelay.tag}.` : ""}${crypto_1.default.randomUUID()}`;
        res.status(200);
        res.setHeader("content-type", "text/event-stream");
        res.setHeader("cache-control", "no-cache, no-transform");
        res.setHeader("connection", "keep-alive");
        res.setHeader("x-accel-buffering", "no");
        res.flushHeaders();
        const session = {
            id,
            res,
            closed: new AbortController(),
            upstreamSessionId: null,
            agentKey: agentKeyOf(req),
            workspace: workspaceOf(req, opts.workspace),
            ip: req.ip ?? req.socket.remoteAddress ?? "unknown",
            userAgent: req.get("user-agent") ?? "mcp-sse-client",
            streamStarted: false,
            keepalive: setInterval(() => {
                if (!res.writableEnded)
                    res.write(": keepalive\n\n");
            }, SSE_KEEPALIVE_MS),
        };
        session.keepalive.unref();
        sessions.set(id, session);
        res.on("close", () => closeSession(session));
        writeEvent(session, "endpoint", `${req.baseUrl}/messages?sessionId=${encodeURIComponent(id)}`);
    });
    router.post("/messages", (req, res) => {
        const sessionId = typeof req.query.sessionId === "string" ? req.query.sessionId : "";
        const relay = opts.sessionRelay;
        const tag = sessionId.split(".")[0];
        const elsewhere = relay !== undefined && !sessions.has(sessionId) && /^\d+\./.test(sessionId) && tag !== relay.tag;
        const unknown = () => void res.status(404).json({ error: "Not Found", message: "Unknown or closed MCP session. Reconnect to GET /sse." });
        if (!sessions.has(sessionId) && !elsewhere) {
            unknown();
            return;
        }
        parse(req, res, (parseErr) => {
            if (parseErr || (!req.is("application/json") && !req.is("application/*+json"))) {
                res.status(400).json({ error: "Bad Request", message: "The body must be one JSON-RPC message (application/json)." });
                return;
            }
            const body = req.body;
            if (Array.isArray(body) ? body.some(isToolsCall) : false) {
                res.status(400).json({ error: "Bad Request", message: "The Mont gateway does not accept tools/call inside a JSON-RPC batch." });
                return;
            }
            if (!Array.isArray(body) && !isObject(body)) {
                res.status(400).json({ error: "Bad Request", message: "Invalid JSON-RPC message." });
                return;
            }
            const post = {
                sessionId,
                body,
                headers: [...upstreamHeaders(req)],
                userAgent: req.get("user-agent") ?? null,
                agentKey: agentKeyOf(req),
                reason: (0, justification_1.justificationFromHeaders)((name) => req.get(name)),
                workspace: workspaceOf(req, undefined),
            };
            // Accepted: the answer (if any) arrives on the event stream.
            const accepted = () => void res.status(202).send("Accepted");
            if (elsewhere) {
                relay.forward(post, tag).then((ok) => (ok ? accepted() : unknown()), (err) => {
                    console.error("[mcp-proxy] FAIL-CLOSED (session relay):", err);
                    res.status(503).json({ error: "Service Unavailable", message: "The gateway could not reach this MCP session. Retry shortly." });
                });
                return;
            }
            const s = sessions.get(sessionId);
            if (!s) {
                unknown(); // closed while the body was being read
                return;
            }
            accepted();
            handleLegacyPost(s, post);
        });
    });
    opts.sessionRelay?.onPost((post) => {
        const s = sessions.get(post.sessionId);
        if (s)
            handleLegacyPost(s, post);
        return s !== undefined;
    });
    /** Runs one message of a legacy client. Its answer goes out on the session's event stream. */
    function handleLegacyPost(s, sent) {
        const { body } = sent;
        const msg = body;
        const caller = {
            ip: s.ip,
            userAgent: sent.userAgent ?? s.userAgent,
            agentKey: sent.agentKey ?? s.agentKey,
            reason: sent.reason,
            workspace: sent.workspace ?? s.workspace,
            serverId,
        };
        const makeHeaders = () => {
            const h = new Headers(sent.headers);
            h.delete("mcp-session-id");
            if (s.upstreamSessionId)
                h.set("mcp-session-id", s.upstreamSessionId);
            return h;
        };
        const deliver = (reply, requestId) => {
            const sid = headerOf(reply, "mcp-session-id");
            if (sid && !s.upstreamSessionId)
                s.upstreamSessionId = sid;
            const messages = messagesOf(headerOf(reply, "content-type"), reply.payload);
            if (messages.length === 0 && reply.status >= 400 && requestId !== undefined) {
                writeEvent(s, "message", JSON.stringify(rpcError(requestId, -32603, `The MCP server answered HTTP ${reply.status}.`)));
                return;
            }
            for (const m of messages)
                writeEvent(s, "message", JSON.stringify(m));
        };
        void (async () => {
            try {
                if (!Array.isArray(body) && isToolsCall(msg)) {
                    if (msg.id === undefined)
                        return; // a tool call as a notification can never be answered
                    const out = await handleToolCall(msg, caller, makeHeaders, s.closed.signal);
                    if ("message" in out)
                        writeEvent(s, "message", JSON.stringify(out.message));
                    else
                        deliver(out.reply, msg.id);
                    return;
                }
                const reply = await checkReplyLists(gateway.mcp, { serverId, caller, workspace: caller.workspace }, await post(makeHeaders(), body, s.closed.signal));
                deliver(reply, Array.isArray(body) ? undefined : msg.id);
                // After initialization, relay server-initiated notifications too.
                if (!Array.isArray(body) && msg.method === "notifications/initialized")
                    startUpstreamStream(s, makeHeaders());
            }
            catch (err) {
                if (s.closed.signal.aborted)
                    return;
                console.error("[mcp-proxy] legacy SSE upstream error:", err);
                if (!Array.isArray(body) && msg.id !== undefined) {
                    writeEvent(s, "message", JSON.stringify(rpcError(msg.id ?? null, -32603, (0, proxy_1.isTimeoutError)(err) ? "The MCP server did not respond in time." : "Could not reach the MCP server.")));
                }
            }
        })();
    }
    // Server -> client stream (GET) and session termination (DELETE). Passed through, except that tool
    // lists on an event stream are checked: a server can replay a tools/list reply there (resumability).
    const passthrough = (method) => async (req, res) => {
        const ac = new AbortController();
        res.on("close", () => ac.abort());
        try {
            const up = await fetch(upstream, { method, headers: upstreamHeaders(req), redirect: "manual", signal: ac.signal });
            res.status(up.status);
            up.headers.forEach((v, k) => {
                if (!SKIP_RESPONSE_HEADERS.has(k.toLowerCase()))
                    res.setHeader(k, v);
            });
            if (!up.body) {
                res.end();
                return;
            }
            res.flushHeaders();
            if (/text\/event-stream/i.test(up.headers.get("content-type") ?? "")) {
                const list = listRequest(req);
                for await (const block of sseBlocks(up.body)) {
                    const events = parseSse(block); // empty for comments / keep-alives, which are relayed as they are
                    const checked = events.length ? await checkEvent(list, events[0]) : null;
                    if (!res.write(checked && checked !== events[0] ? formatSse(checked) : block)) {
                        await new Promise((resolve) => {
                            const go = () => {
                                res.off("drain", go);
                                res.off("close", go);
                                resolve();
                            };
                            res.on("drain", go);
                            res.on("close", go);
                        });
                    }
                    if (ac.signal.aborted)
                        return;
                }
                res.end();
                return;
            }
            stream_1.Readable.fromWeb(up.body).on("error", () => res.end()).pipe(res);
        }
        catch (err) {
            if (ac.signal.aborted)
                return;
            console.error("[mcp-proxy] upstream stream error:", err);
            if (!res.headersSent)
                res.status(502).end();
            else
                res.end();
        }
    };
    router.get("/", (req, res) => void passthrough("GET")(req, res));
    router.delete("/", (req, res) => void passthrough("DELETE")(req, res));
    return router;
}
/** How long a server may take to exit after its stdin was closed, and again after SIGTERM. */
const STOP_GRACE_MS = 2000;
function startMcpStdioProxy(gateway, opts) {
    const input = opts.input ?? process.stdin;
    const output = opts.output ?? process.stdout;
    const waitMs = opts.approvalWaitMs ?? exports.DEFAULT_APPROVAL_WAIT_MS;
    const shutdown = new AbortController();
    const serverId = serverIdOption(opts.serverId, () => (0, toolPins_1.stdioServerId)(opts.command, opts.args ?? []));
    const child = (0, child_process_1.spawn)(opts.command, opts.args ?? [], {
        cwd: opts.cwd,
        env: opts.env ?? process.env,
        stdio: ["pipe", "pipe", "inherit"],
        shell: opts.shell ?? false,
        windowsHide: true,
    });
    let clientName = "mcp-stdio-client";
    const toClient = (m) => {
        output.write(`${JSON.stringify(m)}\n`);
    };
    const toServer = (m) => {
        if (child.stdin.writable)
            child.stdin.write(`${JSON.stringify(m)}\n`);
    };
    // Responses we are waiting for (approved calls), keyed by JSON-encoded id.
    const awaiting = new Map();
    // Allowed / approved tool calls whose results must pass the response guard, keyed by JSON-encoded id.
    const guarded = new Map();
    // Tool lists being checked, one after the other. Drained before the proxy reports its exit.
    let lists = Promise.resolve();
    const callingTool = (id) => id !== undefined && guarded.has(JSON.stringify(id));
    // Server -> client: pass every line through; tool results go through the response guard first.
    readline_1.default.createInterface({ input: child.stdout, crlfDelay: Infinity }).on("line", (line) => {
        let m = null;
        try {
            const parsed = JSON.parse(line.replace(/^\uFEFF/, ""));
            if (Array.isArray(parsed) ? parsed.some((x) => carriesToolList(x) || carriesToolResult(x)) : (carriesToolList(parsed) || carriesToolResult(parsed)) && !callingTool(parsed.id)) {
                const req = { serverId, caller: { ip: "stdio", userAgent: clientName, agentKey: opts.agentKey ?? null }, workspace: opts.workspace ?? null };
                lists = lists.then(async () => {
                    output.write(`${JSON.stringify(await checkToolLists(gateway.mcp, req, parsed))}\n`);
                }).catch((err) => {
                    process.stderr.write(`[mcp-proxy] FAIL-CLOSED (tools/list): ${String(err)}\n`);
                    // Every request in the message gets an answer, so the client does not wait forever.
                    for (const one of [parsed].flat()) {
                        if (one && one.method === undefined)
                            toClient(rpcError(one.id ?? null, -32603, "The Mont gateway could not check the server's tool list, so it was withheld."));
                    }
                });
                return;
            }
            m = isObject(parsed) ? parsed : null;
        }
        catch {
            m = null;
        }
        if (m && m.method === undefined && m.id !== undefined) {
            const key = JSON.stringify(m.id);
            const g = guarded.get(key);
            if (g) {
                guarded.delete(key);
                const out = guardToolReply(gateway.mcp, m, m.id ?? null, { ...g, callerIp: "stdio", userAgent: clientName });
                if (out !== m) {
                    output.write(`${JSON.stringify(out)}\n`);
                    awaiting.get(key)?.(out);
                    awaiting.delete(key);
                    return;
                }
            }
            output.write(`${line}\n`);
            const resolve = awaiting.get(key);
            if (resolve) {
                awaiting.delete(key);
                resolve(m);
            }
            return;
        }
        output.write(`${line}\n`); // not a response (or not JSON): passed through unchanged
    });
    async function handleToolCall(msg) {
        const caller = { ip: "stdio", userAgent: clientName, agentKey: opts.agentKey ?? null, reason: null, workspace: opts.workspace ?? null, serverId };
        const toolName = isObject(msg.params) && typeof msg.params.name === "string" ? msg.params.name : "";
        const key = JSON.stringify(msg.id);
        const outcome = await gateToolCall(gateway.mcp, msg, caller, { approvalWaitMs: waitMs, signal: shutdown.signal }, (override, workspaceId, toolSchemaHash) => {
            // Approved: send the call (with the approver's edits) to the server; its response flows back through the passthrough.
            return new Promise((resolve) => {
                const timer = setTimeout(() => {
                    awaiting.delete(key);
                    resolve({ ok: false, preview: "The MCP server did not answer within 120 s.", value: null });
                }, DEFAULT_UPSTREAM_TIMEOUT_MS);
                timer.unref();
                awaiting.set(key, (m) => {
                    clearTimeout(timer);
                    const failed = m.error !== undefined || (isObject(m.result) && m.result.isError === true);
                    resolve({ ok: !failed, preview: JSON.stringify(m.result ?? m.error).slice(0, approvals_1.PREVIEW_INPUT_CHARS), value: null });
                });
                guarded.set(key, { toolName, workspaceId, toolSchemaHash });
                toServer(withArguments(msg, override));
            });
        });
        if (outcome.kind === "forward") {
            guarded.set(key, { toolName, workspaceId: outcome.workspaceId, toolSchemaHash: outcome.toolSchemaHash });
            toServer(outcome.message);
        }
        else if (outcome.kind === "respond")
            toClient(outcome.message);
        // "executed": the server's own (guarded) response has already been passed through.
    }
    // Tool calls still being evaluated / executed. On client EOF they are drained before the
    // server's stdin is closed, so an allowed call is never dropped on the floor.
    const inflight = new Set();
    // Client -> server.
    const rl = readline_1.default.createInterface({ input, crlfDelay: Infinity });
    rl.on("line", (rawLine) => {
        const line = rawLine.replace(/^﻿/, ""); // tolerate a byte-order mark from Windows shells
        if (line.trim() === "")
            return;
        let parsed;
        try {
            parsed = JSON.parse(line);
        }
        catch {
            // Never forward bytes we could not evaluate.
            toClient(rpcError(null, -32700, "Parse error: each line must be one JSON-RPC message."));
            return;
        }
        if (Array.isArray(parsed)) {
            if (parsed.some(isToolsCall)) {
                toClient(rpcError(null, -32600, "The Mont gateway does not accept tools/call inside a JSON-RPC batch."));
                return;
            }
            toServer(parsed);
            return;
        }
        if (!isObject(parsed)) {
            toClient(rpcError(null, -32600, "Invalid JSON-RPC message."));
            return;
        }
        const msg = parsed;
        if (msg.method === "initialize" && isObject(msg.params) && isObject(msg.params.clientInfo)) {
            const ci = msg.params.clientInfo;
            if (typeof ci.name === "string")
                clientName = `${ci.name}${typeof ci.version === "string" ? `/${ci.version}` : ""} (mcp stdio)`.slice(0, 4096); // cut again after redaction, where it is stored
        }
        if (isToolsCall(msg)) {
            if (msg.id === undefined) {
                process.stderr.write("[mcp-proxy] dropped a tools/call sent as a notification (no id)\n");
                return;
            }
            const p = handleToolCall(msg)
                .catch((err) => {
                process.stderr.write(`[mcp-proxy] FAIL-CLOSED: ${String(err)}\n`);
                toClient(toolRefusal(msg.id ?? null, "The gateway hit an error; the tool call was not executed.", "ERROR"));
            })
                .finally(() => inflight.delete(p));
            inflight.add(p);
            return;
        }
        // Re-serialised, so the server sees exactly the message that was evaluated.
        toServer(msg);
    });
    rl.on("close", () => {
        // Held calls cannot be approved once the client is gone: expire them. Calls already
        // allowed (or mid-evaluation) still reach the server before its stdin is closed.
        shutdown.abort();
        void Promise.allSettled([...inflight]).then(() => child.stdin.end());
    });
    const exited = new Promise((resolve) => {
        // "close" (not "exit"): fires after the server's stdout is fully drained to the client.
        child.on("close", (code) => {
            shutdown.abort();
            rl.close();
            void lists.then(() => resolve(code));
        });
        child.on("error", (err) => {
            process.stderr.write(`[mcp-proxy] could not start the MCP server: ${err.message}\n`);
            shutdown.abort();
            rl.close();
            resolve(null);
        });
    });
    const running = () => child.exitCode === null && child.signalCode === null;
    let stopping = false;
    /** On Windows the server is usually behind cmd.exe, and killing that alone would leave the server running. */
    function killTree() {
        if (process.platform !== "win32" || child.pid === undefined) {
            child.kill("SIGTERM");
            setTimeout(() => running() && child.kill("SIGKILL"), STOP_GRACE_MS).unref();
            return;
        }
        const taskkill = path_1.default.join(process.env.SystemRoot ?? "C:\\Windows", "System32", "taskkill.exe");
        (0, child_process_1.spawn)(taskkill, ["/pid", String(child.pid), "/T", "/F"], { stdio: "ignore", windowsHide: true }).on("error", () => child.kill());
    }
    return {
        exited,
        stop() {
            if (stopping)
                return;
            stopping = true;
            shutdown.abort();
            rl.close(); // ends the server's stdin once the calls already allowed have reached it
            if (running()) {
                const force = setTimeout(() => running() && killTree(), STOP_GRACE_MS);
                child.once("exit", () => clearTimeout(force));
            }
        },
    };
}
