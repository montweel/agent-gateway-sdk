import type { Request, Response } from "express";
import { Readable } from "stream";
import { StringDecoder } from "string_decoder";
import { HOP_BY_HOP, NEVER_FORWARD } from "./constants";
import type { GatewayContext } from "./context";
import { guardHostResponse, watchHostResponse } from "./hostResponse";
import type { EventFilter, HostPlan } from "./hostResponse";
import type { Audit, Caller } from "./pendingQueue";
import type { HeaderEdits, ResponseHeaders, ResponseInspector } from "./proxy";
import { describeFindings, inspectResponseBody } from "./responseGuard";
import type { PolicyMode } from "./types";
import {
  attempt,
  decodeText,
  decodedForms,
  decompress,
  describeWireFindings,
  headerSafe,
  isBinaryType,
  judge,
  redactFormText,
  redactUrlQuery,
  scanBodyBytes,
  scanPairs,
} from "./wireDlp";
import type { DlpRun, DlpVerdict } from "./wireDlp";
import { WireScanError, mergeFindings, takeSseEvents } from "./wireRedactor";
import type { WireFinding, WireScan } from "./wireRedactor";

/** In-flight redaction for HTTP, both proxy and middleware mode. The rules it follows are in wireDlp.ts. */

/** Same limit as JSON bodies. */
const MAX_RAW_BODY_BYTES = 1024 * 1024;
/** Longest single event of an event stream. */
const MAX_EVENT_CHARS = 1024 * 1024;

// ---------------------------------------------------------------------------
// Requests
// ---------------------------------------------------------------------------

/** A request body express.json did not parse. */
export type RawBody =
  | { kind: "none" }
  | { kind: "text"; /** As received, still compressed if it was. */ bytes: Buffer; text: string; encode: (text: string) => Buffer }
  /** `bytes` is set when the body was read before it turned out that it cannot be scanned. */
  | { kind: "opaque"; reason: string; bytes: Buffer | null };

function readStream(req: Request, limit: number): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    const stop = (): void => {
      req.off("data", onData).off("end", onEnd).off("error", onError).off("close", onClose);
    };
    const fail = (status: number, message: string): void => {
      stop();
      req.on("error", () => undefined);
      req.resume(); // discard the rest
      reject(Object.assign(new Error(message), { status }));
    };
    const onData = (c: Buffer): void => {
      size += c.length;
      if (size > limit) fail(413, "request entity too large");
      else chunks.push(c);
    };
    const onEnd = (): void => {
      stop();
      // The stream destroys itself right after "end": restoreBody must not run before that.
      setImmediate(() => resolve(Buffer.concat(chunks)));
    };
    const onError = (): void => fail(400, "the request body could not be read");
    const onClose = (): void => fail(400, "request aborted");
    req.on("data", onData).on("end", onEnd).on("error", onError).on("close", onClose);
  });
}

/** Makes a request body that was already read readable again, so the host app's own body parsers work. */
export function restoreBody(req: Request, bytes: Buffer): void {
  Readable.call(req, { read: () => undefined });
  if (bytes.length > 0) req.push(bytes);
  req.push(null);
}

/** Reads a body that is not JSON. In monitor mode it is only read when that cannot affect the request. */
export async function readRawBody(req: Request, monitored: boolean): Promise<RawBody> {
  const type = req.headers["content-type"];
  if (/^\s*multipart\//i.test(type ?? "")) return { kind: "opaque", reason: "multipart uploads cannot be scanned", bytes: null };
  if (isBinaryType(type)) return { kind: "opaque", reason: "binary bodies cannot be scanned", bytes: null };
  const declared = Number(req.headers["content-length"] ?? Number.NaN);
  if (monitored && !(declared <= MAX_RAW_BODY_BYTES)) return { kind: "opaque", reason: "the body is too large to scan, or its size is not known", bytes: null };

  const bytes = await readStream(req, MAX_RAW_BODY_BYTES);
  if (bytes.length === 0) return { kind: "opaque", reason: "", bytes };
  try {
    const decoded = decodeText(type, await decompress(bytes, req.headers["content-encoding"], MAX_RAW_BODY_BYTES));
    // Without a declared charset, bytes that are not UTF-8 are more likely a file than text.
    if (!decoded || (!/charset/i.test(type ?? "") && decoded.text !== "" && decoded.encode("\u00e9").length === 1)) return { kind: "opaque", reason: "binary bodies cannot be scanned", bytes };
    return { kind: "text", bytes, ...decoded };
  } catch (err) {
    if (err instanceof WireScanError) return { kind: "opaque", reason: err.message, bytes };
    throw err;
  }
}

/** Never scanned: they frame the message, or stay inside the gateway. */
const STRUCTURAL = new Set(["host", "connection", "content-length", "content-type", "content-encoding", "transfer-encoding", ...HOP_BY_HOP]);

function scanHeaders(dlp: DlpRun, headers: Record<string, string | string[] | undefined>, skip: (name: string) => boolean): { edits: Record<string, string | string[]>; findings: WireFinding[] } {
  const pairs: Array<[string, string]> = [];
  const lists = new Set<string>();
  for (const [k, v] of Object.entries(headers)) {
    const name = k.toLowerCase();
    if (v === undefined || STRUCTURAL.has(name) || dlp.exemptHeaders.has(name) || skip(name)) continue;
    if (Array.isArray(v)) lists.add(name);
    for (const one of Array.isArray(v) ? v : [v]) pairs.push([name, one]);
  }
  if (pairs.length === 0) return { edits: {}, findings: [] };
  // Names are not scanned: they could not be changed without changing what the header is.
  const r = scanPairs(dlp.scanner, pairs, "header", false);
  const edits: Record<string, string | string[]> = {};
  if (r.changed) {
    const touched = new Set(pairs.filter(([, v], i) => r.values[i] !== v).map(([k]) => k));
    for (const name of touched) {
      const values = pairs.flatMap(([k, v], i) => (k !== name ? [] : [r.values[i] === v ? v : headerSafe(r.values[i])]));
      edits[name] = lists.has(name) ? values : values.join(", ");
    }
  }
  return { edits, findings: r.findings };
}

export interface RequestScan {
  verdict: DlpVerdict;
  /** Refuse with 415: the body is not something the gateway can read. */
  unsupported: boolean;
  /** Path and query to send (the query masked where needed). */
  forwardUrl: string;
  /** Changes the request in place. Call it only for verdict "redact". */
  apply: () => void;
}

/** Scans everything the agent sends: body, query values, headers and (without changing it) the path. */
export function scanRequest(ctx: GatewayContext, dlp: DlpRun, req: Request, cleanPath: string, forwardUrl: string, raw: RawBody): RequestScan {
  const lists: WireFinding[][] = [];
  let problem: string | null = null;
  let unsupported = false;
  const part = <T extends { findings: WireFinding[] }>(scan: () => T): T | null => {
    const r = attempt(scan);
    if (r.problem !== null) problem ??= r.problem;
    else lists.push(r.value.findings);
    return r.value;
  };

  let json: WireScan<unknown> | null = null;
  let rawText: string | null = null;
  if (raw.kind === "text") {
    const form = /x-www-form-urlencoded/i.test(req.headers["content-type"] ?? "");
    rawText = form
      ? (part(() => redactFormText(dlp.scanner, raw.text, "form"))?.text ?? null)
      : (part(() => dlp.scanner.text(raw.text, "$"))?.value ?? null);
  } else if (raw.kind === "opaque" && raw.reason) {
    problem = raw.reason;
    unsupported = true;
  } else if (typeof req.body === "object" && req.body !== null) {
    json = part(() => dlp.scanner.json(req.body as unknown, "$"));
  }

  const url = part(() => redactUrlQuery(dlp.scanner, forwardUrl));
  const cfg = ctx.config.load();
  const headers = part(() => scanHeaders(dlp, req.headers, (k) => NEVER_FORWARD.has(k) || k === cfg.ssoUserHeader || k === cfg.ssoRoleHeader));
  part(() => {
    let found = dlp.scanner.text(cleanPath, "path").findings;
    for (const decoded of decodedForms(cleanPath)) {
      if (found.length > 0) break;
      found = dlp.scanner.text(decoded, "path").findings;
    }
    return { findings: found.map((f) => ({ ...f, path: "path (logged masked, sent unchanged)" })) };
  });

  const apply = (): void => {
    if (json?.changed) req.body = json.value;
    if (raw.kind === "text" && rawText !== null && rawText !== raw.text) {
      raw.bytes = raw.encode(rawText);
      raw.text = rawText;
      delete req.headers["content-encoding"];
      delete req.headers["transfer-encoding"];
      req.headers["content-length"] = String(raw.bytes.length);
    }
    for (const [name, value] of Object.entries(headers?.edits ?? {})) {
      req.headers[name] = value;
      // A repeated header is one joined value in req.headers, but several raw ones. Their number must
      // stay the same: Node keeps count of them for headersDistinct.
      const at: number[] = [];
      for (let i = 0; i + 1 < req.rawHeaders.length; i += 2) if (req.rawHeaders[i].toLowerCase() === name) at.push(i + 1);
      const joined = [value].flat().join(", ");
      const each = at.map((i) => headerSafe(dlp.scanner.text(req.rawHeaders[i], "").value));
      // A match that spans several of them: everything goes into the first.
      const whole = each.join(", ") !== joined;
      at.forEach((i, k) => (req.rawHeaders[i] = whole ? (k === 0 ? joined : "") : each[k]));
    }
    if (url && url.url !== forwardUrl) {
      // Express parses req.query from req.url each time it is read.
      req.url = redactUrlQuery(dlp.scanner, req.url).url;
      req.originalUrl = redactUrlQuery(dlp.scanner, req.originalUrl).url;
    }
  };
  return { verdict: judge(dlp, "outbound", mergeFindings(lists), problem), unsupported, forwardUrl: url?.url ?? forwardUrl, apply };
}

// ---------------------------------------------------------------------------
// Responses
// ---------------------------------------------------------------------------

/** The request a response belongs to, for its audit rows. */
export interface ResponseMeta {
  method: string;
  path: string;
  caller: Caller | null;
  userAgent: string;
  workspaceId: number;
  policyMode: PolicyMode | null;
}

/** Validators and digests computed over the original bytes. */
const STALE_HEADERS = ["etag", "content-md5", "digest", "content-digest", "repr-digest", "accept-ranges"];
const one = (v: string | string[] | undefined): string | null => (v === undefined ? null : String(v));
const isEventStream = (h: ResponseHeaders): boolean => /event-stream/i.test(one(h["content-type"]) ?? "");
const isEncoded = (h: ResponseHeaders): boolean => !/^\s*(?:identity\s*)?$/i.test(one(h["content-encoding"]) ?? "");

export const withheldMessage = (v: DlpVerdict): string =>
  v.findings.length > 0
    ? `Response Policy Violation: the response contained sensitive data (${describeWireFindings(v.findings)}), so it was withheld.`
    : "Response Policy Violation: the response could not be scanned for sensitive data, so it was withheld.";

export async function logInbound(audit: Audit, meta: ResponseMeta & { toolSchemaHash?: string | null }, v: DlpVerdict): Promise<void> {
  if (v.act === "pass") return;
  await audit.logRefusal({
    ...meta,
    status: v.status ?? (v.act === "block" ? "RESPONSE_BLOCKED" : "RESPONSE_SCRUBBED"),
    detail: v.detail,
    redaction: v.record,
    shadow: v.status === "WOULD_BLOCK" ? "BLOCK" : null,
  });
}

/** Response guard first, then in-flight redaction, on a complete response. */
export function createResponseInspector(ctx: GatewayContext, audit: Audit, meta: ResponseMeta, dlp: DlpRun | null): ResponseInspector {
  return async ({ headers, body: received }) => {
    const type = one(headers["content-type"]);
    const edits: HeaderEdits = {};
    const blockedBy = (name: string): HeaderEdits => ({ [name]: "blocked" });
    let body = received;
    let decoded = false;
    let problem: string | null = null;
    if (dlp && received.length > 0 && !isBinaryType(type) && isEncoded(headers)) {
      try {
        body = await decompress(received, one(headers["content-encoding"]));
        decoded = true;
      } catch (err) {
        if (!(err instanceof WireScanError)) throw err;
        problem = err.message;
      }
    }

    let changed = false;
    const settings = ctx.settings.peek().responseGuard;
    // In monitor mode the guard sees what it always saw.
    const guard = inspectResponseBody(type, dlp?.monitored ? received : body, settings);
    if (guard.action !== "pass") {
      const summary = describeFindings(guard.findings);
      const row = { ...meta, policyMode: null };
      if (guard.action === "block") {
        await audit.logRefusal({ ...row, status: "RESPONSE_BLOCKED", detail: `response withheld: ${summary}` });
        return {
          action: "block",
          message: `Response Policy Violation: the upstream response contained ${summary}, so it was withheld.`,
          violations: guard.findings,
          headers: blockedBy("x-mont-response-guard"),
        };
      }
      await audit.logRefusal({ ...row, status: "RESPONSE_SCRUBBED", detail: `response scrubbed: ${summary}` });
      body = guard.body;
      changed = true;
      edits["x-mont-response-guard"] = "scrubbed";
    }

    if (dlp) {
      const scan = problem === null ? attempt(() => scanBodyBytes(dlp.scanner, type, body)) : { value: null, problem };
      const head = attempt(() => scanHeaders(dlp, headers, () => false));
      const verdict = judge(dlp, "inbound", mergeFindings([scan.value?.findings ?? [], head.value?.findings ?? []]), scan.problem ?? head.problem);
      await logInbound(audit, meta, verdict);
      if (verdict.act === "block") {
        return { action: "block", message: withheldMessage(verdict), violations: verdict.findings, headers: { ...clearedHeaders(head.value?.edits), ...blockedBy("x-mont-redaction") } };
      }
      if (verdict.act === "redact") {
        if (scan.value && scan.value.body !== body) {
          body = scan.value.body;
          changed = true;
        }
        Object.assign(edits, head.value?.edits, { "x-mont-redaction": "redacted" });
      }
    }
    if (Object.keys(edits).length === 0) return { action: "pass" };
    if (!changed) return { action: "modified", body: received, headers: edits };
    for (const h of STALE_HEADERS) edits[h] = null;
    if (decoded) edits["content-encoding"] = null;
    return { action: "modified", body, headers: edits };
  };
}

/** A withheld response must not carry the headers that were the reason for it. */
const clearedHeaders = (edits: Record<string, string | string[]> | undefined): HeaderEdits => Object.fromEntries(Object.keys(edits ?? {}).map((k) => [k, null]));

/** Masks a running event stream one complete event at a time. Logs the first hit at once, the others in one row at the end. */
function eventFilter(res: Response, dlp: DlpRun, log: (v: DlpVerdict) => void): EventFilter {
  const decoder = new StringDecoder("utf8");
  let pending = "";
  let logged = false;
  let later: WireFinding[] = [];
  res.once("close", () => log(judge(dlp, "inbound", later)));

  const scan = (events: string, tooLong: boolean): { out: string; stop: boolean } => {
    if (events === "" && !tooLong) return { out: "", stop: false };
    const r = attempt(() => {
      if (tooLong) throw new WireScanError("an event is too large to scan");
      return dlp.scanner.sse(events, "$");
    });
    const verdict = judge(dlp, "inbound", r.value?.findings ?? [], r.problem);
    if (verdict.act === "block") {
      log(verdict);
      return { out: `event: error\ndata: ${JSON.stringify({ error: "Response Policy Violation", message: withheldMessage(verdict) })}\n\n`, stop: true };
    }
    if (verdict.act === "redact") {
      if (logged) later = mergeFindings([later, verdict.findings]);
      else log(verdict);
      logged = true;
    }
    return { out: r.value?.value ?? "", stop: false };
  };
  return {
    push(chunk) {
      const from = Math.max(0, pending.length - 4);
      const { events, rest } = takeSseEvents(pending + decoder.write(chunk), from);
      pending = rest;
      return scan(events, rest.length > MAX_EVENT_CHARS);
    },
    end() {
      const rest = pending + decoder.end();
      pending = "";
      return scan(rest, false);
    },
  };
}

/** Middleware mode: installs what the response guard and redaction need on the host app's response. */
export function guardHost(ctx: GatewayContext, audit: Audit, res: Response, meta: ResponseMeta, dlp: DlpRun | null): void {
  const guardOn = ctx.settings.peek().responseGuard.enabled;
  const active = dlp?.inbound ? dlp : null;
  if (!guardOn && !active) return;
  const report = (v: DlpVerdict): void => void logInbound(audit, meta, v).catch(() => undefined);

  if (active?.monitored && !guardOn) {
    watchHostResponse(
      res,
      (h) => !isBinaryType(one(h["content-type"])),
      ({ headers, body, cut }) => {
        void (async () => {
          const complete = res.writableFinished && !cut;
          let plain = body;
          let problem: string | null = cut && !isEventStream(headers) ? "the response is too large to scan" : null;
          try {
            plain = await decompress(body, one(headers["content-encoding"]));
          } catch {
            plain = Buffer.alloc(0);
            if (complete) problem = "the compressed body could not be decoded";
          }
          const scan = attempt(() => scanBodyBytes(active.scanner, one(headers["content-type"]), plain));
          const head = attempt(() => scanHeaders(active, headers, () => false));
          await logInbound(audit, meta, judge(active, "inbound", mergeFindings([scan.value?.findings ?? [], head.value?.findings ?? []]), problem ?? scan.problem ?? head.problem));
        })().catch(() => undefined);
      }
    );
    return;
  }

  const plan = (headers: ResponseHeaders): HostPlan => {
    const stream = isEventStream(headers);
    if (!active || active.monitored) return stream ? { mode: "pass" } : { mode: "buffer" };
    if (!stream && (guardOn || !isBinaryType(one(headers["content-type"])))) return { mode: "buffer" };
    // The body is not held back, so the headers are checked on their own.
    const head = attempt(() => scanHeaders(active, headers, () => false));
    const verdict = judge(active, "inbound", head.value?.findings ?? [], head.problem ?? (stream && isEncoded(headers) ? "compressed event streams cannot be scanned" : null));
    report(verdict);
    if (verdict.act === "block") {
      return { mode: "refuse", outcome: { action: "block", message: withheldMessage(verdict), violations: verdict.findings, headers: { ...clearedHeaders(head.value?.edits), "x-mont-redaction": "blocked" } } };
    }
    const edits: HeaderEdits | undefined = verdict.act === "redact" ? { ...head.value?.edits, "x-mont-redaction": "redacted" } : undefined;
    return stream ? { mode: "events", edits, filter: eventFilter(res, active, report) } : { mode: "pass", edits };
  };
  guardHostResponse(res, meta.method, createResponseInspector(ctx, audit, meta, active), plan);
}
