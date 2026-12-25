import type { Response } from "express";
import { MAX_UPSTREAM_BYTES } from "./constants";
import type { HeaderEdits, InspectOutcome, ResponseHeaders, ResponseInspector } from "./proxy";

/**
 * Middleware mode (no upstream URL): the host app writes the response itself, straight to `res`.
 *
 * guardHostResponse() holds everything back, the headers included, until the complete body was
 * inspected. writeHead() and flushHeaders() only take note of what the app wants to send: once a
 * header is on the wire, Content-Length and Content-Encoding could no longer be corrected.
 *
 * watchHostResponse() never delays or changes anything. It copies what passes, for monitor mode.
 */

/** Filters an event stream while it runs. */
export interface EventFilter {
  /** Text to send now. `stop`: send it, then end the stream. */
  push(chunk: Buffer): { out: string; stop: boolean };
  end(): { out: string; stop: boolean };
}

/** Decided when the headers are final and the first byte is about to be written. */
export type HostPlan =
  /** Hold everything back and inspect it. */
  | { mode: "buffer" }
  /** Not inspected: send as it comes. */
  | { mode: "pass"; edits?: HeaderEdits }
  | { mode: "events"; edits?: HeaderEdits; filter: EventFilter }
  | { mode: "refuse"; outcome: Extract<InspectOutcome, { action: "block" }> };

type Fn = (...a: unknown[]) => unknown;

function toBuffer(chunk: unknown, encoding: unknown): Buffer | null {
  if (chunk === undefined || chunk === null || typeof chunk === "function") return null;
  if (Buffer.isBuffer(chunk)) return chunk;
  if (chunk instanceof Uint8Array) return Buffer.from(chunk);
  return Buffer.from(String(chunk), typeof encoding === "string" ? (encoding as BufferEncoding) : "utf8");
}

const callbackOf = (...args: unknown[]): (() => void) | undefined => args.find((a) => typeof a === "function") as (() => void) | undefined;

/** The headers argument of writeHead: an object, [name, value, ...] or [[name, value], ...]. */
function headerEntries(headers: unknown): Array<[string, string | string[]]> {
  if (typeof headers !== "object" || headers === null) return [];
  const text = (v: unknown): string | string[] => (Array.isArray(v) ? v.map(String) : String(v));
  if (!Array.isArray(headers)) return Object.entries(headers as Record<string, unknown>).filter(([, v]) => v !== undefined).map(([k, v]) => [k, text(v)]);
  const flat: unknown[] = headers.length > 0 && Array.isArray(headers[0]) ? (headers as unknown[][]).flat(1) : headers;
  const byName = new Map<string, [string, string | string[]]>();
  for (let i = 0; i + 1 < flat.length; i += 2) {
    const name = String(flat[i]);
    const old = byName.get(name.toLowerCase());
    byName.set(name.toLowerCase(), old ? [old[0], [old[1], text(flat[i + 1])].flat()] : [name, text(flat[i + 1])]);
  }
  return [...byName.values()];
}

function headersOf(res: Response): ResponseHeaders {
  const out: ResponseHeaders = {};
  for (const [k, v] of Object.entries(res.getHeaders())) if (v !== undefined) out[k.toLowerCase()] = Array.isArray(v) ? v.map(String) : String(v);
  return out;
}

export function applyHeaderEdits(res: Response, edits: HeaderEdits | undefined): void {
  for (const [k, v] of Object.entries(edits ?? {})) {
    if (v === null) res.removeHeader(k);
    else res.setHeader(k, v);
  }
}

export function guardHostResponse(res: Response, method: string, inspect: ResponseInspector, plan: (headers: ResponseHeaders) => HostPlan): void {
  const original = {
    write: res.write.bind(res) as Fn,
    end: res.end.bind(res) as Fn,
    writeHead: res.writeHead,
    flushHeaders: res.flushHeaders,
  };
  const chunks: Buffer[] = [];
  let size = 0;
  let overflow = false;
  let chosen: HostPlan | undefined;
  let started = false;
  let ended = false;

  const release = (): void => {
    res.write = original.write as Response["write"];
    res.end = original.end as Response["end"];
    res.writeHead = original.writeHead;
    res.flushHeaders = original.flushHeaders;
    delete (res as unknown as { headersSent?: boolean }).headersSent;
  };
  // An app that already wrote something must see headersSent = true, or its error handler would append
  // a second response to the first.
  Object.defineProperty(res, "headersSent", { configurable: true, get: () => started });

  /** Sends the body (null: none was written) and the headers that go with it. */
  const finish = (body: Buffer, callback?: () => void): void => {
    release();
    if (res.destroyed) return;
    const bodyless = method === "HEAD" || res.statusCode === 204 || res.statusCode === 304;
    res.removeHeader("transfer-encoding");
    res.removeHeader("trailer");
    // A HEAD or 304 response describes a body it does not have: its Content-Length stays.
    if (body.length > 0 || !bodyless) res.setHeader("content-length", String(body.length));
    original.end(body, callback);
  };
  const refuse = (message: string, extra: { violations?: unknown[]; headers?: HeaderEdits } = {}, callback?: () => void): void => {
    for (const k of ["etag", "content-encoding", "content-md5", "digest", "content-digest", "repr-digest", "content-range", "accept-ranges", "last-modified", "content-disposition"]) res.removeHeader(k);
    applyHeaderEdits(res, extra.headers);
    res.setHeader("content-type", "application/json; charset=utf-8");
    res.statusCode = 502;
    res.statusMessage = "";
    finish(Buffer.from(JSON.stringify({ error: "Response Policy Violation", message, ...(extra.violations ? { violations: extra.violations } : {}) })), callback);
  };

  /** Called once, right before the first byte (or the headers alone) would go out. */
  const choose = (): HostPlan => {
    started = true;
    if (chosen) return chosen;
    chosen = plan(headersOf(res));
    if (chosen.mode === "pass") {
      release();
      applyHeaderEdits(res, chosen.edits);
    } else if (chosen.mode === "events") {
      applyHeaderEdits(res, chosen.edits);
      res.removeHeader("content-length");
      runEvents(chosen.filter);
    } else if (chosen.mode === "refuse") {
      ended = true;
      const { message, violations, headers } = chosen.outcome;
      refuse(message, { violations, headers });
      ignoreRest();
    }
    return chosen;
  };
  /** The response is over, but the app does not know: whatever it still writes goes nowhere. */
  const ignoreRest = (): void => {
    res.write = ((...a: unknown[]) => {
      const cb = callbackOf(...a);
      if (cb) process.nextTick(cb);
      return true;
    }) as Response["write"];
    res.end = ((...a: unknown[]) => {
      const cb = callbackOf(...a);
      if (cb) process.nextTick(cb);
      return res;
    }) as Response["end"];
  };
  const runEvents = (filter: EventFilter): void => {
    release();
    const send = (r: { out: string; stop: boolean }, callback?: () => void): boolean => {
      if (r.stop) {
        original.end(r.out, callback);
        ignoreRest();
        return true;
      }
      if (r.out) return original.write(r.out, callback) as boolean;
      if (callback) process.nextTick(callback);
      return true;
    };
    res.write = ((chunk: unknown, encoding?: unknown, cb?: unknown) => {
      const b = toBuffer(chunk, encoding);
      return send(b ? filter.push(b) : { out: "", stop: false }, callbackOf(encoding, cb));
    }) as Response["write"];
    res.end = ((chunk?: unknown, encoding?: unknown, cb?: unknown) => {
      const b = toBuffer(chunk, encoding);
      const first = b ? filter.push(b) : { out: "", stop: false };
      const last = first.stop ? { out: "", stop: true } : filter.end();
      send({ out: first.out + last.out, stop: true }, callbackOf(chunk, encoding, cb));
      return res;
    }) as Response["end"];
  };

  const take = (chunk: unknown, encoding: unknown): void => {
    const b = toBuffer(chunk, encoding);
    if (!b) return;
    size += b.length;
    if (size > MAX_UPSTREAM_BYTES) {
      overflow = true;
      chunks.length = 0;
    } else chunks.push(Buffer.from(b)); // a copy: the app may reuse its buffer
  };

  res.writeHead = ((status: number, ...rest: unknown[]) => {
    if (started) return res;
    res.statusCode = status;
    if (typeof rest[0] === "string") res.statusMessage = rest[0];
    for (const [k, v] of headerEntries(typeof rest[0] === "string" ? rest[1] : (rest[0] ?? rest[1]))) res.setHeader(k, v);
    started = true;
    return res;
  }) as Response["writeHead"];

  res.flushHeaders = (() => {
    const mode = choose().mode;
    if (mode === "pass" || mode === "events") original.flushHeaders.call(res);
  }) as Response["flushHeaders"];

  res.write = ((chunk: unknown, encoding?: unknown, cb?: unknown) => {
    if (!ended && choose().mode !== "buffer") return res.write(chunk as string, encoding as BufferEncoding, cb as () => void);
    if (!ended) take(chunk, encoding);
    const callback = callbackOf(encoding, cb);
    if (callback) process.nextTick(callback);
    return true;
  }) as Response["write"];

  res.end = ((chunk?: unknown, encoding?: unknown, cb?: unknown) => {
    if (ended) return res;
    if (choose().mode !== "buffer") return res.end(chunk as string, encoding as BufferEncoding, cb as () => void);
    ended = true;
    take(chunk, encoding);
    const callback = callbackOf(chunk, encoding, cb);
    if (overflow) {
      refuse("The response was too large for the gateway to inspect, so it was withheld.", {}, callback);
      return res;
    }
    const body = Buffer.concat(chunks);
    inspect({ status: res.statusCode, headers: headersOf(res), body }).then(
      (outcome) => {
        if (outcome.action === "block") return refuse(outcome.message, outcome, callback);
        if (outcome.action === "modified") applyHeaderEdits(res, outcome.headers);
        finish(outcome.action === "modified" ? outcome.body : body, callback);
      }
    ).catch((err: unknown) => {
      console.error("[agent-gateway] FAIL-CLOSED (response inspection):", err instanceof Error ? err.name : "error");
      if (res.writableEnded || res.destroyed) return;
      refuse("The response could not be inspected, so it was withheld.", {}, callback);
    });
    return res;
  }) as Response["end"];
}

/** Copies the response while it is sent, and reports it once it is over. `body` is cut at the inspection limit. */
export function watchHostResponse(res: Response, wanted: (headers: ResponseHeaders) => boolean, done: (r: { headers: ResponseHeaders; body: Buffer; cut: boolean }) => void): void {
  const write = res.write.bind(res) as Fn;
  const end = res.end.bind(res) as Fn;
  const writeHead = res.writeHead.bind(res) as Fn;
  const passed: ResponseHeaders = {};
  const headers = (): ResponseHeaders => ({ ...headersOf(res), ...passed });
  const chunks: Buffer[] = [];
  let size = 0;
  let keep: boolean | undefined;
  const copy = (chunk: unknown, encoding: unknown): void => {
    const b = toBuffer(chunk, encoding);
    if (!b) return;
    keep ??= wanted(headers());
    if (keep && size < MAX_UPSTREAM_BYTES) chunks.push(Buffer.from(b.subarray(0, MAX_UPSTREAM_BYTES - size)));
    size += b.length;
  };
  res.writeHead = ((...a: unknown[]) => {
    // Headers given only here are not visible through getHeaders().
    for (const [k, v] of headerEntries(typeof a[1] === "string" ? a[2] : (a[1] ?? a[2]))) passed[k.toLowerCase()] = v;
    return writeHead(...a);
  }) as Response["writeHead"];
  res.write = ((chunk: unknown, encoding?: unknown, cb?: unknown) => {
    copy(chunk, encoding);
    return write(chunk, encoding, cb);
  }) as Response["write"];
  res.end = ((chunk?: unknown, encoding?: unknown, cb?: unknown) => {
    copy(chunk, encoding);
    return end(chunk, encoding, cb);
  }) as Response["end"];
  res.once("close", () => setImmediate(() => done({ headers: headers(), body: Buffer.concat(chunks), cut: size > MAX_UPSTREAM_BYTES })));
}
