/**
 * Calls between the primary and one worker over Node's IPC channel (JSON).
 *
 * Everything sent in one turn of the event loop travels as one message, so under load many requests
 * share the cost of a write. A call has no timeout of its own: the caller decides how long to wait, and
 * the late answer still arrives (an audit row that landed too late has to be corrected). When the other
 * side is gone, every open call fails at once.
 */

type Message =
  | [kind: 0, method: string, args: unknown[]] // no answer wanted
  | [kind: 1, id: number, method: string, args: unknown[]]
  | [kind: 2, id: number, value: unknown]
  | [kind: 3, id: number, error: WireError];

interface WireError {
  message: string;
  name?: string;
  code?: unknown;
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type Handlers = Record<string, (...args: any[]) => unknown>;

export interface Peer {
  call<T>(method: string, ...args: unknown[]): Promise<T>;
  notify(method: string, ...args: unknown[]): void;
  /** Feed it every message from the channel. Anything that is not a batch of ours is ignored. */
  receive(batch: unknown): void;
  /** The other side is gone: fails every open call and every later one with `reason`. */
  close(reason: Error): void;
  /** Calls still waiting for an answer. */
  readonly open: number;
}

/** A side that is this far behind is not going to catch up in time: refuse instead of piling up memory. */
const MAX_OPEN_CALLS = 20_000;

const toWire = (err: unknown): WireError =>
  err instanceof Error ? { message: err.message, name: err.name, code: (err as { code?: unknown }).code } : { message: String(err) };

function fromWire(e: WireError): Error {
  const err = new Error(e.message);
  if (e.name) err.name = e.name;
  // SQLITE_BUSY and friends: callers look at the code.
  return e.code === undefined ? err : Object.assign(err, { code: e.code });
}

export function createPeer(send: (batch: unknown[]) => void, handlers: Handlers): Peer {
  const waiting = new Map<number, { resolve(v: unknown): void; reject(e: Error): void }>();
  let out: Message[] = [];
  let nextId = 0;
  let closed: Error | null = null;

  function post(m: Message): void {
    if (closed) return;
    if (out.push(m) > 1) return;
    setImmediate(() => {
      const batch = out;
      out = [];
      if (!closed) send(batch);
    });
  }

  async function answer(id: number, method: string, args: unknown[]): Promise<void> {
    try {
      post([2, id, await run(method, args)]);
    } catch (err) {
      post([3, id, toWire(err)]);
    }
  }

  function run(method: string, args: unknown[]): unknown {
    if (!Object.prototype.hasOwnProperty.call(handlers, method)) throw new Error(`Unknown cluster call "${method}".`);
    return handlers[method](...args);
  }

  return {
    call: <T>(method: string, ...args: unknown[]) =>
      new Promise<T>((resolve, reject) => {
        if (closed) return reject(closed);
        if (waiting.size >= MAX_OPEN_CALLS) return reject(new Error("The gateway's primary process is overloaded."));
        const id = ++nextId;
        waiting.set(id, { resolve: resolve as (v: unknown) => void, reject });
        post([1, id, method, args]);
      }),
    notify: (method, ...args) => post([0, method, args]),
    receive(batch) {
      if (!Array.isArray(batch) || closed) return;
      for (const m of batch as Message[]) {
        if (m[0] === 1) void answer(m[1], m[2], m[3]);
        else if (m[0] === 0) {
          Promise.resolve()
            .then(() => run(m[1], m[2]))
            .catch((err: unknown) => console.error(`Cluster message "${m[1]}" failed:`, err));
        } else {
          const w = waiting.get(m[1]);
          waiting.delete(m[1]);
          if (m[0] === 2) w?.resolve(m[2]);
          else w?.reject(fromWire(m[2]));
        }
      }
    },
    close(reason) {
      if (closed) return;
      closed = reason;
      out = [];
      for (const w of waiting.values()) w.reject(reason);
      waiting.clear();
    },
    get open() {
      return waiting.size;
    },
  };
}
