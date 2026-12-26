/**
 * Closes the connections a worker takes to its grave.
 *
 * The Node behaviour this guards against (seen in Node 26 on Windows, and unchanged since round-robin
 * exists): with cluster.SCHED_RR the primary accepts every connection itself and hands it to a worker as
 * an internal message, `{ cmd: "NODE_CLUSTER", act: "newconn", seq }` plus the native TCP handle. It
 * closes its own copy of the handle only when the worker answers `{ ack: seq }`. A worker that dies in
 * between never answers, Node forgets about the handle without closing it, and the client is left with
 * an open connection that nobody will ever read: it hangs until its own timeout, if it has one.
 *
 * So this remembers the handles that are waiting for their answer, and closes them when the worker is
 * gone. The client then sees a lost connection at once and can retry.
 *
 * Why not a documented API: nothing public shows these handles. Accepting connections ourselves and
 * passing them on with `worker.send(message, socket)` has the same gap, even with acknowledgements of our
 * own, because Node detaches the socket from its handle while sending (tried: clients still hung).
 *
 * The messages are internal to Node and may change in any version. Nothing here may therefore throw, and
 * nothing depends on it: whatever does not look exactly as described is passed through untouched, and if
 * the answers stop coming the tracking turns itself off. All that is lost then is this clean-up.
 */

interface Handle {
  close(): void;
}

/** Node hands over one connection per worker at a time. This many without an answer: it no longer works like that. */
const MAX_UNANSWERED = 64;

type Send = (this: unknown, ...args: unknown[]) => unknown;

/** Starts watching `child` (a worker's ChildProcess). Call the returned function once the worker is gone. */
export function trackHandovers(child: unknown): () => void {
  const open = new Map<number, Handle>();
  let active = true;
  const giveUp = (): void => {
    active = false;
    open.clear(); // Node still owns these
  };

  function sent(message: unknown, handle: unknown): void {
    if (!active) return;
    try {
      const m = message as { act?: unknown; seq?: unknown } | null | undefined;
      if (m?.act !== "newconn" || typeof m.seq !== "number" || typeof (handle as Partial<Handle> | null | undefined)?.close !== "function") return;
      open.set(m.seq, handle as Handle);
      if (open.size > MAX_UNANSWERED) giveUp();
    } catch {
      giveUp();
    }
  }

  function received(message: unknown): void {
    if (!active) return;
    try {
      const ack = (message as { ack?: unknown } | null | undefined)?.ack;
      if (typeof ack === "number") open.delete(ack);
    } catch {
      giveUp();
    }
  }

  try {
    const target = child as { send?: unknown; on?: unknown } | null | undefined;
    const send = target?.send;
    if (typeof send !== "function" || typeof target?.on !== "function") return () => undefined;
    // Answers first: without them no handle may be remembered.
    target.on("internalMessage", received);
    target.send = function (this: unknown, ...args: unknown[]): unknown {
      sent(args[0], args[1]);
      return (send as Send).apply(this, args); // outside any try: its errors are the caller's business, as always
    };
  } catch {
    giveUp();
  }

  return () => {
    const handles = [...open.values()];
    giveUp();
    for (const h of handles) {
      try {
        h.close();
      } catch {
        // already closed, or not ours to close any more
      }
    }
  };
}
