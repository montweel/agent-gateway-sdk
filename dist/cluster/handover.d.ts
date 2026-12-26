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
/** Starts watching `child` (a worker's ChildProcess). Call the returned function once the worker is gone. */
export declare function trackHandovers(child: unknown): () => void;
