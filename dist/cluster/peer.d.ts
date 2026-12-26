/**
 * Calls between the primary and one worker over Node's IPC channel (JSON).
 *
 * Everything sent in one turn of the event loop travels as one message, so under load many requests
 * share the cost of a write. A call has no timeout of its own: the caller decides how long to wait, and
 * the late answer still arrives (an audit row that landed too late has to be corrected). When the other
 * side is gone, every open call fails at once.
 */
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
export declare function createPeer(send: (batch: unknown[]) => void, handlers: Handlers): Peer;
