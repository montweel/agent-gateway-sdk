// Preloaded into the CLI: raises the signal named in an IPC message. Windows cannot send a process a
// signal it could handle, so the tests raise it from inside.
process.on("message", (signal) => process.emit(signal, signal));
process.channel?.unref();
