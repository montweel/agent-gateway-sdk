# Changelog

## Unreleased

### Added

- **Multi-core cluster mode (Pro and Agency).** `start` and `mcp-http` take `--workers <n|auto>` (or `MONT_WORKERS`, or `"workers"` in `config.json`). Worker processes share the port and do the parsing, policy, tool-scanning and DLP work. One primary process owns `logs.db`, rate limits, budgets, approvals, notifications and the admin console, so nothing drifts between workers. Without a license, asking for more than one worker ends with exit code 1. The default is still one process, on every plan.
- **Worker health.** `GET /api/agent-admin/cluster`, gauges in `/metrics`, and an indicator in the dashboard header.
- **Cluster benchmark.** Run `npm run benchmark:cluster` in a clone of the repository.

### Changed

- **Cheaper audit writes, on every plan.** Audit rows that are waiting go to SQLite as one prepared statement instead of one statement each, and so do the responses recorded on them. They no longer wait behind hash-chain sealing in a shared transaction. Durability, fail-closed behavior, the hash chain and sharing a `logs.db` between processes are unchanged.
- **The dashboard header fits narrow windows.**

## v2.3.0

### Before you upgrade

- **Restart every gateway process that shares a `logs.db` folder together.** An older process does not know the new audit columns or the new sealing rules and can break the hash chain for all of them.
- **MCP tool-poisoning and rug-pull detection is on by default.** The first definition seen of each tool is pinned. A tool that looks poisoned, or whose definition changes later, is hidden and its calls are blocked until an admin approves it.
- **Wire DLP is opt-in.** Traffic is not rewritten until you set `redaction.enabled`.
- `logs.db` is migrated on first start. Existing rows keep their hashes and still verify.

### Added

- **Monitor mode (dry run).** Evaluate every rule, budget and rate limit on live traffic without enforcing them. Turn it on for the whole gateway with `--monitor`, `MONT_MODE=monitor` or `config.json`, or for one rule with `policyMode`. Requests are forwarded and logged as `WOULD_BLOCK` or `WOULD_REQUIRE_APPROVAL`. Lockdown, blocked callers, agent keys and fail-closed errors stay enforced.
- **MCP tool-poisoning and rug-pull detection.** Tool definitions are pinned by the SHA-256 of their canonical JSON and scanned for hidden characters and injected instructions, locally and without an LLM. A quarantine stays until an admin approves the exact hash, in the new **MCP Tools** dashboard tab or with `tools list`, `tools diff` and `tools approve`.
- **In-flight redaction (wire DLP), both directions.** Secrets and PII are masked, blocked or only logged in requests before your API or MCP server sees them, and in responses before the agent does. Covers HTTP and MCP `tools/call`, with custom patterns and allowlists.
- **Benchmark and chaos suite.** Run `npm run benchmark` in a clone of the repository.

### Changed

- **Several processes on one `logs.db`.** Audit writes that arrive together share one transaction, and none is acknowledged before it is committed. Each batch of the hash chain is sealed with a single compare-and-swap update, so processes cannot fork the chain. Simultaneous first starts and upgrades are safe.
- **Fail-closed startup.** If the database cannot be opened, the middleware answers `503` at once and the CLI exits with code 1.
- **`mcp-stdio` shutdown.** Stopping it with Ctrl+C or `SIGTERM` also ends the wrapped MCP server. After `SIGKILL`, a server that ignores its closed stdin keeps running and must be ended by hand.

### Fixed

- **Retention no longer stalls traffic.** Old audit rows were removed in one large `DELETE` every minute, which could hold up requests for about half a second after a burst. They are now removed oldest first, in batches of 250 with pauses in between.
- **No false tampering alarm.** Verifying the audit ledger while retention was removing rows could report a deleted row.
