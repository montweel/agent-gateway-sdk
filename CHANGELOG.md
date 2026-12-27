# Changelog

## v2.4.1

### Added

- **Request Secret Guard card.** Turn on scanning of agent requests for secrets, and choose between masking and refusing, in **Gateway Setup**. Until now this needed `config.json` or the API. The two guards are now labelled by direction: **Request Secret Guard — Agent → API** and **Response Guard — API → Agent**.
- **Live audit log.** The Audit Logs tab refreshes every 4 seconds without flickering. It pauses while a row is expanded, a filter is active or the browser tab is hidden, and can be switched off.
- **`--help` and `-h` for every subcommand:** `start`, `mcp-http`, `mcp-stdio` and `tools`.
- **Project files.** `SECURITY.md` with private reporting channels, issue templates, and a CI workflow that builds, lints and tests every push to `main` and every pull request.

### Improved

- **Invalid `config.json` is reported prominently.** The error names the file, the problem and the settings that are not in force. File contents are not printed.
- **Hardening:** the `simulate-trial-expiry` license test route is registered only when `NODE_ENV=test`. Before, it was left out only when `NODE_ENV=production`.
- **Calmer Community badge.** Without an active key, the sidebar shows `Community · Free Forever` instead of an expiry warning.
- **Clearer terms.** `TERMS.md` names the Elastic License 2.0 as the source license and gives it precedence for the source code. It also authorizes active Agency license holders to host isolated workspaces for their clients.
- **Install notes** explain the `prebuild-install` deprecation warning, which comes from `sqlite3`, and say that Slack Socket Mode needs Node.js 22, or Node.js 20 with `--experimental-websocket`. This was already so, but not documented.

### Fixed

- **A refused license key no longer replaces a working one.** Signature, expiry and trial eligibility are checked before anything is saved. `POST /license` now answers `400` with the reason for expired keys and repeated trial keys too; before, it answered `200` with the Community status.
- **Refused trial keys are no longer described as expired.** The dashboard shows the actual reason. If v2.4.0 stored a second trial key over your first one, enter the first key again: it works until it expires.
- **`start --target` no longer overwrites a `config.json` it cannot parse.** It exits with an error and leaves the file unchanged.
- **Audit log wording.** Scrubbed and withheld responses are no longer described as "not forwarded", monitor-mode rows no longer repeat the word "rule", and unknown endpoints show one button for creating a rule instead of two.

## v2.4.0

### Before you upgrade

- **Nothing changes unless you ask for it.** The default is still one process, on every plan. The database schema is the same as in v2.3, so there is no migration, and existing hash chains still verify.

### Added

- **Multi-core cluster mode (Pro and Agency).** `start` and `mcp-http` take `--workers <n|auto>` (or `MONT_WORKERS`, or `"workers"` in `config.json`). Worker processes share the port and do the parsing, policy, tool-scanning and DLP work. One primary process owns `logs.db`, rate limits, budgets, approvals, notifications and the admin console, so nothing drifts between workers. Without a license, asking for more than one worker ends with exit code 1. With 2 workers, the benchmark laptop served 1.25 to 1.5 times the requests of 1 worker at 128 connections.
- **`--workers auto`** picks half of the logical CPU cores, from 2 to 4. On a single core it picks 1: an ordinary single process that needs no license. Ask for more by number, up to 64.
- **Worker health.** `GET /api/agent-admin/cluster`, gauges in `/metrics`, and an indicator in the dashboard header.
- **Cluster benchmark.** Run `npm run benchmark:cluster` in a clone of the repository.

### Changed

- **Batched audit writer, on every plan.** Waiting audit rows go to SQLite as one prepared statement instead of one each, and so do the responses recorded on them. An audited request now takes about 10x less of the main thread's time to write (51 to 5 µs), and a single gateway handles about 5 to 16% more requests per second. Audit rows also no longer wait behind hash-chain sealing. Durability, fail-closed behavior and the hash chain work as before.
- **Much lower tail latency when processes share a `logs.db`.** In a burst from 4 processes, the worst p99 fell from 736 to 237 ms (medians of 3 runs; up to 6x lower in a single run) and combined throughput rose from 1,415 to 2,315 req/s.
- **The dashboard header fits narrow windows.**

### Fixed

- **The Docker image starts again.** The `sqlite3` addon needs glibc 2.38, but the image was based on Debian bookworm (glibc 2.36), so the v2.3.0 container stopped at once with `GLIBC_2.38 not found`. The image is now based on Debian trixie, still with Node 22, and its build fails if the addon cannot be loaded.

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
