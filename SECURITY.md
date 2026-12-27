# Security Policy

## Supported versions

| Version | Security fixes |
|---|---|
| 2.4.x | ✅ |
| < 2.4 | ❌ Please upgrade |

## Reporting a vulnerability

**Please do not open a public issue, pull request or discussion for a security problem.** Report it privately, in one of two ways:

- **GitHub Security Advisories (preferred):** [open a private report](https://github.com/montweel/agent-gateway-sdk/security/advisories/new).
- **Email:** support@montweel.com, with "SECURITY" in the subject.

### What to include

- The affected version (`npx agent-gateway-sdk --version`), Node.js version and operating system.
- How the gateway runs: Express middleware, standalone proxy, `mcp-http`, `mcp-stdio` or Docker, and whether `--workers` is used.
- The impact: what an attacker can do, and what access they need first.
- Steps to reproduce, ideally with a minimal `rules.json` and `config.json`.
- Relevant log lines, and a suggested fix if you have one.

**Remove secrets first.** Do not send real license keys, admin tokens, agent keys, `logs.db`, `mont-state.json` or customer data.

### What to expect

- We aim to acknowledge your report within **3 business days**.
- We aim to send a first assessment within **10 business days**, and will keep you updated while we work on a fix.
- We will agree on a disclosure date with you, and credit you in the advisory unless you prefer otherwise.

These are goals, not a service level agreement (see [TERMS.md](./TERMS.md)).

## Scope

Examples of what we want to hear about:

- Bypassing rules, approvals, budgets, lockdown or workspace isolation.
- Getting into the admin API or console without permission, or forging approval links.
- Changing the audit ledger without `audit/verify` noticing.
- Secrets reaching disk, logs, notifications or the upstream although redaction should have removed them.

Vulnerabilities in dependencies are best reported to their maintainers. Tell us too if Mont is exploitable through them.
