/**
 * Deterministic PII & secret scrubber.
 *
 * Every value the gateway STORES (SQLite: pending_actions, agent_logs) or SENDS to a third
 * party (Slack, Telegram, webhooks, rollback webhook, confirmation pages) goes through this
 * module first. Policy evaluation and approved replays use the original request, which only
 * ever exists in memory or AES-256-GCM encrypted.
 *
 * Always redacted:
 *   - headers: Authorization, Proxy-Authorization, Cookie, Set-Cookie, X-Api-Key, X-Auth-Token,
 *     X-Agent-Key, X-Admin-Token, CSRF / AWS session tokens, gateway-internal headers
 *   - JSON keys containing password, secret, token, api key, authorization, cookie, cvv/cvc,
 *     card number, private/access key, session id; keys equal to pin, ssn, pan
 *   - keys equal to any entry of config.json audit.redactKeys (case / "_" / "-" / "." insensitive)
 *   - card numbers anywhere in strings or numbers (13-19 digits, Luhn-valid)
 *   - well-known credential formats in any string: Bearer tokens, JWTs, Stripe sk_/rk_ keys,
 *     GitHub ghp_/gho_/... tokens, Slack xox?-/xapp- tokens and incoming-webhook URLs, AWS AKIA
 *     keys, Telegram bot tokens (also inside api.telegram.org/bot<token>/ URLs), Mont agk_ keys
 * Toggleable (Gateway Setup -> Privacy, both on by default):
 *   - emails: j***@example.com (domain kept: it matters when judging an exfiltration attempt)
 *   - phones: [REDACTED:phone ••12] for phone-like keys and +E.164-style values
 *
 * Pure and deterministic: the same input and options always give the same output.
 */
import type { PrivacySettings } from "./types";
export declare const REDACTED = "[REDACTED]";
export declare const REDACTED_CARD = "[REDACTED:card]";
export declare const REDACTED_SECRET = "[REDACTED:secret]";
export declare function luhnValid(digits: string): boolean;
/** Luhn-valid AND starts with a real card network prefix (2-6), so ms timestamps (1…) never match. */
export declare function looksLikeCard(digits: string): boolean;
/**
 * Secrets and card numbers only (no email / phone masking): what the outbound response guard
 * treats as "must never leave". Returns the masked text and how many values were masked.
 */
export declare function scrubSecrets(value: string): {
    text: string;
    hits: number;
};
declare function normKey(key: string): string;
export declare function isSecretKey(key: string): boolean;
/** The form a configured redact key is compared in (config.json audit.redactKeys). */
export declare const normalizeRedactKey: typeof normKey;
export interface Redactor {
    /** Deep copy of a JSON value with secrets / PII masked. */
    json(value: unknown): unknown;
    /** Masks secrets / PII inside free text (paths, user agents, agent reasons, raw bodies). */
    text(value: string): string;
    /** Header map safe to store: credentials masked, hop-by-hop dropped, values scrubbed. */
    headers(headers: Record<string, string | string[] | undefined>): Record<string, string>;
    /** JSON text in, redacted JSON text out. Non-JSON text is scrubbed as free text. */
    jsonText(text: string | null): string | null;
}
/**
 * `extraKeys` returns the configured redact keys, already normalised (normalizeRedactKey). They are
 * matched against whole keys, in addition to the built-in list. Read once per json() / jsonText() call.
 */
export declare function createRedactor(options: () => PrivacySettings, extraKeys?: () => ReadonlySet<string>): Redactor;
export {};
