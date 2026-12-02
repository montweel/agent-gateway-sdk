"use strict";
/**
 * In-chat Edit & Approve (Pro / Agency / Trial), shared by the zero-tunnel bridges in notify.ts:
 *
 *   Slack Socket Mode  "Edit & Approve" button -> views.open modal (pre-filled JSON) -> view_submission
 *   Telegram polling   "Edit & Approve" button -> ForceReply prompt (JSON in <pre>) -> reply with JSON
 *
 * Nothing here decides anything: the edited payload always goes through ApprovalService.decide()
 * (rule + budget re-check, replay, hash-chained audit row with original and modified payloads),
 * exactly like an edit made in the dashboard.
 */
Object.defineProperty(exports, "__esModule", { value: true });
exports.EditSessionStore = exports.TOO_LARGE_FOR_CHAT = exports.EDIT_SESSION_TTL_MS = exports.TELEGRAM_MAX_MESSAGE_CHARS = exports.SLACK_EDIT_MAX_CHARS = exports.SLACK_EDIT_INPUT_ACTION_ID = exports.SLACK_EDIT_BLOCK_ID = exports.SLACK_EDIT_CALLBACK_ID = exports.CHAT_EDIT_REQUIRES_PRO = void 0;
exports.editablePayload = editablePayload;
exports.parseChatEdit = parseChatEdit;
/** Tapper-only notice when the plan has no Edit & Approve (Community). The approval is not touched. */
exports.CHAT_EDIT_REQUIRES_PRO = "Edit & Approve requires Mont Pro — start the free 7-day trial in the dashboard";
/** Slack modal ids. */
exports.SLACK_EDIT_CALLBACK_ID = "mont_edit_approve";
exports.SLACK_EDIT_BLOCK_ID = "mont_edit_payload";
exports.SLACK_EDIT_INPUT_ACTION_ID = "payload";
/** plain_text_input initial_value / max_length is 3000 characters; keep a margin. */
exports.SLACK_EDIT_MAX_CHARS = 2900;
/** Telegram hard limit for one message's text (after entity parsing). */
exports.TELEGRAM_MAX_MESSAGE_CHARS = 4096;
exports.EDIT_SESSION_TTL_MS = 10 * 60000;
const TOO_LARGE_FOR_CHAT = (id, where) => `#${id}: the payload is too large to edit in ${where}. Open Pending Approvals in the Mont dashboard to Edit & Approve it. Nothing was changed.`;
exports.TOO_LARGE_FOR_CHAT = TOO_LARGE_FOR_CHAT;
/** The payload shown for editing: the stored (redacted) body, pretty-printed. null when it is not JSON. */
function editablePayload(body) {
    if (body === null)
        return null;
    try {
        const value = JSON.parse(body);
        return { value, pretty: JSON.stringify(value, null, 2) };
    }
    catch {
        return null;
    }
}
const kind = (v) => (v === null ? "null" : Array.isArray(v) ? "array" : typeof v);
/**
 * Parses an approver's edited JSON and checks it has the same top-level shape as the payload it
 * replaces (an object stays an object, an array stays an array).
 */
function parseChatEdit(text, current) {
    let value;
    try {
        value = JSON.parse(text);
    }
    catch (e) {
        return { ok: false, message: `Invalid JSON: ${e.message}` };
    }
    const want = kind(current);
    const got = kind(value);
    if ((want === "object" || want === "array") && got !== want) {
        return { ok: false, message: `Invalid payload: expected a JSON ${want} like the original request, got ${got === "object" ? "an object" : `a ${got}`}.` };
    }
    return { ok: true, value };
}
/**
 * Pending Telegram ForceReply edits, keyed by the prompt's message_id (scoped to its chat, since
 * message ids are per chat). Expired entries are dropped on every access.
 */
class EditSessionStore {
    constructor(now = Date.now) {
        this.now = now;
        this.sessions = new Map();
    }
    key(chatId, promptMessageId) {
        return `${chatId}:${promptMessageId}`;
    }
    sweep() {
        const t = this.now();
        for (const [k, s] of this.sessions)
            if (s.expiresAt <= t)
                this.sessions.delete(k);
    }
    add(promptMessageId, session) {
        this.sweep();
        const full = { ...session, expiresAt: this.now() + exports.EDIT_SESSION_TTL_MS };
        this.sessions.set(this.key(session.chatId, promptMessageId), full);
        return full;
    }
    get(chatId, promptMessageId) {
        this.sweep();
        return this.sessions.get(this.key(chatId, promptMessageId));
    }
    delete(chatId, promptMessageId) {
        this.sessions.delete(this.key(chatId, promptMessageId));
    }
    /** Drops every session for an approval (it was decided). */
    forApproval(approvalId) {
        for (const [k, s] of this.sessions)
            if (s.approvalId === approvalId)
                this.sessions.delete(k);
    }
    get size() {
        this.sweep();
        return this.sessions.size;
    }
}
exports.EditSessionStore = EditSessionStore;
