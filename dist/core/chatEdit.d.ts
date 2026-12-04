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
/** Tapper-only notice when the plan has no Edit & Approve (Community). The approval is not touched. */
export declare const CHAT_EDIT_REQUIRES_PRO = "Edit & Approve requires Mont Pro \u2014 start the free 7-day trial in the dashboard";
/** Slack modal ids. */
export declare const SLACK_EDIT_CALLBACK_ID = "mont_edit_approve";
export declare const SLACK_EDIT_BLOCK_ID = "mont_edit_payload";
export declare const SLACK_EDIT_INPUT_ACTION_ID = "payload";
/** plain_text_input initial_value / max_length is 3000 characters; keep a margin. */
export declare const SLACK_EDIT_MAX_CHARS = 2900;
/** Telegram hard limit for one message's text (after entity parsing). */
export declare const TELEGRAM_MAX_MESSAGE_CHARS = 4096;
export declare const EDIT_SESSION_TTL_MS: number;
export declare const TOO_LARGE_FOR_CHAT: (id: number, where: string) => string;
/** The payload shown for editing: the stored (redacted) body, pretty-printed. null when it is not JSON. */
export declare function editablePayload(body: string | null): {
    value: unknown;
    pretty: string;
} | null;
/**
 * Parses an approver's edited JSON and checks it has the same top-level shape as the payload it
 * replaces (an object stays an object, an array stays an array).
 */
export declare function parseChatEdit(text: string, current: unknown): {
    ok: true;
    value: unknown;
} | {
    ok: false;
    message: string;
};
export interface TelegramEditSession {
    approvalId: number;
    workspaceId: number;
    /** The chat the prompt was sent to; replies from any other chat never match. */
    chatId: string;
    /** The approval alert whose keyboard is removed on success. */
    originalMessageId: number;
    /** The Telegram user who tapped Edit & Approve; only they can submit the edit. */
    userId: number;
    expiresAt: number;
}
/**
 * Pending Telegram ForceReply edits, keyed by the prompt's message_id (scoped to its chat, since
 * message ids are per chat). Expired entries are dropped on every access.
 */
export declare class EditSessionStore {
    private readonly now;
    private readonly sessions;
    constructor(now?: () => number);
    private key;
    sweep(): void;
    add(promptMessageId: number, session: Omit<TelegramEditSession, "expiresAt">): TelegramEditSession;
    get(chatId: string | number, promptMessageId: number): TelegramEditSession | undefined;
    delete(chatId: string | number, promptMessageId: number): void;
    /** Drops every session for an approval (it was decided). */
    forApproval(approvalId: number): void;
    get size(): number;
}
