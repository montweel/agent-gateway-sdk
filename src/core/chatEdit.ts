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
export const CHAT_EDIT_REQUIRES_PRO = "Edit & Approve requires Mont Pro — start the free 7-day trial in the dashboard";

/** Slack modal ids. */
export const SLACK_EDIT_CALLBACK_ID = "mont_edit_approve";
export const SLACK_EDIT_BLOCK_ID = "mont_edit_payload";
export const SLACK_EDIT_INPUT_ACTION_ID = "payload";
/** plain_text_input initial_value / max_length is 3000 characters; keep a margin. */
export const SLACK_EDIT_MAX_CHARS = 2900;

/** Telegram hard limit for one message's text (after entity parsing). */
export const TELEGRAM_MAX_MESSAGE_CHARS = 4096;
export const EDIT_SESSION_TTL_MS = 10 * 60_000;

export const TOO_LARGE_FOR_CHAT = (id: number, where: string): string =>
  `#${id}: the payload is too large to edit in ${where}. Open Pending Approvals in the Mont dashboard to Edit & Approve it. Nothing was changed.`;

/** The payload shown for editing: the stored (redacted) body, pretty-printed. null when it is not JSON. */
export function editablePayload(body: string | null): { value: unknown; pretty: string } | null {
  if (body === null) return null;
  try {
    const value = JSON.parse(body) as unknown;
    return { value, pretty: JSON.stringify(value, null, 2) };
  } catch {
    return null;
  }
}

const kind = (v: unknown): string => (v === null ? "null" : Array.isArray(v) ? "array" : typeof v);

/**
 * Parses an approver's edited JSON and checks it has the same top-level shape as the payload it
 * replaces (an object stays an object, an array stays an array).
 */
export function parseChatEdit(text: string, current: unknown): { ok: true; value: unknown } | { ok: false; message: string } {
  let value: unknown;
  try {
    value = JSON.parse(text) as unknown;
  } catch (e) {
    return { ok: false, message: `Invalid JSON: ${(e as Error).message}` };
  }
  const want = kind(current);
  const got = kind(value);
  if ((want === "object" || want === "array") && got !== want) {
    return { ok: false, message: `Invalid payload: expected a JSON ${want} like the original request, got ${got === "object" ? "an object" : `a ${got}`}.` };
  }
  return { ok: true, value };
}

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
export class EditSessionStore {
  private readonly sessions = new Map<string, TelegramEditSession>();
  constructor(private readonly now: () => number = Date.now) {}

  private key(chatId: string | number, promptMessageId: number): string {
    return `${chatId}:${promptMessageId}`;
  }

  sweep(): void {
    const t = this.now();
    for (const [k, s] of this.sessions) if (s.expiresAt <= t) this.sessions.delete(k);
  }

  add(promptMessageId: number, session: Omit<TelegramEditSession, "expiresAt">): TelegramEditSession {
    this.sweep();
    const full = { ...session, expiresAt: this.now() + EDIT_SESSION_TTL_MS };
    this.sessions.set(this.key(session.chatId, promptMessageId), full);
    return full;
  }

  get(chatId: string | number, promptMessageId: number): TelegramEditSession | undefined {
    this.sweep();
    return this.sessions.get(this.key(chatId, promptMessageId));
  }

  delete(chatId: string | number, promptMessageId: number): void {
    this.sessions.delete(this.key(chatId, promptMessageId));
  }

  /** Drops every session for an approval (it was decided). */
  forApproval(approvalId: number): void {
    for (const [k, s] of this.sessions) if (s.approvalId === approvalId) this.sessions.delete(k);
  }

  get size(): number {
    this.sweep();
    return this.sessions.size;
  }
}
