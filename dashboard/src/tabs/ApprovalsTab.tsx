import { useMemo, useState } from 'react'
import axios from 'axios'
import { AlertCircle, Bot, Check, Lock, MessageSquareQuote, PencilLine, Search, ShieldOff, X } from 'lucide-react'
import { api, errorMessage } from '../lib/api'
import { APPROVALS_PAGE } from '../hooks/useApprovals'
import type { ApprovalsApi } from '../hooks/useApprovals'
import type { Approval, Decision, DecideResponse, RevokeResponse } from '../lib/types'
import { isProRequired } from '../lib/types'
import { ProBadge } from '../components/LicenseCard'
import { formatTime, INPUT_CLASS, prettyJson, READ_ONLY_HINT } from '../lib/utils'
import { HighRiskSummary, JsonInspector } from '../components/JsonInspector'
import { RevokeModal } from '../components/RevokeModal'
import type { RevokeTarget } from '../components/RevokeModal'
import { Badge, ErrorBanner, MethodBadge, PageHeader, RefreshButton, Spinner, SuccessBanner } from '../components/ui'
import { APPROVAL_TONES } from '../lib/tones'

const DECIDED_VERB: Record<string, string> = {
  APPROVED: 'Approved',
  REJECTED: 'Rejected',
  EXECUTING: 'Executing, approved',
  FAILED: 'Approved (failed)',
}

function describeMatch(matched: string | null | undefined): string | null {
  if (!matched) return null
  if (matched === 'rule') return 'the endpoint rule (REQUIRE_APPROVAL)'
  if (matched.startsWith('tier:')) return `payload policy tier “${matched.slice(5)}”`
  return matched
}

function hasQuery(a: Approval): boolean {
  if (!a.query_json) return false
  try {
    const q = JSON.parse(a.query_json) as Record<string, unknown>
    return Object.keys(q).length > 0
  } catch {
    return true
  }
}

function CallerPanel({ a }: { a: Approval }) {
  const rows: [string, string | null | undefined][] = [
    ['Agent key', a.agent_key ? `${a.agent_key}${a.agent_key_prefix ? ` (${a.agent_key_prefix}…)` : ''}` : 'none'],
    ['IP', a.caller_ip],
    ['User-Agent', a.caller_ua],
  ]
  return (
    <div className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-2.5">
      <p className="mb-1.5 flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-slate-500">
        <Bot className="h-3.5 w-3.5" aria-hidden="true" /> Caller identity
      </p>
      <dl className="grid grid-cols-[6.5rem_1fr] gap-x-3 gap-y-1 text-xs">
        {rows.map(([k, v]) => (
          <div key={k} className="contents">
            <dt className="text-slate-500">{k}</dt>
            <dd className="break-all font-mono text-slate-800">{v || '—'}</dd>
          </div>
        ))}
      </dl>
    </div>
  )
}

interface EditDraft {
  body: string
  query: string
  error: string | null
}

/** Parses an edit textarea. Empty = no change to that part. */
function parseDraft(text: string, label: string, mustBeObject: boolean): { ok: true; value: unknown } | { ok: false; message: string } {
  if (text.trim() === '') return { ok: true, value: undefined }
  try {
    const v = JSON.parse(text) as unknown
    if (mustBeObject && (typeof v !== 'object' || v === null || Array.isArray(v))) return { ok: false, message: `${label} must be a JSON object.` }
    return { ok: true, value: v }
  } catch (e) {
    return { ok: false, message: `${label} is not valid JSON: ${(e as Error).message}` }
  }
}

/**
 * Shown in place of the editor when Edit & Approve is not on this plan (Community). The request is not
 * touched: Approve / Reject stay available right below it.
 */
function EditUpsell({ onOpenLicense, onClose }: { onOpenLicense?: () => void; onClose: () => void }) {
  return (
    <div role="dialog" aria-label="Edit & Approve is a Pro feature" className="mt-4 rounded-lg border border-indigo-300 bg-indigo-50 p-4">
      <div className="flex items-start justify-between gap-3">
        <p className="flex items-center gap-2 text-sm font-semibold text-slate-900">
          <Lock className="h-4 w-4 text-indigo-600" aria-hidden="true" /> Edit &amp; Approve <ProBadge />
        </p>
        <button type="button" onClick={onClose} aria-label="Close" className="text-slate-400 hover:text-slate-700">
          <X className="h-4 w-4" aria-hidden="true" />
        </button>
      </div>
      <p className="mt-1.5 text-xs text-slate-700">
        Fix the payload before it runs: lower a hallucinated refund amount, correct an address or change a tool argument, then approve. The
        rule is re-checked against your edit. Edit &amp; Approve needs Mont Pro, or the built-in 7-day instant trial (no card). On Community you
        can still <strong>Approve</strong> or <strong>Reject</strong> this request as is, here or from Telegram / Slack.
      </p>
      {onOpenLicense && (
        <button
          type="button"
          onClick={onOpenLicense}
          className="mt-3 inline-flex items-center gap-2 rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white shadow-sm hover:bg-indigo-500"
        >
          Start the 7-day trial / activate a key
        </button>
      )}
    </div>
  )
}

export function ApprovalsTab({
  approvalsApi,
  readOnly,
  canEdit,
  onOpenLicense,
}: {
  approvalsApi: ApprovalsApi
  readOnly: boolean
  /** Edit & Approve is on this plan. undefined = not known yet: let the server decide. */
  canEdit?: boolean
  onOpenLicense?: () => void
}) {
  const [editUpsell, setEditUpsell] = useState<number | null>(null)
  const { approvals, counts, query, setQuery, loading, error, reload } = approvalsApi
  const filter = query.status
  // The ID box keeps what was typed (e.g. "#73"); the query holds the parsed number.
  const [idText, setIdText] = useState(query.id !== null ? String(query.id) : '')
  const idInvalid = idText.trim() !== '' && !/^#?\d+$/.test(idText.trim())

  function onIdChange(text: string) {
    setIdText(text)
    const digits = text.trim().replace(/^#/, '')
    if (digits === '') setQuery({ id: null })
    else if (/^\d+$/.test(digits) && Number(digits) > 0) setQuery({ id: Number(digits) })
  }
  const [deciding, setDeciding] = useState<Record<number, Decision | undefined>>({})
  const [cardErrors, setCardErrors] = useState<Record<number, string | undefined>>({})
  const [notice, setNotice] = useState<string | null>(null)
  const [revokeTarget, setRevokeTarget] = useState<RevokeTarget | null>(null)
  const [edits, setEdits] = useState<Record<number, EditDraft | undefined>>({})

  function startEdit(a: Approval) {
    if (canEdit === false) {
      setEditUpsell(a.id)
      return
    }
    setEdits((prev) => ({
      ...prev,
      [a.id]: { body: prettyJson(a.body) ?? '', query: a.kind === 'mcp' ? '' : (prettyJson(a.query_json ?? null) ?? '{}'), error: null },
    }))
  }

  async function approveEdited(a: Approval) {
    const draft = edits[a.id]
    if (!draft) return
    const body = parseDraft(draft.body, a.kind === 'mcp' ? 'Tool arguments' : 'Body', a.kind === 'mcp')
    const query = a.kind === 'mcp' ? ({ ok: true, value: undefined } as const) : parseDraft(draft.query, 'Query', true)
    if (!body.ok || !query.ok) {
      setEdits((prev) => ({ ...prev, [a.id]: { ...draft, error: !body.ok ? body.message : !query.ok ? query.message : null } }))
      return
    }
    const ok = await decide(a.id, 'APPROVE', { modifiedBody: body.value, modifiedQuery: query.value })
    if (ok) setEdits((prev) => ({ ...prev, [a.id]: undefined }))
  }

  // The server already applied the status / id filter; this only guards a poll that raced a chip change.
  const visible = useMemo(() => (filter === 'PENDING' ? approvals.filter((a) => a.status === 'PENDING') : approvals), [approvals, filter])
  const matching = query.id !== null ? visible.length : filter === 'PENDING' ? counts.pending : counts.total
  const truncated = query.id === null && visible.length < matching && visible.length >= query.limit

  async function decide(id: number, decision: Decision, edit?: { modifiedBody?: unknown; modifiedQuery?: unknown }): Promise<boolean> {
    if (readOnly) return false
    setCardErrors((prev) => ({ ...prev, [id]: undefined }))
    setNotice(null)
    setDeciding((prev) => ({ ...prev, [id]: decision }))
    try {
      const payload: Record<string, unknown> = { decision }
      if (edit?.modifiedBody !== undefined) payload.modifiedBody = edit.modifiedBody
      if (edit?.modifiedQuery !== undefined) payload.modifiedQuery = edit.modifiedQuery
      const res = await api.post<DecideResponse>(`/approvals/${id}/decide`, payload)
      if (decision === 'APPROVE' || decision === 'RETRY') {
        const code = res.data.replayStatus !== undefined ? ` The target replied with HTTP ${res.data.replayStatus}.` : ''
        const warn = res.data.warning ? ` ${res.data.warning}` : ''
        const changed = res.data.edited && res.data.changes?.length ? ` Your edits: ${res.data.changes.join('; ')}.` : ''
        setNotice(`Request #${id} was ${decision === 'RETRY' ? 'retried' : 'approved'} and executed.${changed}${code}${warn}`)
      } else {
        setNotice(`Request #${id} was rejected.`)
      }
      return true
    } catch (err) {
      // The plan changed under us (e.g. the trial ended): show the Edit & Approve prompt, not a raw 403.
      if (edit && axios.isAxiosError(err) && isProRequired(err.response?.data)) {
        setEdits((prev) => ({ ...prev, [id]: undefined }))
        setEditUpsell(id)
        return false
      }
      let message = errorMessage(err)
      const status = axios.isAxiosError(err) ? err.response?.status : undefined
      if (status === 409 || status === 410) {
        message = `${message} The list has been refreshed.`
      }
      setCardErrors((prev) => ({ ...prev, [id]: message }))
      return false
    } finally {
      setDeciding((prev) => ({ ...prev, [id]: undefined }))
      await reload(true)
    }
  }

  function onRevoked(result: RevokeResponse) {
    setRevokeTarget(null)
    const blocked = result.blocked.map((b) => `${b.kind === 'ip' ? 'IP' : 'agent key'} ${b.label ?? b.value}`).join(' and ')
    setNotice(
      `Approval #${result.id} revoked. Blocked ${blocked || 'the caller'}; auto-rejected ${result.autoRejected.length} queued request(s); rollback webhook: ${result.rollbackStatus}.`
    )
    void reload(true)
  }

  return (
    <>
      <PageHeader
        title="Pending Approvals"
        subtitle="Inspect the exact payload, caller and the agent's stated reason before you approve."
        action={<RefreshButton onClick={() => void reload()} loading={loading} />}
      />

      {error && <ErrorBanner message={error} />}
      {notice && <SuccessBanner message={notice} onDismiss={() => setNotice(null)} />}

      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex gap-2">
          {(
            [
              { id: 'ALL', label: `All (${counts.total.toLocaleString()})` },
              { id: 'PENDING', label: `Pending (${counts.pending.toLocaleString()})` },
            ] as const
          ).map((chip) => (
            <button
              key={chip.id}
              onClick={() => setQuery({ status: chip.id })}
              aria-pressed={filter === chip.id}
              className={`rounded-full px-3.5 py-1.5 text-sm font-medium transition ${
                filter === chip.id ? 'bg-slate-900 text-white' : 'bg-white text-slate-600 ring-1 ring-inset ring-slate-200 hover:bg-slate-50'
              }`}
            >
              {chip.label}
            </button>
          ))}
        </div>
        <label className="relative block w-full sm:w-56">
          <span className="sr-only">Find a request by ID</span>
          <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-400" aria-hidden="true" />
          <input
            type="text"
            inputMode="numeric"
            value={idText}
            onChange={(e) => onIdChange(e.target.value)}
            placeholder="Request ID, e.g. 736"
            aria-invalid={idInvalid}
            title="The #number shown in Telegram / Slack alerts"
            className={`${INPUT_CLASS} pl-9 pr-8 font-mono ${idInvalid ? 'border-red-400' : ''}`}
          />
          {idText && (
            <button
              type="button"
              onClick={() => onIdChange('')}
              aria-label="Clear ID search"
              className="absolute right-2 top-2 rounded p-0.5 text-slate-400 hover:text-slate-700"
            >
              <X className="h-4 w-4" aria-hidden="true" />
            </button>
          )}
        </label>
      </div>
      {idInvalid && <p className="-mt-2 mb-3 text-xs text-red-600">Enter a number, e.g. 736 or #736.</p>}

      {loading ? (
        <div className="space-y-4">
          {[0, 1].map((i) => (
            <div key={i} className="animate-pulse rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
              <div className="h-4 w-64 rounded bg-slate-200" />
              <div className="mt-4 h-20 rounded-lg bg-slate-100" />
            </div>
          ))}
        </div>
      ) : visible.length === 0 ? (
        <div className="rounded-xl border border-slate-200 bg-white px-6 py-16 text-center text-sm text-slate-500 shadow-sm">
          {query.id !== null
            ? `No request #${query.id}${filter === 'PENDING' ? ' is pending' : ''} in this workspace.`
            : filter === 'PENDING'
              ? 'Nothing is waiting for approval.'
              : 'No requests have been queued yet.'}
        </div>
      ) : (
        <div className="space-y-4">
          {visible.map((a) => {
            const isPending = a.status === 'PENDING'
            const isFailed = a.status === 'FAILED'
            const canRevoke = (a.status === 'APPROVED' || isFailed) && !a.revoked_at
            const action = deciding[a.id]
            const cardError = cardErrors[a.id]
            const matched = describeMatch(a.matched_policy)
            return (
              <div
                key={a.id}
                className={`rounded-xl border bg-white p-5 shadow-sm ${
                  isPending ? 'border-amber-300 ring-1 ring-amber-200/60' : a.revoked_at ? 'border-red-200' : 'border-slate-200'
                }`}
              >
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="rounded-md bg-slate-100 px-2 py-0.5 font-mono text-xs font-semibold text-slate-600">#{a.id}</span>
                      {a.workspace_slug && a.workspace_slug !== 'default' && <Badge tone="slate">{a.workspace_name ?? a.workspace_slug}</Badge>}
                      {a.kind === 'mcp' ? <Badge tone="violet">MCP tool call</Badge> : <MethodBadge method={a.method} />}
                      <span className="break-all font-mono text-sm font-medium text-slate-900">
                        {a.kind === 'mcp' ? a.path.replace('/api/mcp/tools/', '') : a.path}
                      </span>
                    </div>
                    <p className="mt-1.5 text-xs text-slate-500">
                      Queued {formatTime(a.timestamp)}
                      {matched && <span className="ml-2">· held by {matched}</span>}
                      {a.decided_by && (
                        <span className="ml-2 font-medium text-slate-700">
                          · {DECIDED_VERB[a.status] ?? 'Handled'} by {a.decided_by}
                        </span>
                      )}
                      {isPending && a.expires_at ? (
                        <span className="ml-2 text-slate-500">· expires {formatTime(new Date(a.expires_at).toISOString())}</span>
                      ) : null}
                    </p>
                  </div>
                  <div className="flex items-center gap-2">
                    {a.revoked_at && <Badge tone="red">REVOKED</Badge>}
                    <Badge tone={APPROVAL_TONES[a.status] ?? 'slate'}>{a.status}</Badge>
                  </div>
                </div>

                {a.agent_reason && (
                  <div className="mt-4 flex gap-2 rounded-lg border border-indigo-200 bg-indigo-50 px-3 py-2.5 text-sm text-indigo-900">
                    <MessageSquareQuote className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
                    <div>
                      <p className="text-xs font-semibold uppercase tracking-wider text-indigo-700">Agent's Justification</p>
                      <p className="mt-0.5 whitespace-pre-wrap break-words">{a.agent_reason}</p>
                    </div>
                  </div>
                )}

                <details className="group mt-4" open={isPending}>
                  <summary className="cursor-pointer select-none text-xs font-semibold uppercase tracking-wider text-slate-500 hover:text-slate-800">
                    Payload inspector
                  </summary>
                  <div className="mt-2 grid gap-3 lg:grid-cols-[1fr_17rem]">
                    <div className="min-w-0">
                      <HighRiskSummary text={a.body} />
                      <p className="mb-1 text-xs font-medium text-slate-500">Request body (secrets redacted)</p>
                      <JsonInspector text={a.body} />
                      {hasQuery(a) && (
                        <>
                          <p className="mb-1 mt-3 text-xs font-medium text-slate-500">Query parameters</p>
                          <JsonInspector text={a.query_json} maxHeight="max-h-40" />
                        </>
                      )}
                    </div>
                    <CallerPanel a={a} />
                  </div>
                </details>

                {(a.modified_body || a.modified_query) && (
                  <div className="mt-4 rounded-lg border border-indigo-200 bg-indigo-50/60 p-3">
                    <p className="mb-1.5 flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-indigo-700">
                      <PencilLine className="h-3.5 w-3.5" aria-hidden="true" /> Executed with the approver's edits
                    </p>
                    {a.modified_body && <JsonInspector text={a.modified_body} maxHeight="max-h-40" />}
                    {a.modified_query && (
                      <>
                        <p className="mb-1 mt-2 text-xs font-medium text-slate-500">Edited query</p>
                        <JsonInspector text={a.modified_query} maxHeight="max-h-32" />
                      </>
                    )}
                  </div>
                )}

                {isPending && edits[a.id] && (
                  <div className="mt-4 rounded-lg border border-indigo-300 bg-white p-4">
                    <p className="text-sm font-semibold text-slate-900">Edit &amp; Approve</p>
                    <p className="mt-0.5 text-xs text-slate-500">
                      Change any value, then approve. Fields you leave untouched keep their real values, including the ones shown redacted
                      here. The rule is re-checked against your edit, so hard limits still apply.
                    </p>
                    <label className="mt-3 block">
                      <span className="mb-1 block text-xs font-medium text-slate-600">{a.kind === 'mcp' ? 'Tool arguments (JSON)' : 'Request body (JSON)'}</span>
                      <textarea
                        value={edits[a.id]?.body ?? ''}
                        onChange={(e) => setEdits((prev) => ({ ...prev, [a.id]: { ...(prev[a.id] as EditDraft), body: e.target.value, error: null } }))}
                        rows={Math.min(16, Math.max(4, (edits[a.id]?.body ?? '').split('\n').length + 1))}
                        spellCheck={false}
                        className={`${INPUT_CLASS} font-mono text-xs`}
                      />
                    </label>
                    {a.kind !== 'mcp' && (
                      <label className="mt-3 block">
                        <span className="mb-1 block text-xs font-medium text-slate-600">Query parameters (JSON object)</span>
                        <textarea
                          value={edits[a.id]?.query ?? ''}
                          onChange={(e) => setEdits((prev) => ({ ...prev, [a.id]: { ...(prev[a.id] as EditDraft), query: e.target.value, error: null } }))}
                          rows={3}
                          spellCheck={false}
                          className={`${INPUT_CLASS} font-mono text-xs`}
                        />
                      </label>
                    )}
                    {edits[a.id]?.error && <p role="alert" className="mt-2 text-xs text-red-600">{edits[a.id]?.error}</p>}
                    <div className="mt-3 flex flex-wrap gap-2">
                      <button
                        type="button"
                        onClick={() => void approveEdited(a)}
                        disabled={action !== undefined}
                        className="inline-flex items-center gap-2 rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white shadow-sm transition hover:bg-indigo-500 disabled:opacity-60"
                      >
                        {action === 'APPROVE' ? <Spinner /> : <Check className="h-4 w-4" aria-hidden="true" />}
                        Approve with changes
                      </button>
                      <button
                        type="button"
                        onClick={() => setEdits((prev) => ({ ...prev, [a.id]: undefined }))}
                        className="rounded-lg border border-slate-200 bg-white px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50"
                      >
                        Cancel edit
                      </button>
                    </div>
                  </div>
                )}

                {isPending && editUpsell === a.id && <EditUpsell onOpenLicense={onOpenLicense} onClose={() => setEditUpsell(null)} />}

                {a.response_preview && (
                  <div className="mt-4">
                    <p className="mb-1.5 text-xs font-semibold uppercase tracking-wider text-slate-500">Response preview</p>
                    <pre
                      className={`max-h-40 overflow-auto whitespace-pre-wrap break-all rounded-lg border p-3 font-mono text-xs ${
                        isFailed ? 'border-red-200 bg-red-50 text-red-900' : 'border-emerald-200 bg-emerald-50 text-emerald-900'
                      }`}
                    >
                      {a.response_preview}
                    </pre>
                  </div>
                )}

                {a.revoked_at && (
                  <p className="mt-4 rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-800">
                    Revoked {formatTime(a.revoked_at)} by {a.revoked_by ?? 'an admin'} · rollback webhook: {a.rollback_status ?? '—'}
                  </p>
                )}

                {cardError && (
                  <div role="alert" className="mt-4 flex items-start justify-between gap-3 rounded-lg border border-red-200 bg-red-50 px-3 py-2.5 text-sm text-red-800">
                    <span className="flex items-start gap-2">
                      <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
                      <span>{cardError}</span>
                    </span>
                    <button onClick={() => setCardErrors((prev) => ({ ...prev, [a.id]: undefined }))} className="shrink-0 text-red-700 hover:text-red-900" aria-label="Dismiss error">
                      <X className="h-4 w-4" aria-hidden="true" />
                    </button>
                  </div>
                )}

                {isFailed && (
                  <p className="mt-4 text-xs text-slate-600">
                    The replay did not complete. The target may still have received the request, so check it before retrying.
                  </p>
                )}

                {(isPending || isFailed || canRevoke) && readOnly && (
                  <p className="mt-4 text-xs font-medium text-amber-700">Read-only mode: only admins can approve, reject or revoke.</p>
                )}

                <div className="mt-4 flex flex-wrap gap-3">
                  {(isPending || isFailed) && (
                    <>
                      <button
                        onClick={() => void decide(a.id, isFailed ? 'RETRY' : 'APPROVE')}
                        disabled={action !== undefined || readOnly}
                        title={readOnly ? READ_ONLY_HINT : undefined}
                        className="inline-flex items-center gap-2 rounded-lg bg-emerald-600 px-4 py-2 text-sm font-semibold text-white shadow-sm transition hover:bg-emerald-500 disabled:cursor-not-allowed disabled:opacity-60"
                      >
                        {action === 'APPROVE' || action === 'RETRY' ? <Spinner /> : <Check className="h-4 w-4" aria-hidden="true" />}
                        {isFailed ? 'Retry' : 'Approve & Execute'}
                      </button>
                      {isPending && !edits[a.id] && (
                        <button
                          onClick={() => startEdit(a)}
                          disabled={action !== undefined || readOnly}
                          title={
                            readOnly
                              ? READ_ONLY_HINT
                              : canEdit === false
                                ? 'Edit & Approve is a Mont Pro feature (7-day instant trial available). Click to learn more.'
                                : 'Change the payload (e.g. lower a refund amount) before it runs'
                          }
                          className="inline-flex items-center gap-2 rounded-lg border border-indigo-200 bg-white px-4 py-2 text-sm font-semibold text-indigo-700 shadow-sm transition hover:bg-indigo-50 disabled:cursor-not-allowed disabled:opacity-60"
                        >
                          <PencilLine className="h-4 w-4" aria-hidden="true" />
                          Edit &amp; Approve
                          {canEdit === false && <ProBadge />}
                        </button>
                      )}
                      <button
                        onClick={() => void decide(a.id, 'REJECT')}
                        disabled={action !== undefined || readOnly}
                        title={readOnly ? READ_ONLY_HINT : undefined}
                        className="inline-flex items-center gap-2 rounded-lg border border-red-200 bg-white px-4 py-2 text-sm font-semibold text-red-600 shadow-sm transition hover:bg-red-50 disabled:cursor-not-allowed disabled:opacity-60"
                      >
                        {action === 'REJECT' ? <Spinner /> : <X className="h-4 w-4" aria-hidden="true" />}
                        Reject
                      </button>
                    </>
                  )}
                  {canRevoke && (
                    <button
                      onClick={() =>
                        setRevokeTarget({
                          actionId: a.id,
                          method: a.method,
                          path: a.path,
                          agentKey: a.agent_key,
                          agentKeyPrefix: a.agent_key_prefix,
                          callerIp: a.caller_ip,
                        })
                      }
                      disabled={readOnly}
                      title={readOnly ? READ_ONLY_HINT : 'Block this caller, reject its queued requests and fire the rollback webhook'}
                      className="inline-flex items-center gap-2 rounded-lg border border-red-300 bg-red-50 px-4 py-2 text-sm font-semibold text-red-700 shadow-sm transition hover:bg-red-100 disabled:cursor-not-allowed disabled:opacity-60"
                    >
                      <ShieldOff className="h-4 w-4" aria-hidden="true" />
                      Revoke &amp; Block Caller
                    </button>
                  )}
                </div>
              </div>
            )
          })}
          {truncated && (
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-dashed border-slate-300 bg-white px-5 py-3 text-sm text-slate-600">
              <span>
                Showing the newest {visible.length.toLocaleString()} of {matching.toLocaleString()}. Search by ID above to jump to a specific request.
              </span>
              {query.limit < 500 && (
                <button
                  type="button"
                  onClick={() => setQuery({ limit: Math.min(query.limit + APPROVALS_PAGE, 500) })}
                  className="rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-sm font-medium text-slate-700 shadow-sm hover:bg-slate-50"
                >
                  Show {Math.min(APPROVALS_PAGE, 500 - query.limit, matching - visible.length)} more
                </button>
              )}
            </div>
          )}
        </div>
      )}

      {revokeTarget && <RevokeModal target={revokeTarget} onClose={() => setRevokeTarget(null)} onDone={onRevoked} />}
    </>
  )
}
