import { Fragment, useCallback, useEffect, useState } from 'react'
import { ChevronDown, ChevronRight, ShieldCheck } from 'lucide-react'
import { api, errorMessage } from '../lib/api'
import type { McpTool, McpToolDiff, McpToolsResponse, ToolDiffEntry } from '../lib/types'
import type { Tone } from '../lib/tones'
import { formatTime, READ_ONLY_HINT } from '../lib/utils'
import { Badge, ErrorBanner, PageHeader, RefreshButton, Spinner, SuccessBanner } from '../components/ui'

const STATUS_TONES: Record<McpTool['status'], Tone> = { approved: 'green', flagged: 'amber', quarantined: 'red' }

const ON_CHANGE = {
  quarantine: 'A changed definition is hidden and its calls are blocked until an admin approves it.',
  alert: 'A changed definition is forwarded and flagged. The approved one stays pinned.',
  approve: 'A changed definition is forwarded and pinned at once, without review.',
}
const ON_POISON = {
  quarantine: 'Suspicious definitions are quarantined.',
  sanitize: 'Suspicious definitions are cleaned, or quarantined when that is not enough.',
  monitor: 'Suspicious definitions are only logged.',
}

/** GET /tools. Never throws. */
async function fetchTools(): Promise<{ data: McpToolsResponse } | { error: string }> {
  try {
    return { data: (await api.get<McpToolsResponse>('/tools')).data }
  } catch (err) {
    return { error: errorMessage(err) }
  }
}

function DiffList({ entries }: { entries: ToolDiffEntry[] }) {
  return (
    <ul className="space-y-3">
      {entries.map((e, i) => (
        <li key={`${i}-${e.path}`} className="overflow-hidden rounded-lg border border-slate-200 bg-white">
          <p className="break-all border-b border-slate-100 bg-slate-50 px-3 py-1.5 font-mono text-xs font-semibold text-slate-700">
            {e.path} <span className="font-sans font-normal text-slate-500">({e.kind})</span>
          </p>
          {e.before !== null && (
            <pre className="whitespace-pre-wrap break-all bg-red-50 px-3 py-1.5 font-mono text-xs text-red-900">- {e.before}</pre>
          )}
          {e.after !== null && (
            <pre className="whitespace-pre-wrap break-all bg-emerald-50 px-3 py-1.5 font-mono text-xs text-emerald-900">+ {e.after}</pre>
          )}
        </li>
      ))}
    </ul>
  )
}

/** What changed, what looks suspicious, and the button that trusts exactly this definition. */
function ToolReview({ tool, readOnly, onApproved }: { tool: McpTool; readOnly: boolean; onApproved: (message: string) => void }) {
  const [diff, setDiff] = useState<McpToolDiff | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const { serverId, toolName } = tool

  useEffect(() => {
    let live = true
    api
      .get<McpToolDiff>('/tools/diff', { params: { serverId, toolName } })
      .then((res) => live && setDiff(res.data))
      .catch((err: unknown) => live && setError(errorMessage(err)))
    return () => {
      live = false
    }
  }, [serverId, toolName])

  async function approve(d: McpToolDiff) {
    const ok = window.confirm(
      `Trust this definition of "${d.displayName}"?\n\n${d.observedHash}\n\nAgents will see it and your access rules will apply to its calls again.`
    )
    if (!ok) return
    setBusy(true)
    setError(null)
    try {
      await api.post('/tools/approve', { serverId, toolName, hash: d.observedHash })
      onApproved(`Approved ${d.displayName}. Clients see it the next time they list tools; some need to reconnect.`)
    } catch (err) {
      setError(errorMessage(err))
      setBusy(false)
    }
  }

  if (!diff) {
    return error ? (
      <ErrorBanner message={error} />
    ) : (
      <p className="flex items-center gap-2 text-sm text-slate-500">
        <Spinner /> Loading the definition…
      </p>
    )
  }
  const needsReview = diff.status !== 'approved' || diff.pendingHash !== null
  return (
    <div className="min-w-0 space-y-4">
      {error && <ErrorBanner message={error} onDismiss={() => setError(null)} />}
      {diff.reason && <p className="break-words text-sm font-medium text-red-800">Why: {diff.reason}</p>}
      <dl className="grid min-w-0 gap-3 text-xs sm:grid-cols-2">
        <div className="min-w-0">
          <dt className="font-semibold text-slate-500">Pinned definition</dt>
          <dd className="break-all font-mono text-slate-800">{diff.pinnedHash}</dd>
          <dd className="text-slate-500">{diff.approvedBy ? `Trusted by ${diff.approvedBy}` : 'Never approved'}</dd>
        </div>
        <div className="min-w-0">
          <dt className="font-semibold text-slate-500">Offered by the server now</dt>
          <dd className="break-all font-mono text-slate-800">{diff.observedHash}</dd>
          <dd className="text-slate-500">First seen {formatTime(diff.firstSeenAt)}</dd>
        </div>
      </dl>

      {diff.findings.length > 0 && (
        <section>
          <h4 className="mb-1.5 text-xs font-semibold uppercase tracking-wider text-slate-500">Suspicious text</h4>
          <ul className="space-y-1.5">
            {diff.findings.map((f, i) => (
              <li key={i} className={`rounded-md border px-3 py-2 text-xs ${f.severity === 'high' ? 'border-red-200 bg-red-50 text-red-900' : 'border-amber-200 bg-amber-50 text-amber-900'}`}>
                <strong>{f.rule}</strong> at <span className="break-all font-mono">{f.path}</span>
                <span className="mt-0.5 block break-all font-mono">{f.excerpt}</span>
              </li>
            ))}
          </ul>
        </section>
      )}

      <section>
        <h4 className="mb-1.5 text-xs font-semibold uppercase tracking-wider text-slate-500">
          {diff.changes.length > 0 ? 'Changes since the pinned definition' : 'Definition'}
        </h4>
        <DiffList entries={diff.changes.length > 0 ? diff.changes : diff.definition} />
      </section>

      {needsReview && (
        <button
          type="button"
          onClick={() => void approve(diff)}
          disabled={readOnly || busy}
          title={readOnly ? READ_ONLY_HINT : 'Pin the definition shown here'}
          className="inline-flex items-center gap-2 rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white shadow-sm transition hover:bg-indigo-500 disabled:cursor-not-allowed disabled:opacity-60"
        >
          {busy ? <Spinner /> : <ShieldCheck className="h-4 w-4" aria-hidden="true" />}
          Approve this definition
        </button>
      )}
    </div>
  )
}

export function ToolsTab({ readOnly }: { readOnly: boolean }) {
  const [data, setData] = useState<McpToolsResponse | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [open, setOpen] = useState<string | null>(null)

  const show = useCallback((r: Awaited<ReturnType<typeof fetchTools>>) => {
    if ('data' in r) {
      setData(r.data)
      setError(null)
    } else setError(r.error)
    setLoading(false)
  }, [])

  const reload = useCallback(async () => {
    setLoading(true)
    show(await fetchTools())
  }, [show])

  useEffect(() => {
    let live = true
    void fetchTools().then((r) => {
      if (live) show(r)
    })
    return () => {
      live = false
    }
  }, [show])

  const tools = data?.tools ?? []
  return (
    <>
      <PageHeader
        title="MCP Tools"
        subtitle="Every tool your MCP servers offer, pinned to the definition you trusted. Shared by all workspaces."
        action={<RefreshButton onClick={() => void reload()} loading={loading} />}
      />
      {error && <ErrorBanner message={error} onDismiss={() => setError(null)} />}
      {notice && <SuccessBanner message={notice} onDismiss={() => setNotice(null)} />}

      {data && (
        <p className="mb-4 text-sm text-slate-600">
          {data.effectiveMode === 'monitor' && <strong>Monitor mode is on: nothing below is blocked, only logged. </strong>}
          {data.policy.rugPull.trustOnFirstUse ? 'New tools are trusted on first use.' : 'New tools need approval before agents can use them.'}{' '}
          {ON_CHANGE[data.policy.rugPull.onChange]} {ON_POISON[data.policy.toolPoisoning.action]}
        </p>
      )}

      <div className="w-full max-w-full overflow-x-auto rounded-xl border border-slate-200 bg-white shadow-sm">
        <table className="w-full min-w-[44rem] table-fixed divide-y divide-slate-200">
          <colgroup>
            <col />
            <col className="w-[16rem]" />
            <col className="w-[9rem]" />
            <col className="w-[12rem]" />
          </colgroup>
          <thead className="bg-slate-50">
            <tr>
              {['Tool', 'Server', 'Status', 'Last change'].map((h) => (
                <th key={h} scope="col" className="px-4 py-3 text-left text-xs font-semibold uppercase tracking-wider text-slate-500">
                  {h}
                </th>
              ))}
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {tools.length === 0 ? (
              <tr>
                <td colSpan={4} className="px-4 py-12 text-center text-sm text-slate-500">
                  {loading ? 'Loading…' : 'No MCP tools recorded yet. They appear when a client first lists them through the gateway.'}
                </td>
              </tr>
            ) : (
              tools.map((t) => {
                const key = `${t.serverId}\n${t.toolName}`
                const isOpen = open === key
                return (
                  <Fragment key={key}>
                    <tr className="transition hover:bg-slate-50">
                      <td className="px-4 py-3.5">
                        <button
                          type="button"
                          onClick={() => setOpen(isOpen ? null : key)}
                          aria-expanded={isOpen}
                          className="-ml-1 inline-flex min-w-0 max-w-full items-center gap-1 text-left font-mono text-sm text-slate-900"
                        >
                          {isOpen ? <ChevronDown className="h-4 w-4 shrink-0 text-slate-400" aria-hidden="true" /> : <ChevronRight className="h-4 w-4 shrink-0 text-slate-400" aria-hidden="true" />}
                          <span className="min-w-0 break-all">{t.displayName}</span>
                        </button>
                      </td>
                      <td className="break-all px-4 py-3.5 font-mono text-xs text-slate-600">{t.serverId}</td>
                      <td className="px-4 py-3.5">
                        <Badge tone={STATUS_TONES[t.status]}>{t.status}</Badge>
                      </td>
                      <td className="px-4 py-3.5 text-xs text-slate-500">{formatTime(t.updatedAt)}</td>
                    </tr>
                    {isOpen && (
                      <tr className="bg-slate-50">
                        <td colSpan={4} className="min-w-0 px-4 py-4">
                          <ToolReview
                            key={t.updatedAt}
                            tool={t}
                            readOnly={readOnly}
                            onApproved={(message) => {
                              setNotice(message)
                              void reload()
                            }}
                          />
                        </td>
                      </tr>
                    )}
                  </Fragment>
                )
              })
            )}
          </tbody>
        </table>
      </div>
    </>
  )
}
