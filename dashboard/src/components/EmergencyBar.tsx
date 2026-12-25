import { useCallback, useEffect, useState } from 'react'
import type { ReactNode } from 'react'
import { FileText, FlaskConical, Hand, OctagonX, ShieldCheck, X } from 'lucide-react'
import { api, errorMessage } from '../lib/api'
import type { AuditDigest, EmergencyMode, ProtectionSummary } from '../lib/types'
import { formatTime, READ_ONLY_HINT } from '../lib/utils'
import { Spinner } from './ui'

const money = (n: number) => n.toLocaleString('en-US', { maximumFractionDigits: 2 })

/** Last 24 h protection summary (mode, money protected, ...). Never throws. */
async function fetchSummary(): Promise<{ summary: ProtectionSummary } | { error: string }> {
  try {
    return { summary: (await api.get<ProtectionSummary>('/protection/summary', { params: { hours: 24 } })).data }
  } catch (err) {
    return { error: errorMessage(err) }
  }
}

const MODES: { mode: EmergencyMode; label: string; hint: string; active: string; icon: ReactNode }[] = [
  {
    mode: 'normal',
    label: 'Normal',
    hint: 'Your rules decide',
    active: 'bg-emerald-600 text-white',
    icon: <ShieldCheck className="h-4 w-4" aria-hidden="true" />,
  },
  {
    mode: 'approval_only',
    label: 'Approval-only',
    hint: 'Every write waits for a human; reads still work',
    active: 'bg-amber-500 text-white',
    icon: <Hand className="h-4 w-4" aria-hidden="true" />,
  },
  {
    mode: 'lockdown',
    label: 'Lockdown',
    hint: 'Refuse every agent request now; nothing queued can run',
    active: 'bg-red-600 text-white',
    icon: <OctagonX className="h-4 w-4" aria-hidden="true" />,
  },
]

const MODE_SOURCE = { option: 'the --monitor flag', env: 'MONT_MODE', config: 'config.json', default: 'the default' }

/** Impossible-to-miss notice while rules are only simulated. Shown on every tab, to every role. */
function MonitorBanner({ policyMode, emergency }: { policyMode: NonNullable<ProtectionSummary['policyMode']>; emergency: EmergencyMode }) {
  const global = policyMode.mode === 'monitor'
  if (!global && policyMode.monitoredRules === 0) return null
  if (!global) {
    return (
      <div role="status" className="border-b border-orange-300 bg-orange-50 text-xs text-orange-950">
        <div className="mx-auto flex max-w-5xl items-center gap-2 px-10 py-2">
          <FlaskConical className="h-4 w-4 shrink-0 text-orange-700" aria-hidden="true" />
          <span>
            <strong>MONITOR MODE (DRY RUN)</strong> on {policyMode.monitoredRules} rule{policyMode.monitoredRules === 1 ? '' : 's'}: blocks and
            approvals there are bypassed and only logged. All other rules are enforced.
          </span>
        </div>
      </div>
    )
  }
  return (
    <div role="alert" className="border-b-2 border-orange-700 bg-orange-600 text-sm text-white">
      <div className="mx-auto flex max-w-5xl items-start gap-3 px-10 py-3">
        <FlaskConical className="mt-0.5 h-5 w-5 shrink-0" aria-hidden="true" />
        <div>
          <p className="font-bold tracking-wide">MONITOR MODE (DRY RUN)</p>
          <p className="mt-0.5">
            {emergency === 'lockdown' ? (
              <>Lockdown is on and enforced, so every agent request is refused. When it ends, default-deny and rule blocks are bypassed again.</>
            ) : (
              <>
                <strong>Default-deny and rule blocks are bypassed.</strong> Unlisted endpoints and tools, BLOCK rules, approvals, budgets and rate
                limits are only logged as “would block” / “would require approval”, and the request is forwarded.
              </>
            )}
          </p>
          <p className="mt-0.5 text-xs text-orange-50">
            Still enforced: lockdown, approval-only mode, blocked callers and agent keys.
            {policyMode.enforcedRules > 0 && ` ${policyMode.enforcedRules} ${policyMode.enforcedRules === 1 ? 'rule opts out and stays' : 'rules opt out and stay'} enforced.`} Set by{' '}
            {MODE_SOURCE[policyMode.source]}.
          </p>
        </div>
      </div>
    </div>
  )
}

/**
 * Always-visible strip: the emergency switch plus the last 24 hours at a glance
 * (money protected, blocked, waiting for approval, budgets).
 */
export function EmergencyBar({
  readOnly,
  workspace = 'default',
  multiWorkspace = false,
}: {
  readOnly: boolean
  /** Selected workspace slug, or 'all'. */
  workspace?: string
  multiWorkspace?: boolean
}) {
  // A client workspace has its own switch; the default workspace and 'All Clients' drive the global one.
  const scope = multiWorkspace && workspace !== 'all' && workspace !== 'default' ? 'client' : 'global'
  const [summary, setSummary] = useState<ProtectionSummary | null>(null)
  const [busy, setBusy] = useState<EmergencyMode | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [digest, setDigest] = useState<AuditDigest | null>(null)
  /** Workspace the open digest panel belongs to (null = closed). Switching workspace hides it. */
  const [digestFor, setDigestFor] = useState<string | null>(null)
  const [digestBusy, setDigestBusy] = useState(false)
  const [digestError, setDigestError] = useState<string | null>(null)
  const digestOpen = digestFor === workspace

  async function openDigest() {
    setDigestFor(workspace)
    if (digestFor !== workspace) setDigest(null)
    setDigestBusy(true)
    setDigestError(null)
    try {
      const res = await api.get<AuditDigest>('/audit/digest')
      setDigest(res.data)
    } catch (err) {
      setDigestError(errorMessage(err))
    } finally {
      setDigestBusy(false)
    }
  }

  const show = useCallback((r: Awaited<ReturnType<typeof fetchSummary>>) => {
    if ('summary' in r) {
      setSummary(r.summary)
      setError(null)
    } else setError(r.error)
  }, [])

  /** After switching modes. */
  const load = useCallback(async () => {
    show(await fetchSummary())
  }, [show])

  useEffect(() => {
    let live = true
    const refresh = () =>
      void fetchSummary().then((r) => {
        if (live) show(r)
      })
    refresh()
    const id = window.setInterval(() => {
      if (!document.hidden) refresh()
    }, 10000)
    return () => {
      live = false
      window.clearInterval(id)
    }
  }, [show])

  async function switchTo(mode: EmergencyMode) {
    if (readOnly || !summary || summary.emergency.mode === mode) return
    let reason: string | null = null
    if (mode !== 'normal') {
      const who = scope === 'client' ? `this client's (${workspace})` : multiWorkspace ? "ALL clients'" : 'all'
      reason = window.prompt(
        mode === 'lockdown' ? `Lock down ${who} agent traffic. Reason (optional):` : `Require approval for every write (${scope === 'client' ? workspace : 'all clients'}). Reason (optional):`,
        ''
      )
      if (reason === null) return // cancelled
    }
    setBusy(mode)
    try {
      await api.post('/emergency', { mode, reason: reason || null })
      await load()
    } catch (err) {
      setError(errorMessage(err))
    } finally {
      setBusy(null)
    }
  }

  const current = summary?.emergency.mode ?? 'normal'
  const tone =
    current === 'lockdown' ? 'border-red-300 bg-red-50' : current === 'approval_only' ? 'border-amber-300 bg-amber-50' : 'border-slate-200 bg-white'

  const monitored = (summary?.counts.WOULD_BLOCK ?? 0) + (summary?.counts.WOULD_REQUIRE_APPROVAL ?? 0)
  const shadowHits = summary?.shadow ? summary.shadow.wouldBlock + summary.shadow.wouldHold - monitored : 0

  return (
    <>
    {summary?.policyMode && <MonitorBanner policyMode={summary.policyMode} emergency={current} />}
    <div className={`border-b ${tone}`}>
      <div className="mx-auto flex max-w-5xl flex-wrap items-center justify-between gap-3 px-10 py-3">
        <div className="flex items-center gap-2">
        {multiWorkspace && (
          <span className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">
            {scope === 'client' ? `Client switch · ${workspace}` : 'Global switch · all clients'}
          </span>
        )}
        <div role="radiogroup" aria-label="Emergency mode" className="inline-flex rounded-lg bg-slate-100 p-1">
          {MODES.map((m) => {
            const active = current === m.mode
            return (
              <button
                key={m.mode}
                type="button"
                role="radio"
                aria-checked={active}
                title={readOnly ? READ_ONLY_HINT : m.hint}
                disabled={readOnly || busy !== null}
                onClick={() => void switchTo(m.mode)}
                className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-semibold transition disabled:cursor-not-allowed ${
                  active ? m.active : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {busy === m.mode ? <Spinner className="h-3.5 w-3.5" /> : m.icon}
                {m.label}
              </button>
            )
          })}
        </div>
        </div>

        {summary && (
          <div className="flex flex-wrap items-center gap-x-5 gap-y-1 text-xs text-slate-600">
            <span>
              <strong className="text-sm text-emerald-700">{money(summary.moneyProtected)}</strong> protected (24h)
            </span>
            <span>
              <strong className="text-slate-900">{summary.counts.BLOCKED + summary.counts.RATE_LIMITED}</strong> refused
            </span>
            <span>
              <strong className="text-slate-900">{summary.counts.ALLOWED + summary.counts.APPROVED + monitored + (summary.counts.WOULD_REDACT ?? 0) - (summary.monitoredResponses ?? 0)}</strong> allowed
            </span>
            <span className={summary.pending > 0 ? 'font-semibold text-amber-700' : ''}>
              <strong>{summary.pending}</strong> waiting for you
            </span>
            {monitored > 0 && (
              <span className="font-semibold text-orange-700" title="Forwarded in monitor mode (dry run), although a rule or in-flight redaction would have stopped them">
                <strong>{monitored}</strong> would be stopped
                {(summary.moneyMonitored ?? 0) > 0 && ` (${money(summary.moneyMonitored ?? 0)})`}
              </span>
            )}
            {shadowHits > 0 && (
              <span title="SHADOW rules: requests let through that an enforced rule would have blocked / held">
                <strong className="text-slate-900">{shadowHits}</strong> shadow hits
              </span>
            )}
            {summary.budgets.map((b) => (
              <span key={`${b.workspaceSlug ?? ''}:${b.ruleKey}`} title={`${b.ruleKey}: per ${b.windowMinutes} min${b.per === 'caller' ? ', per agent' : ''}`}>
                Budget {b.workspaceSlug && b.workspaceSlug !== 'default' && workspace === 'all' ? `[${b.workspaceSlug}] ` : ''}
                <span className="font-mono">{b.ruleKey.replace(/^[A-Z]+ /, '')}</span>:{' '}
                <strong className={b.remaining <= 0 ? 'text-red-700' : 'text-slate-900'}>
                  {money(b.spent)}/{money(b.max)}
                </strong>
              </span>
            ))}
            <button
              type="button"
              onClick={() => void openDigest()}
              disabled={digestBusy}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-semibold text-slate-700 hover:bg-slate-50 disabled:cursor-wait"
              title="Last 24 hours in one sentence, computed on this machine"
            >
              {digestBusy ? <Spinner className="h-3.5 w-3.5" /> : <FileText className="h-3.5 w-3.5" aria-hidden="true" />}
              View Daily Digest
            </button>
          </div>
        )}
      </div>
      {digestOpen && (
        <div className="mx-auto max-w-5xl px-10 pb-3">
          <div role="status" aria-live="polite" className="relative rounded-lg border border-emerald-200 bg-emerald-50 px-4 py-3 pr-10 text-sm text-emerald-950">
            <button
              type="button"
              onClick={() => setDigestFor(null)}
              aria-label="Close the daily digest"
              className="absolute right-2 top-2 rounded p-1 text-emerald-700 hover:bg-emerald-100"
            >
              <X className="h-4 w-4" aria-hidden="true" />
            </button>
            <p className="text-[11px] font-semibold uppercase tracking-wide text-emerald-700">
              Daily digest{workspace === 'all' && multiWorkspace ? ' · all clients' : multiWorkspace ? ` · ${workspace}` : ''}
            </p>
            {digestError ? (
              <p className="mt-1 text-red-700">{digestError}</p>
            ) : digest ? (
              <>
                <p className="mt-1 leading-relaxed">{digest.summary}</p>
                <p className="mt-1 text-[11px] text-emerald-800/70">
                  Generated {formatTime(digest.generatedAt)} from your local audit log.
                  {digest.riskyCalls > 0 &&
                    ` The dollar estimate adds up the amount / price of the ${digest.riskyCallsWithAmount} of ${digest.riskyCalls} risky calls that carried one.`}
                </p>
              </>
            ) : (
              <p className="mt-1 text-emerald-800/70">Adding up the last 24 hours…</p>
            )}
          </div>
        </div>
      )}
      {summary && current !== 'normal' && (
        <div className="mx-auto max-w-5xl px-10 pb-2 text-xs font-medium text-slate-700">
          {scope === 'client' ? `[${workspace}] ` : ''}
          {current === 'lockdown' ? 'LOCKDOWN: every agent request is refused.' : 'APPROVAL-ONLY: every write waits for a human.'}
          {scope === 'client' && summary.globalEmergency && summary.globalEmergency.mode !== 'normal' && ' (set by the global switch)'}
          {summary.emergency.reason && <> Reason: “{summary.emergency.reason}”.</>}
          {summary.emergency.changedBy && (
            <>
              {' '}
              Set by {summary.emergency.changedBy}
              {summary.emergency.changedAt ? ` at ${formatTime(summary.emergency.changedAt)}` : ''}.
            </>
          )}
        </div>
      )}
      {error && <div className="mx-auto max-w-5xl px-10 pb-2 text-xs text-red-700">{error}</div>}
    </div>
    </>
  )
}
