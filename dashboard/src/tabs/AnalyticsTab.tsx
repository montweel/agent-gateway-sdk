import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Activity, BarChart3, Bot, ChevronDown, EyeOff, Filter, ListFilter, ShieldAlert, SlidersHorizontal } from 'lucide-react'
import { api, errorMessage } from '../lib/api'
import type { HourlyBucket, AnalyticsResponse, LogStatus } from '../lib/types'
import { formatBucketLabel } from '../lib/utils'
import { ProBadge } from '../components/LicenseCard'
import { ErrorBanner, MethodBadge, PageHeader, RefreshButton } from '../components/ui'
import type { LogsFilter } from './LogsTab'

type WindowId = '1h' | '2h' | '24h' | '1w'
const WINDOW_MS: Record<WindowId, number> = { '1h': 3_600_000, '2h': 7_200_000, '24h': 86_400_000, '1w': 604_800_000 }

/**
 * "View Logs" / "Edit Rule" for one endpoint row. Closes on outside click, Escape or scroll.
 * The menu is position: fixed at the button, because the table sits in an overflow-x-auto
 * wrapper that would clip an absolutely positioned dropdown.
 */
function EndpointActions({
  method,
  path,
  readOnly,
  onViewLogs,
  onEditRule,
}: {
  method: string
  path: string
  readOnly: boolean
  onViewLogs: () => void
  onEditRule: () => void
}) {
  const [menuAt, setMenuAt] = useState<{ top: number; left: number } | null>(null)
  const open = menuAt !== null
  const ref = useRef<HTMLDivElement>(null)

  useEffect(() => {
    if (!open) return
    const close = () => setMenuAt(null)
    const onDown = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) close()
    }
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') close()
    }
    document.addEventListener('mousedown', onDown)
    document.addEventListener('keydown', onKey)
    // Capture: the page scrolls inside <main>, not the window.
    window.addEventListener('scroll', close, true)
    window.addEventListener('resize', close)
    return () => {
      document.removeEventListener('mousedown', onDown)
      document.removeEventListener('keydown', onKey)
      window.removeEventListener('scroll', close, true)
      window.removeEventListener('resize', close)
    }
  }, [open])

  function toggle(e: React.MouseEvent<HTMLButtonElement>) {
    if (open) {
      setMenuAt(null)
      return
    }
    const r = e.currentTarget.getBoundingClientRect()
    const MENU_W = 192
    setMenuAt({ top: r.bottom + 4, left: Math.max(8, Math.min(r.left, window.innerWidth - MENU_W - 8)) })
  }
  const setOpen = (v: boolean) => {
    if (!v) setMenuAt(null)
  }

  const item = 'flex w-full items-center gap-2 px-3 py-2 text-left text-xs font-medium text-slate-700 hover:bg-slate-50'
  return (
    <div ref={ref} className="relative min-w-0">
      <button
        type="button"
        onClick={toggle}
        aria-haspopup="menu"
        aria-expanded={open}
        title={`Actions for ${method} ${path}`}
        className="group flex min-w-0 items-center gap-2 rounded-md px-1 py-0.5 text-left hover:bg-indigo-50"
      >
        <MethodBadge method={method} />
        <span className="truncate font-mono font-medium text-slate-800 group-hover:text-indigo-700 group-hover:underline">{path}</span>
        <ChevronDown className="h-3.5 w-3.5 shrink-0 text-slate-400" aria-hidden="true" />
      </button>
      {menuAt && (
        <div
          role="menu"
          style={{ top: menuAt.top, left: menuAt.left }}
          className="fixed z-40 w-48 overflow-hidden rounded-lg border border-slate-200 bg-white py-1 shadow-lg"
        >
          <button
            type="button"
            role="menuitem"
            className={item}
            onClick={() => {
              setOpen(false)
              onViewLogs()
            }}
          >
            <ListFilter className="h-3.5 w-3.5 text-indigo-600" aria-hidden="true" /> View Logs
          </button>
          <button
            type="button"
            role="menuitem"
            className={item}
            onClick={() => {
              setOpen(false)
              onEditRule()
            }}
          >
            <SlidersHorizontal className="h-3.5 w-3.5 text-indigo-600" aria-hidden="true" /> {readOnly ? 'View Rule' : 'Edit Rule'}
          </button>
        </div>
      )}
    </div>
  )
}
const WINDOWS: { id: WindowId; label: string }[] = [
  { id: '1h', label: '1h' },
  { id: '2h', label: '2h' },
  { id: '24h', label: '24h' },
  { id: '1w', label: '1w' },
]

const CHART_SERIES: {
  status: Exclude<LogStatus, 'TOOL_EVENT'>
  label: string
  swatch: string
  textColor: string
}[] = [
  { status: 'ALLOWED', label: 'Allowed', swatch: 'bg-emerald-500', textColor: 'text-emerald-300' },
  { status: 'QUEUED', label: 'Queued', swatch: 'bg-amber-500', textColor: 'text-amber-300' },
  { status: 'BLOCKED', label: 'Blocked', swatch: 'bg-red-500', textColor: 'text-red-300' },
  { status: 'RATE_LIMITED', label: 'Rate Limited', swatch: 'bg-violet-500', textColor: 'text-violet-300' },
  { status: 'APPROVED', label: 'Approved', swatch: 'bg-green-600', textColor: 'text-green-300' },
  { status: 'REJECTED', label: 'Rejected', swatch: 'bg-rose-500', textColor: 'text-rose-300' },
  { status: 'WOULD_BLOCK', label: 'Would block (monitor)', swatch: 'bg-orange-500', textColor: 'text-orange-300' },
  { status: 'WOULD_REQUIRE_APPROVAL', label: 'Would hold (monitor)', swatch: 'bg-yellow-400', textColor: 'text-yellow-200' },
  { status: 'WOULD_REDACT', label: 'Would redact (monitor)', swatch: 'bg-teal-500', textColor: 'text-teal-300' },
]

export function AnalyticsTab({
  isPro,
  onOpenLicense,
  onViewLogs,
  onEditRule,
  readOnly = false,
}: {
  isPro: boolean
  onOpenLicense: () => void
  /** Open Audit Logs with these filters, limited to the last `withinMs` (the window the table counted). */
  onViewLogs?: (filter: LogsFilter, withinMs?: number) => void
  /** Open the rule editor for this method + path (existing rule, or a new pre-filled one). */
  onEditRule?: (method: string, path: string) => void
  readOnly?: boolean
}) {
  const [windowParam, setWindowParam] = useState<WindowId>('24h')
  const [analytics, setAnalytics] = useState<AnalyticsResponse | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [hiddenStatuses, setHiddenStatuses] = useState<Set<LogStatus>>(new Set())
  const requestId = useRef(0)

  const toggleStatus = (status: LogStatus) => {
    setHiddenStatuses((prev) => {
      const next = new Set(prev)
      if (next.has(status)) {
        next.delete(status)
      } else {
        next.add(status)
      }
      return next
    })
  }

  const toggleAnomaliesOnly = () => {
    setHiddenStatuses((prev) => {
      const next = new Set(prev)
      if (next.has('ALLOWED')) {
        next.delete('ALLOWED')
      } else {
        next.add('ALLOWED')
      }
      return next
    })
  }

  // The Refresh button bumps this, which re-runs the fetch effect for the same window.
  const [reloadToken, setReloadToken] = useState(0)
  const requestKey = `${windowParam}#${reloadToken}`
  // "Loading" = what is on screen is not the answer to the current request yet. Derived, so the
  // effect below only sets state once the request has settled.
  const [loadedKey, setLoadedKey] = useState<string | null>(null)
  const loading = loadedKey !== requestKey

  useEffect(() => {
    const thisRequest = ++requestId.current
    api.get<AnalyticsResponse>('/logs/analytics', { params: { window: windowParam } }).then(
      (res) => {
        if (thisRequest !== requestId.current) return
        setAnalytics(res.data)
        setError(null)
        setLoadedKey(requestKey)
      },
      (err: unknown) => {
        if (thisRequest !== requestId.current) return
        setError(errorMessage(err))
        setLoadedKey(requestKey)
      }
    )
  }, [windowParam, requestKey])

  const summary = useMemo(() => {
    const counts: Record<LogStatus, number> = {
      ALLOWED: 0,
      BLOCKED: 0,
      QUEUED: 0,
      RATE_LIMITED: 0,
      APPROVED: 0,
      REJECTED: 0,
      RESPONSE_BLOCKED: 0,
      RESPONSE_SCRUBBED: 0,
      WOULD_BLOCK: 0,
      WOULD_REQUIRE_APPROVAL: 0,
      WOULD_REDACT: 0,
      TOOL_EVENT: 0, // not a request: the server never counts it here
    }
    if (analytics?.statusTotals) {
      for (const item of analytics.statusTotals) {
        if (item.status in counts) counts[item.status] = item.count
      }
    }
    const total =
      counts.ALLOWED +
      counts.BLOCKED +
      counts.QUEUED +
      counts.RATE_LIMITED +
      counts.APPROVED +
      counts.REJECTED +
      counts.WOULD_BLOCK +
      counts.WOULD_REQUIRE_APPROVAL +
      counts.WOULD_REDACT -
      (analytics?.monitoredResponses ?? 0)
    return { ...counts, total }
  }, [analytics])

  // Memoised so the chart memo below does not recompute on every render.
  const hourly = useMemo(() => analytics?.hourly ?? [], [analytics])
  const topEndpoints = analytics?.topEndpoints ?? []
  const topAgents = analytics?.topAgents ?? []

  // Logs opened from a table row cover the same time window the table counted.
  // (Without Pro a 1w request is served as 24h.)
  const shownWindow: WindowId = analytics?.proRequired ? '24h' : windowParam
  const viewLogs = (filter: LogsFilter) => onViewLogs?.(filter, WINDOW_MS[shownWindow])

  // Helper to compute visible total for a bucket based on active legend toggles
  const getVisibleBucketTotal = useCallback(
    (b: HourlyBucket) => {
      let sum = 0
      for (const s of CHART_SERIES) {
        if (!hiddenStatuses.has(s.status)) {
          sum += b[s.status] ?? 0
        }
      }
      return sum
    },
    [hiddenStatuses]
  )

  const maxVisibleBucketTotal = useMemo(
    () => Math.max(...hourly.map((h) => getVisibleBucketTotal(h)), 1),
    [hourly, getVisibleBucketTotal]
  )

  const visibleSummaryTotal = useMemo(() => {
    let sum = 0
    for (const s of CHART_SERIES) {
      if (!hiddenStatuses.has(s.status)) {
        sum += summary[s.status] ?? 0
      }
    }
    return sum
  }, [summary, hiddenStatuses])

  const cards = [
    { label: 'Total Requests', value: summary.total, color: 'text-slate-900' },
    { label: 'Allowed', value: summary.ALLOWED, color: 'text-emerald-600' },
    { label: 'Queued / Approval', value: summary.QUEUED, color: 'text-amber-600' },
    { label: 'Blocked', value: summary.BLOCKED, color: 'text-red-600' },
    { label: 'Rate Limited', value: summary.RATE_LIMITED, color: 'text-violet-600' },
    { label: 'Approved', value: summary.APPROVED, color: 'text-green-600' },
    { label: 'Rejected', value: summary.REJECTED, color: 'text-rose-600' },
    ...(summary.WOULD_BLOCK > 0 ? [{ label: 'Would block (dry run)', value: summary.WOULD_BLOCK, color: 'text-orange-600' }] : []),
    ...(summary.WOULD_REQUIRE_APPROVAL > 0 ? [{ label: 'Would hold (dry run)', value: summary.WOULD_REQUIRE_APPROVAL, color: 'text-yellow-600' }] : []),
    ...(summary.WOULD_REDACT > 0 ? [{ label: 'Would redact (dry run)', value: summary.WOULD_REDACT, color: 'text-teal-600' }] : []),
  ]

  return (
    <>
      <PageHeader
        title="Traffic Analytics"
        subtitle="Inspect agent request distribution, block rates, and traffic trends over time."
        action={
          <div className="flex items-center gap-3">
            <div className="inline-flex rounded-lg bg-slate-200 p-1" role="group" aria-label="Time window">
              {WINDOWS.map((w) => {
                const locked = w.id === '1w' && !isPro
                return (
                  <button
                    key={w.id}
                    onClick={() => (locked ? onOpenLicense() : setWindowParam(w.id))}
                    aria-pressed={windowParam === w.id}
                    title={locked ? 'Pro feature: renew your free Mont Pro key to unlock the 7-day window' : undefined}
                    className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1 text-xs font-semibold transition ${
                      windowParam === w.id
                        ? 'bg-white text-slate-900 shadow-sm'
                        : 'text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    {w.label}
                    {locked && <ProBadge />}
                  </button>
                )
              })}
            </div>
            <RefreshButton onClick={() => setReloadToken((t) => t + 1)} loading={loading} />
          </div>
        }
      />

      {error && <ErrorBanner message={error} onDismiss={() => setError(null)} />}

      <div className="mb-6 grid grid-cols-2 gap-4 sm:grid-cols-4 lg:grid-cols-7">
        {cards.map((c) => (
          <div key={c.label} className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
            <p className="text-sm text-slate-500">{c.label}</p>
            <p className={`mt-1 text-3xl font-semibold ${c.color}`}>{loading ? '–' : c.value}</p>
          </div>
        ))}
      </div>

      {/* 1. Interactive Traffic Volume Breakdown Chart (Option 3) */}
      <div className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="flex items-center gap-2 text-sm font-semibold text-slate-900">
              <BarChart3 className="h-4 w-4 text-indigo-600" aria-hidden="true" />
              Traffic Volume Breakdown ({windowParam.toUpperCase()} Window)
            </h2>
            <p className="mt-0.5 text-xs text-slate-500">
              Click any status pill to toggle visibility and dynamically rescale the chart around anomalies.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs">
            <button
              type="button"
              onClick={toggleAnomaliesOnly}
              className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 font-medium transition ${
                hiddenStatuses.has('ALLOWED')
                  ? 'border-indigo-200 bg-indigo-50 text-indigo-700'
                  : 'border-slate-200 bg-slate-50 text-slate-600 hover:bg-slate-100'
              }`}
              title="Hide routine Allowed requests to zoom in on security & governance events"
            >
              <Filter className="h-3 w-3" />
              {hiddenStatuses.has('ALLOWED') ? 'Showing Governance / Anomalies' : 'Hide Allowed'}
            </button>

            <div className="mx-1 h-4 w-px bg-slate-200" />

            {CHART_SERIES.map(({ status, swatch, label }) => {
              const isHidden = hiddenStatuses.has(status)
              return (
                <button
                  key={status}
                  type="button"
                  onClick={() => toggleStatus(status)}
                  aria-pressed={!isHidden}
                  className={`flex items-center gap-1.5 rounded-md border px-2.5 py-1 transition ${
                    isHidden
                      ? 'border-slate-200 bg-slate-50 text-slate-400 line-through opacity-60'
                      : 'border-slate-200 bg-white text-slate-700 shadow-2xs hover:bg-slate-50'
                  }`}
                >
                  <span className={`h-2.5 w-2.5 rounded-xs ${isHidden ? 'bg-slate-300' : swatch}`} />
                  <span>{label}</span>
                </button>
              )
            })}
          </div>
        </div>

        {loading && !analytics ? (
          <div className="mt-8 h-64 animate-pulse rounded-lg bg-slate-100" />
        ) : hourly.length === 0 || summary.total === 0 ? (
          <div className="mt-8 flex h-64 flex-col items-center justify-center rounded-lg border border-dashed border-slate-200 bg-slate-50/50 text-xs text-slate-400">
            <Activity className="mb-2 h-6 w-6 text-slate-300" aria-hidden="true" />
            No traffic recorded in the selected {windowParam} timeframe.
          </div>
        ) : visibleSummaryTotal === 0 ? (
          <div className="mt-8 flex h-64 flex-col items-center justify-center rounded-lg border border-dashed border-slate-200 bg-slate-50/50 text-xs text-slate-400">
            <EyeOff className="mb-2 h-6 w-6 text-slate-300" aria-hidden="true" />
            No requests match the currently selected status filters.
          </div>
        ) : (
          <div className="mt-8">
            <div className="flex h-60 items-end gap-2 border-b border-slate-200 pb-2 pt-6">
              {hourly.map((bucket) => {
                const visibleTotal = getVisibleBucketTotal(bucket)
                const heightPct =
                  visibleTotal > 0 ? Math.max(Math.round((visibleTotal / maxVisibleBucketTotal) * 100), 8) : 0
                const pct = (status: LogStatus, n: number) =>
                  !hiddenStatuses.has(status) && visibleTotal > 0 ? (n / visibleTotal) * 100 : 0

                const allowedPct = pct('ALLOWED', bucket.ALLOWED)
                const queuedPct = pct('QUEUED', bucket.QUEUED)
                const blockedPct = pct('BLOCKED', bucket.BLOCKED)
                const ratePct = pct('RATE_LIMITED', bucket.RATE_LIMITED)
                const approvedPct = pct('APPROVED', bucket.APPROVED)
                const rejectedPct = pct('REJECTED', bucket.REJECTED)
                const wouldBlock = bucket.WOULD_BLOCK ?? 0
                const wouldHold = bucket.WOULD_REQUIRE_APPROVAL ?? 0
                const wouldBlockPct = pct('WOULD_BLOCK', wouldBlock)
                const wouldHoldPct = pct('WOULD_REQUIRE_APPROVAL', wouldHold)
                const wouldRedact = bucket.WOULD_REDACT ?? 0
                const wouldRedactPct = pct('WOULD_REDACT', wouldRedact)

                return (
                  <div key={bucket.hour} className="group relative flex h-full flex-1 flex-col items-center justify-end">
                    <div className="pointer-events-none absolute -top-3 z-30 hidden -translate-y-full rounded-lg bg-slate-900 px-3 py-2 text-xs text-white shadow-xl group-hover:block">
                      <p className="font-semibold text-slate-200">{formatBucketLabel(bucket.hour, windowParam)}</p>
                      <div className="mt-1.5 space-y-1 whitespace-nowrap">
                        {!hiddenStatuses.has('ALLOWED') && bucket.ALLOWED > 0 && (
                          <p className="text-emerald-300">Allowed: {bucket.ALLOWED}</p>
                        )}
                        {!hiddenStatuses.has('QUEUED') && bucket.QUEUED > 0 && (
                          <p className="text-amber-300">Queued: {bucket.QUEUED}</p>
                        )}
                        {!hiddenStatuses.has('BLOCKED') && bucket.BLOCKED > 0 && (
                          <p className="text-red-300">Blocked: {bucket.BLOCKED}</p>
                        )}
                        {!hiddenStatuses.has('RATE_LIMITED') && bucket.RATE_LIMITED > 0 && (
                          <p className="text-violet-300">Rate Limited: {bucket.RATE_LIMITED}</p>
                        )}
                        {!hiddenStatuses.has('APPROVED') && (bucket.APPROVED ?? 0) > 0 && (
                          <p className="text-green-300">Approved: {bucket.APPROVED}</p>
                        )}
                        {!hiddenStatuses.has('REJECTED') && (bucket.REJECTED ?? 0) > 0 && (
                          <p className="text-rose-300">Rejected: {bucket.REJECTED}</p>
                        )}
                        {!hiddenStatuses.has('WOULD_BLOCK') && wouldBlock > 0 && <p className="text-orange-300">Would block (dry run): {wouldBlock}</p>}
                        {!hiddenStatuses.has('WOULD_REQUIRE_APPROVAL') && wouldHold > 0 && (
                          <p className="text-yellow-200">Would hold (dry run): {wouldHold}</p>
                        )}
                        {!hiddenStatuses.has('WOULD_REDACT') && wouldRedact > 0 && <p className="text-teal-300">Would redact (dry run): {wouldRedact}</p>}
                        <p className="border-t border-slate-700 pt-1 font-semibold text-white">
                          Visible Total: {visibleTotal}
                        </p>
                      </div>
                    </div>

                    {visibleTotal > 0 ? (
                      <div
                        className="flex w-full max-w-[36px] flex-col overflow-hidden rounded-t transition-all group-hover:brightness-110"
                        style={{ height: `${heightPct}%` }}
                      >
                        {wouldBlockPct > 0 && <div style={{ height: `${wouldBlockPct}%` }} className="w-full bg-orange-500" />}
                        {wouldHoldPct > 0 && <div style={{ height: `${wouldHoldPct}%` }} className="w-full bg-yellow-400" />}
                        {wouldRedactPct > 0 && <div style={{ height: `${wouldRedactPct}%` }} className="w-full bg-teal-500" />}
                        {rejectedPct > 0 && <div style={{ height: `${rejectedPct}%` }} className="w-full bg-rose-500" />}
                        {approvedPct > 0 && <div style={{ height: `${approvedPct}%` }} className="w-full bg-green-600" />}
                        {ratePct > 0 && <div style={{ height: `${ratePct}%` }} className="w-full bg-violet-500" />}
                        {blockedPct > 0 && <div style={{ height: `${blockedPct}%` }} className="w-full bg-red-500" />}
                        {queuedPct > 0 && <div style={{ height: `${queuedPct}%` }} className="w-full bg-amber-500" />}
                        {allowedPct > 0 && <div style={{ height: `${allowedPct}%` }} className="w-full bg-emerald-500" />}
                      </div>
                    ) : (
                      <div className="h-1.5 w-full max-w-[36px] rounded-t bg-slate-100" />
                    )}

                    <span className="mt-2 max-w-[45px] truncate font-mono text-[10px] text-slate-400">
                      {formatBucketLabel(bucket.hour, windowParam)}
                    </span>
                  </div>
                )
              })}
            </div>
          </div>
        )}
      </div>

      {/* 2. Top Targeted Endpoints & Top Active Agents Breakdown Tables (Option 2) */}
      <div className="mt-6 grid grid-cols-1 gap-6 lg:grid-cols-2">
        {/* Top Targeted Endpoints */}
        <div className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
          <div className="mb-4">
            <h2 className="flex items-center gap-2 text-sm font-semibold text-slate-900">
              <ShieldAlert className="h-4 w-4 text-indigo-600" aria-hidden="true" />
              Top Targeted Endpoints ({windowParam.toUpperCase()})
            </h2>
            <p className="mt-0.5 text-xs text-slate-500">
              API routes ranked by request volume and security intervention rate (Blocked, Queued, Rejected, Rate Limited).
              {onViewLogs && ' Click an endpoint to view its logs or edit its rule.'}
            </p>
          </div>

          {topEndpoints.length === 0 ? (
            <div className="flex h-40 items-center justify-center rounded-lg border border-dashed border-slate-200 bg-slate-50/50 text-xs text-slate-400">
              No endpoint activity in this window.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-200 text-slate-500">
                    <th className="pb-2 font-medium">Endpoint</th>
                    <th className="pb-2 text-right font-medium">Total</th>
                    <th className="pb-2 text-right font-medium">Allowed / Appr.</th>
                    <th className="pb-2 text-right font-medium">Intervened</th>
                    <th className="pb-2 text-right font-medium">Intervention %</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {topEndpoints.map((ep) => {
                    const rate = ep.total > 0 ? Math.round((ep.intervened / ep.total) * 100) : 0
                    return (
                      <tr key={`${ep.method}:${ep.path}`} className="hover:bg-slate-50/80">
                        <td className="py-2.5 pr-3">
                          {onViewLogs && onEditRule ? (
                            <EndpointActions
                              method={ep.method}
                              path={ep.path}
                              readOnly={readOnly}
                              onViewLogs={() => viewLogs({ method: ep.method, path: ep.path })}
                              onEditRule={() => onEditRule(ep.method, ep.path)}
                            />
                          ) : (
                            <div className="flex items-center gap-2">
                              <MethodBadge method={ep.method} />
                              <span className="font-mono font-medium text-slate-800">{ep.path}</span>
                            </div>
                          )}
                        </td>
                        <td className="py-2.5 text-right font-semibold text-slate-900">{ep.total}</td>
                        <td className="py-2.5 text-right text-emerald-600 font-medium">{ep.allowed}</td>
                        <td className="py-2.5 text-right text-rose-600 font-medium">{ep.intervened}</td>
                        <td className="py-2.5 text-right">
                          <span
                            className={`inline-block rounded-full px-2 py-0.5 text-[11px] font-semibold ${
                              rate >= 50
                                ? 'bg-rose-50 text-rose-700'
                                : rate > 0
                                  ? 'bg-amber-50 text-amber-700'
                                  : 'bg-emerald-50 text-emerald-700'
                            }`}
                          >
                            {rate}%
                          </span>
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Top Active AI Agents */}
        <div className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
          <div className="mb-4">
            <h2 className="flex items-center gap-2 text-sm font-semibold text-slate-900">
              <Bot className="h-4 w-4 text-indigo-600" aria-hidden="true" />
              Top Active AI Agents & Callers ({windowParam.toUpperCase()})
            </h2>
            <p className="mt-0.5 text-xs text-slate-500">
              User-Agents ranked by total traffic volume and blocked/rejected actions.
              {onViewLogs && ' Click one to see its requests in the Audit Logs.'}
            </p>
          </div>

          {topAgents.length === 0 ? (
            <div className="flex h-40 items-center justify-center rounded-lg border border-dashed border-slate-200 bg-slate-50/50 text-xs text-slate-400">
              No agent traffic recorded in this window.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-200 text-slate-500">
                    <th className="pb-2 font-medium">User-Agent / Caller</th>
                    <th className="pb-2 text-right font-medium">Total</th>
                    <th className="pb-2 text-right font-medium">Allowed / Appr.</th>
                    <th className="pb-2 text-right font-medium">Blocked / Rej.</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {topAgents.map((ag) => (
                    <tr key={ag.agent} className="hover:bg-slate-50/80">
                      <td className="py-2.5 pr-3">
                        {onViewLogs ? (
                          <button
                            type="button"
                            onClick={() => viewLogs({ userAgent: ag.agent })}
                            title={`View Audit Logs from ${ag.agent}`}
                            className="block max-w-[240px] truncate rounded-md px-1 py-0.5 text-left font-mono text-slate-800 hover:bg-indigo-50 hover:text-indigo-700 hover:underline"
                          >
                            {ag.agent}
                          </button>
                        ) : (
                          <span className="block max-w-[240px] truncate font-mono text-slate-800" title={ag.agent}>
                            {ag.agent}
                          </span>
                        )}
                      </td>
                      <td className="py-2.5 text-right font-semibold text-slate-900">{ag.total}</td>
                      <td className="py-2.5 text-right text-emerald-600 font-medium">{ag.allowed}</td>
                      <td className="py-2.5 text-right text-rose-600 font-medium">{ag.intervened}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </>
  )
}