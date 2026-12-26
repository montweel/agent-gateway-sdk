import { useEffect, useState } from 'react'
import { Cpu } from 'lucide-react'
import { api } from '../lib/api'

interface ClusterInfo {
  enabled: boolean
  workers: number
  ready: number
  list: Array<{ slot: number; pid: number | null; state: string; restarts: number; auditRows: number }>
}

/** Worker processes of a gateway started with --workers. Renders nothing for a single process. */
export function WorkersBadge() {
  const [info, setInfo] = useState<ClusterInfo | null>(null)

  useEffect(() => {
    let live = true
    const refresh = () => {
      api
        .get<ClusterInfo>('/cluster')
        .then((res) => {
          if (live) setInfo(res.data)
        })
        .catch(() => undefined) // the connection indicator next to this one shows an unreachable gateway
    }
    refresh()
    const id = window.setInterval(() => {
      if (!document.hidden) refresh()
    }, 10000)
    return () => {
      live = false
      window.clearInterval(id)
    }
  }, [])

  if (!info?.enabled) return null
  const healthy = info.ready === info.workers
  const label = healthy ? `${info.workers} workers` : `${info.ready} of ${info.workers} workers running`
  const details = info.list
    .map((w) => `Worker ${w.slot}: ${w.state}${w.pid ? `, pid ${w.pid}` : ''}, ${w.restarts} restarts, ${w.auditRows.toLocaleString()} audit rows`)
    .join('\n')
  return (
    <div
      title={details || label}
      className={`hidden shrink-0 md:inline-flex items-center gap-1.5 whitespace-nowrap rounded-full border px-3 py-1 text-xs font-medium ${
        healthy ? 'border-slate-200 bg-slate-50 text-slate-600' : 'border-amber-300 bg-amber-50 text-amber-800'
      }`}
    >
      <Cpu className="h-3.5 w-3.5" aria-hidden="true" />
      <span className="hidden lg:inline">{label}</span>
      {/* Narrow windows: just the number, so that the user menu stays on screen. */}
      <span className="lg:hidden" aria-label={label}>
        {healthy ? info.workers : `${info.ready}/${info.workers}`}
      </span>
    </div>
  )
}
