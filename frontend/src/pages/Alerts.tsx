import clsx from 'clsx'
import { Link, useSearchParams } from 'react-router'
import { Button, Empty, ErrorNote, Panel, SeverityBadge, SeverityBar, StatusPill, Technique } from '../components/ui'
import { ago, compact, SEVERITIES } from '../lib/format'
import { useAlerts } from '../lib/hooks'

const VIEWS = {
  open: { label: 'Open', status: ['new', 'investigating'] },
  new: { label: 'New', status: ['new'] },
  investigating: { label: 'Investigating', status: ['investigating'] },
  closed: { label: 'Closed', status: ['closed_true_positive', 'closed_false_positive'] },
  all: { label: 'All', status: [] as string[] },
} as const
type View = keyof typeof VIEWS

export function Alerts() {
  const [params, setParams] = useSearchParams()
  const view = (params.get('view') as View | null) ?? 'open'
  const severity = params.getAll('severity')
  const entity = params.get('entity') ?? ''
  const offset = Number(params.get('offset') ?? 0)
  const { data, error, isFetching } = useAlerts({ status: [...(VIEWS[view]?.status ?? [])], severity, entity, offset })

  const update = (patch: Record<string, string | string[] | null>) => {
    const next = new URLSearchParams(params)
    for (const [k, v] of Object.entries(patch)) {
      next.delete(k)
      if (Array.isArray(v)) v.forEach((x) => next.append(k, x))
      else if (v) next.set(k, v)
    }
    if (!('offset' in patch)) next.delete('offset')
    setParams(next, { replace: true })
  }

  const toggleSeverity = (s: string) =>
    update({ severity: severity.includes(s) ? severity.filter((x) => x !== s) : [...severity, s] })

  return (
    <div className="mx-auto max-w-7xl space-y-4">
      <header className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-3xl font-semibold tracking-tight">Alerts</h1>
          <p className="mt-1 text-sm text-muted">{data ? `${data.total} matching` : ' '}{isFetching ? ' · refreshing' : ''}</p>
        </div>
        <input
          id="entity-filter"
          type="search"
          placeholder="Filter by entity (IP, user, host)"
          defaultValue={entity}
          onChange={(e) => update({ entity: e.target.value || null })}
          className="w-full max-w-xs rounded-md border border-line bg-panel px-3 py-2 text-base sm:text-sm"
        />
      </header>

      <div className="flex flex-wrap items-center gap-2">
        <div className="flex rounded-md border border-line bg-panel p-0.5" role="tablist">
          {(Object.keys(VIEWS) as View[]).map((v) => (
            <button
              key={v}
              role="tab"
              aria-selected={v === view}
              onClick={() => update({ view: v === 'open' ? null : v })}
              className={clsx('min-h-9 rounded px-3 text-sm', v === view ? 'bg-raised font-medium' : 'text-muted hover:text-ink')}
            >
              {VIEWS[v].label}
            </button>
          ))}
        </div>
        <div className="flex flex-wrap gap-1.5">
          {SEVERITIES.filter((s) => s !== 'informational').map((s) => (
            <button
              key={s}
              onClick={() => toggleSeverity(s)}
              aria-pressed={severity.includes(s)}
              className={clsx(
                'min-h-9 rounded-md border px-2.5',
                severity.includes(s) ? 'border-faint bg-raised' : 'border-line bg-panel opacity-70 hover:opacity-100',
              )}
            >
              <SeverityBadge severity={s} />
            </button>
          ))}
        </div>
      </div>
      <ErrorNote error={error} />

      <Panel>
        {data && data.items.length === 0 ? (
          <Empty>No alerts match these filters.</Empty>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[760px] text-left text-sm">
              <thead className="border-b border-line text-xs text-muted">
                <tr>
                  <th className="w-2 py-2.5 pl-3" />
                  <th className="px-3 py-2.5 font-medium">Alert</th>
                  <th className="px-3 py-2.5 font-medium">Entity</th>
                  <th className="px-3 py-2.5 font-medium">ATT&CK</th>
                  <th className="px-3 py-2.5 text-right font-medium">Hits</th>
                  <th className="px-3 py-2.5 font-medium">Status</th>
                  <th className="px-3 py-2.5 text-right font-medium">Last seen</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {data?.items.map((a) => (
                  <tr key={a.id} className="group hover:bg-raised">
                    <td className="h-12 py-2 pl-3"><SeverityBar severity={a.severity} /></td>
                    <td className="px-3 py-2">
                      <Link to={`/alerts/${a.id}`} className="font-medium group-hover:text-signal">{a.title}</Link>
                      <p className="text-xs text-faint">{a.detector === 'ml' ? 'Anomaly model' : a.rule_id}</p>
                    </td>
                    <td className="px-3 py-2 font-mono text-[13px] text-muted">{a.entity}</td>
                    <td className="px-3 py-2">
                      <div className="flex flex-wrap gap-1">{a.mitre.map((m) => <Technique key={m} id={m} />)}</div>
                    </td>
                    <td className="px-3 py-2 text-right tabular-nums">{compact(a.count)}</td>
                    <td className="px-3 py-2"><StatusPill status={a.status} /></td>
                    <td className="px-3 py-2 text-right text-muted">{ago(a.last_seen)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
      {data && data.total > 50 && (
        <div className="flex items-center justify-end gap-2 text-sm text-muted">
          <span>{offset + 1}–{Math.min(offset + 50, data.total)} of {data.total}</span>
          <Button disabled={offset === 0} onClick={() => update({ offset: String(Math.max(0, offset - 50)) })}>Previous</Button>
          <Button disabled={offset + 50 >= data.total} onClick={() => update({ offset: String(offset + 50) })}>Next</Button>
        </div>
      )}
    </div>
  )
}
