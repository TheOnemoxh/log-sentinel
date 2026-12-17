import { Link } from 'react-router'
import { Area, AreaChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { Empty, ErrorNote, Panel, SeverityBadge, SeverityBar, StatusPill, Technique } from '../components/ui'
import { ago, clock, compact, SEVERITIES } from '../lib/format'
import { useAlerts, useStats } from '../lib/hooks'

export function Overview() {
  const { data: stats, error } = useStats()
  const { data: recent } = useAlerts({ status: ['new', 'investigating'] })
  const open = stats ? Object.values(stats.open_alerts).reduce((a, b) => a + (b ?? 0), 0) : 0
  const rate = stats?.events_per_minute.at(-1)?.count ?? 0
  const maxHits = Math.max(1, ...(stats?.top_sources.map((s) => s.hits) ?? [1]))
  const maxTech = Math.max(1, ...(stats?.techniques.map((t) => t.alerts) ?? [1]))

  return (
    <div className="mx-auto max-w-7xl space-y-5">
      <header className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-3xl font-semibold tracking-tight">
            {open ? `${open} open alert${open === 1 ? '' : 's'} need triage` : 'No open alerts'}
          </h1>
          <p className="mt-1 text-sm text-muted">
            {stats ? `${compact(stats.events_last_hour)} events in the last hour · queue lag ${stats.queue_lag}` : 'Loading…'}
          </p>
        </div>
        <Link to="/alerts" className="text-sm text-signal hover:underline">
          Open the triage queue →
        </Link>
      </header>
      <ErrorNote error={error} />

      <div className="grid gap-5 lg:grid-cols-[minmax(0,1.6fr)_minmax(0,1fr)]">
        <Panel>
          <div className="flex flex-wrap items-baseline justify-between gap-2 px-5 pt-4">
            <div>
              <p className="text-sm text-muted">Events per minute</p>
              <p className="text-4xl font-semibold tabular-nums">{compact(rate)}</p>
            </div>
            <p className="text-xs text-faint">last 60 minutes</p>
          </div>
          <div className="h-56 px-2 pb-3">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={stats?.events_per_minute ?? []} margin={{ top: 10, right: 12, left: 0, bottom: 0 }}>
                <defs>
                  <linearGradient id="rate" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="var(--color-signal)" stopOpacity={0.35} />
                    <stop offset="100%" stopColor="var(--color-signal)" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <XAxis dataKey="t" tickFormatter={(t: string) => clock(t).slice(0, 5)} stroke="var(--color-faint)" fontSize={11} tickLine={false} axisLine={false} minTickGap={40} />
                <YAxis stroke="var(--color-faint)" fontSize={11} tickLine={false} axisLine={false} width={36} />
                <Tooltip
                  contentStyle={{ background: 'var(--color-raised)', border: '1px solid var(--color-line)', borderRadius: 8 }}
                  labelFormatter={(t) => clock(String(t))}
                  formatter={(v) => [String(v), 'events']}
                />
                <Area type="monotone" dataKey="count" stroke="var(--color-signal)" strokeWidth={2} fill="url(#rate)" isAnimationActive={false} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </Panel>

        <Panel title="Open alerts by severity">
          <ul className="divide-y divide-line">
            {SEVERITIES.filter((s) => s !== 'informational').map((s) => (
              <li key={s}>
                <Link to={`/alerts?severity=${s}`} className="flex items-center justify-between px-4 py-3.5 hover:bg-raised">
                  <SeverityBadge severity={s} className="text-sm" />
                  <span className="text-2xl font-semibold tabular-nums">{stats?.open_alerts[s] ?? 0}</span>
                </Link>
              </li>
            ))}
          </ul>
        </Panel>
      </div>

      <div className="grid gap-5 lg:grid-cols-3">
        <Panel title="Top attacking sources" className="lg:col-span-1">
          {stats?.top_sources.length ? (
            <ul className="space-y-3 p-4">
              {stats.top_sources.map((s) => (
                <li key={s.src_ip}>
                  <div className="flex items-baseline justify-between gap-2 text-sm">
                    <Link to={`/events?q=${encodeURIComponent(`src_ip:${s.src_ip}`)}`} className="font-mono text-[13px] hover:text-signal">
                      {s.src_ip}
                    </Link>
                    <span className="text-xs text-muted tabular-nums">
                      {compact(s.hits)} hit{s.hits === 1 ? '' : 's'} · {s.alerts} alert{s.alerts === 1 ? '' : 's'}
                    </span>
                  </div>
                  <div className="mt-1.5 h-1.5 rounded-full bg-raised">
                    <div className="h-full rounded-full bg-high" style={{ width: `${(s.hits / maxHits) * 100}%` }} />
                  </div>
                </li>
              ))}
            </ul>
          ) : (
            <Empty>No attacking sources in the last 24 hours.</Empty>
          )}
        </Panel>

        <Panel title="MITRE ATT&CK techniques (24h)">
          {stats?.techniques.length ? (
            <ul className="space-y-3 p-4">
              {stats.techniques.slice(0, 8).map((t) => (
                <li key={t.technique} className="grid grid-cols-[5.5rem_minmax(0,1fr)_2rem] items-center gap-3">
                  <Technique id={t.technique} />
                  <div className="h-1.5 rounded-full bg-raised">
                    <div className="h-full rounded-full bg-signal" style={{ width: `${(t.alerts / maxTech) * 100}%` }} />
                  </div>
                  <span className="text-right text-xs text-muted tabular-nums">{t.alerts}</span>
                </li>
              ))}
            </ul>
          ) : (
            <Empty>No techniques observed yet.</Empty>
          )}
        </Panel>

        <Panel title="Latest open alerts" action={<Link to="/alerts" className="text-xs text-signal">All</Link>}>
          {recent?.items.length ? (
            <ul className="divide-y divide-line">
              {recent.items.slice(0, 6).map((a) => (
                <li key={a.id}>
                  <Link to={`/alerts/${a.id}`} className="flex gap-3 px-4 py-2.5 hover:bg-raised">
                    <SeverityBar severity={a.severity} />
                    <div className="min-w-0 flex-1">
                      <p className="truncate text-sm font-medium">{a.title}</p>
                      <p className="truncate font-mono text-xs text-muted">{a.entity}</p>
                    </div>
                    <div className="shrink-0 text-right">
                      <StatusPill status={a.status} />
                      <p className="mt-1 text-xs text-faint">{ago(a.last_seen)}</p>
                    </div>
                  </Link>
                </li>
              ))}
            </ul>
          ) : (
            <Empty>Nothing to triage.</Empty>
          )}
        </Panel>
      </div>
    </div>
  )
}
