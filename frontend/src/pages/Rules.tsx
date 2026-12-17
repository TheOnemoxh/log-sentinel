import clsx from 'clsx'
import { useState } from 'react'
import { Button, ErrorNote, Panel, SeverityBadge, Technique } from '../components/ui'
import { useAuth } from '../lib/auth'
import { ago, compact } from '../lib/format'
import { useRules, useTestRule, useToggleRule } from '../lib/hooks'
import type { Rule } from '../lib/types'

function RuleTester({ rule }: { rule: Rule }) {
  const [source, setSource] = useState(rule.source)
  const [minutes, setMinutes] = useState(60)
  const test = useTestRule()
  return (
    <div className="space-y-3 border-t border-line p-4">
      <p className="text-sm text-muted">Edit the YAML and dry-run it against stored events. Nothing is saved.</p>
      <textarea
        id={`yaml-${rule.id}`}
        value={source}
        onChange={(e) => setSource(e.target.value)}
        spellCheck={false}
        rows={Math.min(24, source.split('\n').length + 1)}
        className="w-full rounded-md border border-line bg-bg p-3 font-mono text-[13px] leading-5"
      />
      <div className="flex flex-wrap items-center gap-2">
        <select
          id={`range-${rule.id}`}
          value={minutes}
          onChange={(e) => setMinutes(Number(e.target.value))}
          className="min-h-9 rounded-md border border-line bg-panel px-2 text-base sm:text-sm"
        >
          {[15, 60, 360, 1440].map((m) => <option key={m} value={m}>Last {m < 60 ? `${m} min` : `${m / 60} h`}</option>)}
        </select>
        <Button variant="primary" onClick={() => test.mutate({ source, minutes })} disabled={test.isPending}>
          {test.isPending ? 'Running…' : 'Test against recent events'}
        </Button>
        <Button variant="ghost" onClick={() => setSource(rule.source)}>Reset</Button>
      </div>
      <ErrorNote error={test.error} />
      {test.data && (
        <div className="rounded-md border border-line">
          <p className="border-b border-line px-3 py-2 text-sm">
            <strong>{test.data.matches.length}</strong> match{test.data.matches.length === 1 ? '' : 'es'} in {compact(test.data.events_scanned)} events
          </p>
          <ul className="max-h-64 divide-y divide-line overflow-y-auto">
            {test.data.matches.map((m) => (
              <li key={m.event.id} className="px-3 py-2 font-mono text-xs">
                <span className="text-signal">{m.entity}</span> <span className="text-faint">×{m.count}</span>
                <p className="truncate text-muted">{m.event.message}</p>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  )
}

export function Rules() {
  const { data: rules, error } = useRules()
  const toggle = useToggleRule()
  const { user } = useAuth()
  const [open, setOpen] = useState<string | null>(window.location.hash.slice(1) || null)
  const alerting = rules?.filter((r) => r.generate) ?? []
  const helpers = rules?.filter((r) => !r.generate) ?? []

  const row = (r: Rule) => (
    <li key={r.id} id={r.id} className={clsx(!r.enabled && 'opacity-60')}>
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2 px-4 py-3">
        <button onClick={() => setOpen(open === r.id ? null : r.id)} aria-expanded={open === r.id} className="min-w-0 flex-1 text-left">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-medium">{r.title}</span>
            {r.kind === 'correlation' && <span className="rounded bg-raised px-1.5 py-0.5 text-xs text-muted">correlation</span>}
          </div>
          <p className="truncate text-xs text-faint">{r.id} · {r.logsource.service ?? r.logsource.category ?? r.logsource.product ?? 'any source'}</p>
        </button>
        <SeverityBadge severity={r.level} className="w-20" />
        <div className="flex w-36 flex-wrap gap-1">{r.mitre.map((m) => <Technique key={m} id={m} />)}</div>
        <div className="w-28 text-right text-xs text-muted">
          <p className="tabular-nums">{compact(r.hits)} hit{r.hits === 1 ? '' : 's'}</p>
          <p>{r.last_hit ? ago(r.last_hit) : 'never'}</p>
        </div>
        <label className="flex items-center gap-2 text-xs text-muted">
          <input
            type="checkbox"
            id={`enabled-${r.id}`}
            checked={r.enabled}
            disabled={user?.role !== 'admin' || toggle.isPending}
            onChange={(e) => toggle.mutate({ id: r.id, enabled: e.target.checked })}
            className="size-4 accent-[var(--color-signal)]"
          />
          {r.enabled ? 'On' : 'Off'}
        </label>
      </div>
      {open === r.id && (
        <>
          {r.description && <p className="max-w-3xl px-4 pb-3 text-sm text-muted">{r.description}</p>}
          <RuleTester rule={r} />
        </>
      )}
    </li>
  )

  return (
    <div className="mx-auto max-w-7xl space-y-4">
      <header>
        <h1 className="text-3xl font-semibold tracking-tight">Detection rules</h1>
        <p className="mt-1 max-w-3xl text-sm text-muted">
          Sigma-style YAML rules, evaluated on every event as it arrives. Rule files live in the repository and are
          hot-reloaded; here you can switch them on or off{user?.role !== 'admin' ? ' (admins only)' : ''} and dry-run edits.
        </p>
      </header>
      <ErrorNote error={error ?? toggle.error} />
      <Panel title={`Alerting rules (${alerting.length})`}>
        <ul className="divide-y divide-line">{alerting.map(row)}</ul>
      </Panel>
      {helpers.length > 0 && (
        <Panel title={`Building blocks for correlations (${helpers.length})`}>
          <ul className="divide-y divide-line">{helpers.map(row)}</ul>
        </Panel>
      )}
    </div>
  )
}
