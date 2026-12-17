import { useState, type FormEvent } from 'react'
import { useSearchParams } from 'react-router'
import { Bar, BarChart, ResponsiveContainer, Tooltip, XAxis } from 'recharts'
import { EventRow } from '../components/EventRow'
import { Button, Empty, ErrorNote, Panel } from '../components/ui'
import { clock, compact } from '../lib/format'
import { useEvents } from '../lib/hooks'

const RANGES = [
  { label: '15 min', minutes: 15 },
  { label: '1 hour', minutes: 60 },
  { label: '6 hours', minutes: 360 },
  { label: '24 hours', minutes: 1440 },
]
const EXAMPLES = [
  'action:ssh_login outcome:failure',
  'src_ip:203.0.113.0/24',
  'source:nginx http.status:>=400',
  'http.user_agent:*sqlmap*',
  '"Failed password" NOT user:root',
]

export function Events() {
  const [params, setParams] = useSearchParams()
  const q = params.get('q') ?? ''
  const minutes = Number(params.get('range') ?? 60)
  const offset = Number(params.get('offset') ?? 0)
  const [draft, setDraft] = useState(q)
  const { data, error, isFetching } = useEvents(q, minutes, offset)

  const set = (patch: Record<string, string | null>) => {
    const next = new URLSearchParams(params)
    for (const [k, v] of Object.entries(patch)) {
      if (v === null || v === '') next.delete(k)
      else next.set(k, v)
    }
    if (!('offset' in patch)) next.delete('offset')
    setParams(next)
  }
  const submit = (e: FormEvent) => {
    e.preventDefault()
    set({ q: draft.trim() })
  }

  return (
    <div className="mx-auto max-w-7xl space-y-4">
      <header>
        <h1 className="text-3xl font-semibold tracking-tight">Events</h1>
        <p className="mt-1 text-sm text-muted">
          {data ? `${compact(data.total)} events` : ' '}{isFetching ? ' · searching' : ''}
        </p>
      </header>
      <form onSubmit={submit} className="flex flex-wrap gap-2">
        <input
          id="query"
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          placeholder="field:value AND … — free text searches the raw line"
          spellCheck={false}
          className="min-w-0 flex-1 rounded-md border border-line bg-panel px-3 py-2 font-mono text-base sm:text-sm"
        />
        <select
          id="range"
          value={minutes}
          onChange={(e) => set({ range: e.target.value })}
          className="min-h-9 rounded-md border border-line bg-panel px-2 text-base sm:text-sm"
        >
          {RANGES.map((r) => <option key={r.minutes} value={r.minutes}>Last {r.label}</option>)}
        </select>
        <Button variant="primary" type="submit">Search</Button>
      </form>
      <div className="flex flex-wrap gap-1.5">
        {EXAMPLES.map((x) => (
          <button
            key={x}
            onClick={() => { setDraft(x); set({ q: x }) }}
            className="rounded border border-line px-2 py-1 font-mono text-xs text-muted hover:text-ink"
          >
            {x}
          </button>
        ))}
      </div>
      <ErrorNote error={error} />

      <Panel>
        <div className="h-28 px-2 pt-3">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={data?.histogram ?? []}>
              <XAxis dataKey="t" tickFormatter={(t: string) => clock(t).slice(0, 5)} stroke="var(--color-faint)" fontSize={11} tickLine={false} axisLine={false} minTickGap={40} />
              <Tooltip
                cursor={{ fill: 'var(--color-raised)' }}
                contentStyle={{ background: 'var(--color-raised)', border: '1px solid var(--color-line)', borderRadius: 8 }}
                labelFormatter={(t) => clock(String(t))}
                formatter={(v) => [String(v), 'events']}
              />
              <Bar dataKey="count" fill="var(--color-low)" radius={[2, 2, 0, 0]} isAnimationActive={false} />
            </BarChart>
          </ResponsiveContainer>
        </div>
        {data && data.items.length === 0 ? (
          <Empty>No events match. Try a wider time range.</Empty>
        ) : (
          <ol className="divide-y divide-line border-t border-line">{data?.items.map((e) => <EventRow key={e.id} event={e} />)}</ol>
        )}
      </Panel>
      {data && data.total > 100 && (
        <div className="flex items-center justify-end gap-2 text-sm text-muted">
          <span>{offset + 1}–{Math.min(offset + 100, data.total)} of {compact(data.total)}</span>
          <Button disabled={offset === 0} onClick={() => set({ offset: String(Math.max(0, offset - 100)) })}>Newer</Button>
          <Button disabled={offset + 100 >= data.total} onClick={() => set({ offset: String(offset + 100) })}>Older</Button>
        </div>
      )}
    </div>
  )
}
