import clsx from 'clsx'
import { useState } from 'react'
import { clock } from '../lib/format'
import type { EventItem } from '../lib/types'

/** One log event. Everything shown comes from hostile input, so it is only ever rendered as text. */
export function EventRow({ event }: { event: EventItem }) {
  const [open, setOpen] = useState(false)
  return (
    <li>
      <button onClick={() => setOpen((o) => !o)} aria-expanded={open} className="flex w-full gap-3 px-4 py-2 text-left hover:bg-raised">
        <span className="shrink-0 font-mono text-xs leading-5 text-faint tabular-nums">{clock(event.ts)}</span>
        <span
          className={clsx(
            'mt-1.5 size-2 shrink-0 rounded-full',
            event.outcome === 'failure' ? 'bg-critical' : event.outcome === 'success' ? 'bg-signal' : 'bg-faint',
          )}
          aria-label={event.outcome}
        />
        <span className="min-w-0 flex-1">
          <span className="mr-2 text-xs text-muted">{event.source}/{event.action}</span>
          <span className="font-mono text-xs break-all text-ink">{event.message}</span>
        </span>
      </button>
      {open && (
        <dl className="grid grid-cols-[minmax(0,10rem)_minmax(0,1fr)] gap-x-4 gap-y-1 bg-bg px-4 py-3 font-mono text-xs">
          {Object.entries({ host: event.host, src_ip: event.src_ip, user: event.user, category: event.category, outcome: event.outcome, ...event.fields })
            .filter(([, v]) => v !== null && v !== undefined && v !== '')
            .map(([k, v]) => (
              <div key={k} className="contents">
                <dt className="text-faint">{k}</dt>
                <dd className="break-all">{typeof v === 'object' ? JSON.stringify(v) : String(v)}</dd>
              </div>
            ))}
        </dl>
      )}
    </li>
  )
}
