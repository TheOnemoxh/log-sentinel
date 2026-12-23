import { useAuth } from '../lib/auth'
import { useState, type FormEvent } from 'react'
import { Link, useParams } from 'react-router'
import { EventRow } from '../components/EventRow'
import { Button, Empty, ErrorNote, Panel, SeverityBadge, StatusPill, Technique } from '../components/ui'
import { duration, isOpen, stamp, STATUS_LABEL } from '../lib/format'
import { useAlert, useComment, useUpdateAlert, useUsers } from '../lib/hooks'
import type { AlertDetail as Detail, AlertStatus } from '../lib/types'

function Explanation({ alert }: { alert: Detail }) {
  const e = alert.explanation
  if (alert.detector === 'ml') {
    return (
      <div className="space-y-3 p-4 text-sm">
        <p className="text-muted">
          The anomaly model scored this address at <span className="font-mono text-ink">{e.anomaly_score?.toFixed(3)}</span>
          {' '}(below 0 is anomalous){e.out_of_range?.length ? ', with values far outside anything seen in training' : ''}.
        </p>
        <ul className="space-y-2">
          {e.top_features?.map((f) => (
            <li key={f.feature} className="flex items-center justify-between gap-3 rounded-md bg-raised px-3 py-2">
              <span>{f.label}</span>
              <span className="font-mono text-xs text-high">{f.z_score > 0 ? '+' : ''}{f.z_score}σ</span>
            </li>
          ))}
        </ul>
        {e.model_version && <p className="text-xs text-faint">Model version {e.model_version}</p>}
      </div>
    )
  }
  return (
    <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-6 gap-y-2 p-4 text-sm">
      {e.aggregation && (
        <>
          <dt className="text-muted">Condition</dt>
          <dd className="font-mono text-[13px]">{e.aggregation} {e.threshold} in {duration(e.timeframe_seconds ?? 0)}</dd>
          <dt className="text-muted">Value at trigger</dt>
          <dd className="font-mono text-[13px]">{e.value}</dd>
        </>
      )}
      {e.sequence && (
        <>
          <dt className="text-muted">Sequence</dt>
          <dd className="font-mono text-[13px]">
            {Object.entries(e.sequence).map(([k, v]) => `${k} ×${v}`).join(' → ')} within {duration(e.timespan_seconds ?? 0)}
          </dd>
        </>
      )}
      {e.tactics && e.tactics.length > 0 && (
        <>
          <dt className="text-muted">Tactics</dt>
          <dd className="capitalize">{e.tactics.join(', ')}</dd>
        </>
      )}
      <dt className="text-muted">Rule</dt>
      <dd><Link to={`/rules#${alert.rule_id}`} className="font-mono text-[13px] text-signal">{alert.rule_id}</Link></dd>
    </dl>
  )
}

export function AlertDetail() {
  const { id = '' } = useParams()
  const { data: alert, error } = useAlert(id)
  const update = useUpdateAlert(id)
  const comment = useComment(id)
  const [body, setBody] = useState('')
  const { user } = useAuth()
  const canTriage = user?.role !== 'viewer'
  const { data: users } = useUsers(canTriage)

  if (error) return <ErrorNote error={error} />
  if (!alert) return null

  const setStatus = (status: AlertStatus) => update.mutate({ status })
  const submit = async (e: FormEvent) => {
    e.preventDefault()
    if (!body.trim()) return
    await comment.mutateAsync(body.trim())
    setBody('')
  }

  return (
    <div className="mx-auto max-w-6xl space-y-5">
      <Link to="/alerts" className="text-sm text-muted hover:text-ink">← Alerts</Link>
      <header className="space-y-2">
        <div className="flex flex-wrap items-center gap-3">
          <SeverityBadge severity={alert.severity} className="text-sm" />
          <StatusPill status={alert.status} />
          {alert.mitre.map((m) => <Technique key={m} id={m} />)}
        </div>
        <h1 className="text-3xl font-semibold tracking-tight">{alert.title}</h1>
        <p className="font-mono text-sm text-muted">
          {alert.entity} · {alert.count} hit{alert.count === 1 ? '' : 's'} · {stamp(alert.first_seen)} → {stamp(alert.last_seen)}
        </p>
        {alert.description && <p className="max-w-3xl text-sm text-muted">{alert.description}</p>}
      </header>

      {!canTriage && (
        <p className="text-sm text-muted">Read-only demo account: you can explore everything, but triage actions are disabled.</p>
      )}
      {canTriage && <div className="flex flex-wrap items-center gap-2">
        {isOpen(alert.status) ? (
          <>
            {alert.status === 'new' && <Button variant="primary" onClick={() => setStatus('investigating')}>Start investigating</Button>}
            <Button onClick={() => setStatus('closed_true_positive')}>Close as true positive</Button>
            <Button onClick={() => setStatus('closed_false_positive')}>Close as false positive</Button>
          </>
        ) : (
          <Button onClick={() => setStatus('investigating')}>Reopen</Button>
        )}
        <label className="ml-auto flex items-center gap-2 text-sm text-muted">
          Assignee
          <select
            id="assignee"
            value={alert.assignee_id ?? ''}
            onChange={(e) => update.mutate(e.target.value ? { assignee_id: e.target.value } : { unassign: true })}
            className="min-h-9 rounded-md border border-line bg-panel px-2 text-base text-ink sm:text-sm"
          >
            <option value="">Unassigned</option>
            {users?.map((u) => <option key={u.id} value={u.id}>{u.name}</option>)}
          </select>
        </label>
      </div>}
      <ErrorNote error={update.error} />

      <div className="grid gap-5 lg:grid-cols-[minmax(0,1.5fr)_minmax(0,1fr)]">
        <Panel title={`Evidence (${alert.events.length} event${alert.events.length === 1 ? '' : 's'})`}>
          {alert.events.length ? (
            <ol className="divide-y divide-line">{alert.events.map((e) => <EventRow key={e.id} event={e} />)}</ol>
          ) : (
            <Empty>{alert.detector === 'ml' ? 'Anomaly alerts summarise a time window; see the drivers.' : 'No stored events.'}</Empty>
          )}
        </Panel>
        <div className="space-y-5">
          <Panel title="Why this fired"><Explanation alert={alert} /></Panel>
          <Panel title="Activity">
            <ol className="space-y-3 p-4">
              {alert.comments.map((c) => (
                <li key={c.id} className="text-sm">
                  <p className="text-xs text-faint">{c.author.name} · {stamp(c.created_at)}</p>
                  <p className="mt-0.5 whitespace-pre-wrap">{c.body}</p>
                </li>
              ))}
              {!alert.comments.length && <li className="text-sm text-muted">No notes yet. Status: {STATUS_LABEL[alert.status]}.</li>}
            </ol>
            {canTriage && <form onSubmit={submit} className="space-y-2 border-t border-line p-4">
              <textarea
                id="comment"
                value={body}
                onChange={(e) => setBody(e.target.value)}
                rows={3}
                placeholder="Add a note for the team"
                className="w-full rounded-md border border-line bg-bg px-3 py-2 text-base sm:text-sm"
              />
              <Button type="submit" disabled={comment.isPending || !body.trim()}>Add note</Button>
            </form>}
          </Panel>
        </div>
      </div>
    </div>
  )
}
