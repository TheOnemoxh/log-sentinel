import { useState, type FormEvent } from 'react'
import { Button, Empty, ErrorNote, Panel } from '../components/ui'
import { useAuth } from '../lib/auth'
import { ago, compact } from '../lib/format'
import { useAgents, useCreateAgent, useRevokeAgent } from '../lib/hooks'

export function Sources() {
  const { data: agents, error } = useAgents()
  const create = useCreateAgent()
  const revoke = useRevokeAgent()
  const { user } = useAuth()
  const [name, setName] = useState('')
  const [copied, setCopied] = useState(false)
  const isAdmin = user?.role === 'admin'

  const submit = (e: FormEvent) => {
    e.preventDefault()
    setCopied(false)
    create.mutate(name.trim(), { onSuccess: () => setName('') })
  }

  return (
    <div className="max-w-5xl space-y-4">
      <header>
        <h1 className="text-3xl font-semibold tracking-tight">Sources</h1>
        <p className="mt-1 text-sm text-muted">Agents that ship logs over HTTPS. Each has its own API key, stored only as a hash.</p>
      </header>
      <ErrorNote error={error ?? create.error ?? revoke.error} />
      {isAdmin && (
        <Panel title="Add an agent">
          <form onSubmit={submit} className="flex flex-wrap gap-2 p-4">
            <input
              id="agent-name"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="web-01"
              pattern="[\w.\-]+"
              required
              className="min-w-0 flex-1 rounded-md border border-line bg-bg px-3 py-2 font-mono text-base sm:text-sm"
            />
            <Button variant="primary" type="submit" disabled={create.isPending}>Create key</Button>
          </form>
          {create.data && (
            <div className="space-y-2 border-t border-line p-4 text-sm">
              <p className="text-medium">Copy this key now. It will not be shown again.</p>
              <div className="flex flex-wrap items-center gap-2">
                <code className="min-w-0 flex-1 rounded bg-bg px-3 py-2 font-mono text-xs break-all">{create.data.api_key}</code>
                <Button
                  onClick={() => navigator.clipboard.writeText(create.data.api_key).then(() => setCopied(true), () => setCopied(false))}
                >
                  {copied ? 'Copied' : 'Copy'}
                </Button>
              </div>
              <pre className="overflow-x-auto rounded bg-bg p-3 font-mono text-xs text-muted">
{`sentinel-agent --url ${window.location.origin} --key <key> \\
  --file /var/log/auth.log:auth --file /var/log/nginx/access.log:nginx`}
              </pre>
            </div>
          )}
        </Panel>
      )}
      <Panel title="Connected agents">
        {agents?.length ? (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[560px] text-left text-sm">
              <thead className="border-b border-line text-xs text-muted">
                <tr>
                  <th className="px-4 py-2.5 font-medium">Agent</th>
                  <th className="px-4 py-2.5 font-medium">Key</th>
                  <th className="px-4 py-2.5 text-right font-medium">Events</th>
                  <th className="px-4 py-2.5 text-right font-medium">Last seen</th>
                  {isAdmin && <th className="px-4 py-2.5" />}
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {agents.map((a) => (
                  <tr key={a.id} className={a.is_active ? '' : 'opacity-50'}>
                    <td className="px-4 py-2.5 font-mono text-[13px]">{a.name}</td>
                    <td className="px-4 py-2.5 font-mono text-xs text-muted">{a.key_prefix ? `lsk_${a.key_prefix}_…` : "hidden"}</td>
                    <td className="px-4 py-2.5 text-right tabular-nums">{compact(a.events_received)}</td>
                    <td className="px-4 py-2.5 text-right text-muted">{a.is_active ? (a.last_seen ? ago(a.last_seen) : 'never') : 'revoked'}</td>
                    {isAdmin && (
                      <td className="px-4 py-2.5 text-right">
                        {a.is_active && <Button variant="ghost" onClick={() => revoke.mutate(a.id)}>Revoke</Button>}
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <Empty>No agents yet.</Empty>
        )}
      </Panel>
    </div>
  )
}
