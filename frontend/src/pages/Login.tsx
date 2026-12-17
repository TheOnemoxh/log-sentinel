import { useState, type FormEvent } from 'react'
import { Navigate } from 'react-router'
import { Logo } from '../components/Layout'
import { Button, ErrorNote } from '../components/ui'
import { useAuth } from '../lib/auth'

// Public demo builds set VITE_DEMO_LOGIN="email:password" to show and prefill a read-only account.
const DEMO = (import.meta.env.VITE_DEMO_LOGIN as string | undefined)?.split(':') ?? []

export function Login() {
  const { user, login } = useAuth()
  const [email, setEmail] = useState(DEMO[0] ?? 'analyst@sentinel.local')
  const [password, setPassword] = useState(DEMO[1] ?? '')
  const [error, setError] = useState<unknown>(null)
  const [busy, setBusy] = useState(false)

  if (user) return <Navigate to="/" replace />

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      await login(email, password)
    } catch (err) {
      setError(err)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="grid min-h-full place-items-center px-4">
      <form onSubmit={submit} className="w-full max-w-sm space-y-5 rounded-xl border border-line bg-panel p-7">
        <div className="flex items-center gap-3">
          <Logo />
          <div>
            <h1 className="text-xl font-semibold tracking-tight">Log Sentinel</h1>
            <p className="text-sm text-muted">Security monitoring console</p>
          </div>
        </div>
        <label className="block space-y-1.5">
          <span className="text-sm text-muted">Email</span>
          <input
            id="email"
            type="email"
            autoComplete="username"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            className="w-full rounded-md border border-line bg-bg px-3 py-2 text-base"
            required
          />
        </label>
        <label className="block space-y-1.5">
          <span className="text-sm text-muted">Password</span>
          <input
            id="password"
            type="password"
            autoComplete="current-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            className="w-full rounded-md border border-line bg-bg px-3 py-2 text-base"
            required
          />
        </label>
        {DEMO.length === 2 && (
          <p className="rounded-md border border-line bg-bg px-3 py-2 text-sm text-muted">
            Demo account (read-only): <span className="font-mono text-ink">{DEMO[0]}</span> /{' '}
            <span className="font-mono text-ink">{DEMO[1]}</span>
          </p>
        )}
        <ErrorNote error={error} />
        <Button variant="primary" type="submit" disabled={busy} className="w-full">
          {busy ? 'Signing in…' : 'Sign in'}
        </Button>
      </form>
    </div>
  )
}
