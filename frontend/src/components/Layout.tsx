import clsx from 'clsx'
import { useCallback, useState } from 'react'
import { Link, NavLink, Navigate, Outlet } from 'react-router'
import { useAuth } from '../lib/auth'
import { useLiveAlerts } from '../lib/live'
import type { LiveAlert } from '../lib/types'
import { SeverityBadge } from './ui'

const NAV = [
  { to: '/', label: 'Overview', end: true },
  { to: '/alerts', label: 'Alerts' },
  { to: '/events', label: 'Events' },
  { to: '/rules', label: 'Rules' },
  { to: '/sources', label: 'Sources' },
]

export function Logo() {
  return (
    <svg viewBox="0 0 32 32" className="size-7" aria-hidden>
      <path d="M16 4 27 8.5V16c0 6.5-4.6 11-11 12.5C9.6 27 5 22.5 5 16V8.5z" fill="none" stroke="var(--color-signal)" strokeWidth="2" />
      <path d="M9.5 17h3l2.2-5.5 3.3 9.5 2.2-4h2.3" fill="none" stroke="var(--color-signal)" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  )
}

export function Layout() {
  const { user, loading, logout } = useAuth()
  const [toasts, setToasts] = useState<LiveAlert[]>([])
  const onNew = useCallback((a: LiveAlert) => {
    setToasts((t) => [a, ...t.filter((x) => x.id !== a.id)].slice(0, 3))
    setTimeout(() => setToasts((t) => t.filter((x) => x.id !== a.id)), 8000)
  }, [])
  const live = useLiveAlerts(onNew)

  if (loading) return null
  if (!user) return <Navigate to="/login" replace />

  return (
    <div className="flex min-h-full flex-col md:flex-row">
      <aside className="flex shrink-0 flex-row items-center gap-1 overflow-x-auto border-b border-line bg-panel px-3 py-2 md:w-56 md:flex-col md:items-stretch md:border-r md:border-b-0 md:px-3 md:py-5">
        <Link to="/" className="mr-3 flex items-center gap-2.5 md:mb-6 md:px-2">
          <Logo />
          <span className="text-[17px] font-semibold tracking-tight">Log Sentinel</span>
        </Link>
        <nav className="flex gap-1 md:flex-col" aria-label="Main">
          {NAV.map((n) => (
            <NavLink
              key={n.to}
              to={n.to}
              end={n.end}
              className={({ isActive }) =>
                clsx(
                  'whitespace-nowrap rounded-md px-3 py-2 text-sm transition',
                  isActive ? 'bg-raised font-medium text-ink' : 'text-muted hover:text-ink',
                )
              }
            >
              {n.label}
            </NavLink>
          ))}
        </nav>
        <div className="ml-auto flex items-center gap-3 md:mt-auto md:ml-0 md:flex-col md:items-stretch md:gap-2 md:px-2">
          <p className="flex items-center gap-2 text-xs text-muted" aria-live="polite">
            <span
              className={clsx(
                'size-2 rounded-full',
                live === 'live' ? 'bg-signal shadow-[0_0_8px_var(--color-signal)]' : live === 'connecting' ? 'bg-medium' : 'bg-critical',
              )}
            />
            {live === 'live' ? 'Live' : live === 'connecting' ? 'Connecting' : 'Offline'}
          </p>
          <div className="hidden text-xs md:block">
            <p className="truncate text-ink">{user.name}</p>
            <p className="text-faint capitalize">{user.role}</p>
          </div>
          <button onClick={logout} className="text-left text-xs text-muted hover:text-ink">
            Sign out
          </button>
        </div>
      </aside>
      <main className="min-w-0 flex-1 px-4 py-6 md:px-8">
        <Outlet />
      </main>
      <div className="pointer-events-none fixed right-4 bottom-4 z-50 flex w-80 max-w-[calc(100vw-2rem)] flex-col gap-2" aria-live="assertive">
        {toasts.map((t) => (
          <Link
            key={t.id}
            to={`/alerts/${t.id}`}
            className="pointer-events-auto rounded-lg border border-line bg-raised p-3 shadow-2xl shadow-black/50"
          >
            <div className="flex items-center justify-between gap-2">
              <SeverityBadge severity={t.severity} />
              <span className="text-xs text-faint">new alert</span>
            </div>
            <p className="mt-1 text-sm font-medium">{t.title}</p>
            <p className="mt-0.5 truncate font-mono text-xs text-muted">{t.entity}</p>
          </Link>
        ))}
      </div>
    </div>
  )
}
