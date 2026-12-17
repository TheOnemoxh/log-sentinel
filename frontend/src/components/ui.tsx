import clsx from 'clsx'
import type { ButtonHTMLAttributes, ReactNode } from 'react'
import { STATUS_LABEL, techniqueUrl } from '../lib/format'
import type { AlertStatus, Severity } from '../lib/types'

const SEV_TEXT: Record<Severity, string> = {
  critical: 'text-critical',
  high: 'text-high',
  medium: 'text-medium',
  low: 'text-low',
  informational: 'text-informational',
}
const SEV_BG: Record<Severity, string> = {
  critical: 'bg-critical',
  high: 'bg-high',
  medium: 'bg-medium',
  low: 'bg-low',
  informational: 'bg-informational',
}

export function SeverityBadge({ severity, className }: { severity: Severity; className?: string }) {
  return (
    <span className={clsx('inline-flex items-center gap-1.5 text-xs font-semibold capitalize', SEV_TEXT[severity], className)}>
      <span className={clsx('size-2 rounded-full', SEV_BG[severity])} aria-hidden />
      {severity}
    </span>
  )
}

export function SeverityBar({ severity }: { severity: Severity }) {
  return <span className={clsx('block h-full w-1 rounded-full', SEV_BG[severity])} aria-hidden />
}

const STATUS_STYLE: Record<AlertStatus, string> = {
  new: 'border-signal/50 text-signal',
  investigating: 'border-medium/50 text-medium',
  closed_true_positive: 'border-line text-muted',
  closed_false_positive: 'border-line text-faint',
}

export function StatusPill({ status }: { status: AlertStatus }) {
  return (
    <span className={clsx('inline-block whitespace-nowrap rounded border px-1.5 py-0.5 text-xs', STATUS_STYLE[status])}>
      {STATUS_LABEL[status]}
    </span>
  )
}

export function Technique({ id }: { id: string }) {
  return (
    <a
      href={techniqueUrl(id)}
      target="_blank"
      rel="noreferrer"
      className="rounded bg-raised px-1.5 py-0.5 font-mono text-xs text-ink hover:text-signal"
    >
      {id}
    </a>
  )
}

export function Panel({ title, action, children, className }: { title?: string; action?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section className={clsx('min-w-0 rounded-lg border border-line bg-panel', className)}>
      {title && (
        <header className="flex items-center justify-between gap-3 border-b border-line px-4 py-2.5">
          <h2 className="text-sm font-semibold">{title}</h2>
          {action}
        </header>
      )}
      {children}
    </section>
  )
}

export function Button({ variant = 'default', className, ...props }: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: 'default' | 'primary' | 'ghost' }) {
  return (
    <button
      {...props}
      className={clsx(
        'inline-flex min-h-9 items-center justify-center gap-2 rounded-md px-3 text-sm font-medium transition disabled:opacity-50',
        variant === 'primary' && 'bg-signal text-bg hover:brightness-110',
        variant === 'default' && 'border border-line bg-raised hover:border-faint',
        variant === 'ghost' && 'text-muted hover:text-ink',
        className,
      )}
    />
  )
}

export function Empty({ children }: { children: ReactNode }) {
  return <p className="px-4 py-10 text-center text-sm text-muted">{children}</p>
}

export function ErrorNote({ error }: { error: unknown }) {
  if (!error) return null
  return (
    <p role="alert" className="rounded-md border border-critical/40 bg-critical/10 px-3 py-2 text-sm text-critical">
      {error instanceof Error ? error.message : 'Something went wrong'}
    </p>
  )
}

export function Mono({ children, className }: { children: ReactNode; className?: string }) {
  return <span className={clsx('font-mono text-[13px]', className)}>{children}</span>
}
