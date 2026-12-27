import React from 'react'
import { Loader2 } from 'lucide-react'

export function Badge({
  children,
  tone = 'cyan',
}: {
  children: React.ReactNode
  tone?: 'cyan' | 'violet' | 'emerald' | 'amber' | 'red' | 'slate'
}) {
  const styles: Record<string, string> = {
    cyan: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/30',
    violet: 'bg-violet-500/15 text-violet-300 border-violet-500/30',
    emerald: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
    amber: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
    red: 'bg-red-500/15 text-red-300 border-red-500/30',
    slate: 'bg-slate-500/15 text-slate-300 border-slate-500/30',
  }
  return (
    <span className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-xs font-medium ${styles[tone]}`}>
      {children}
    </span>
  )
}

export function Card({
  children,
  className = '',
}: {
  children: React.ReactNode
  className?: string
}) {
  return <div className={`cyber-card rounded-xl p-5 ${className}`}>{children}</div>
}

export function StatCard({
  label,
  value,
  sub,
  tone = 'cyan',
  icon: Icon,
}: {
  label: string
  value: string | number
  sub?: string
  tone?: 'cyan' | 'violet' | 'emerald' | 'amber' | 'red'
  icon: React.ComponentType<{ className?: string }>
}) {
  const colors = {
    cyan: 'text-cyan-400 bg-cyan-500/10 border-cyan-500/20',
    violet: 'text-violet-400 bg-violet-500/10 border-violet-500/20',
    emerald: 'text-emerald-400 bg-emerald-500/10 border-emerald-500/20',
    amber: 'text-amber-400 bg-amber-500/10 border-amber-500/20',
    red: 'text-red-400 bg-red-500/10 border-red-500/20',
  }
  return (
    <Card className="flex items-start justify-between">
      <div>
        <p className="text-xs font-medium uppercase tracking-wider text-slate-400">{label}</p>
        <p className="mt-2 text-3xl font-semibold tracking-tight text-white">{value}</p>
        {sub && <p className="mt-1 text-xs text-slate-500">{sub}</p>}
      </div>
      <div className={`rounded-lg border p-2.5 ${colors[tone]}`}>
        <Icon className="h-5 w-5" />
      </div>
    </Card>
  )
}

export function SectionHeader({
  title,
  description,
  actions,
}: {
  title: string
  description: string
  actions?: React.ReactNode
}) {
  return (
    <div className="mb-6 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-white">{title}</h1>
        <p className="mt-1 text-sm text-slate-400">{description}</p>
      </div>
      {actions && <div className="flex items-center gap-2">{actions}</div>}
    </div>
  )
}

export function LoadingState({ label = 'Loading security telemetry...' }: { label?: string }) {
  return (
    <div className="flex flex-col items-center justify-center gap-3 py-16 text-slate-400">
      <Loader2 className="h-6 w-6 animate-spin text-cyan-400" />
      <p className="text-sm">{label}</p>
    </div>
  )
}

export function ErrorState({ message }: { message: string }) {
  return (
    <Card className="border-red-500/30 bg-red-950/20">
      <p className="text-sm font-medium text-red-300">{message}</p>
    </Card>
  )
}

export function Button({
  children,
  variant = 'primary',
  className = '',
  ...props
}: React.ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: 'primary' | 'secondary' | 'danger'
}) {
  const styles = {
    primary: 'bg-cyan-500 text-slate-950 hover:bg-cyan-400 font-semibold cyber-glow-cyan',
    secondary: 'bg-slate-800/80 text-slate-100 border border-slate-700 hover:border-cyan-500/50 hover:bg-slate-800',
    danger: 'bg-red-500/20 text-red-300 border border-red-500/40 hover:bg-red-500/30',
  }
  return (
    <button
      {...props}
      className={`inline-flex items-center justify-center gap-2 rounded-lg px-3.5 py-2 text-sm transition disabled:cursor-not-allowed disabled:opacity-50 ${styles[variant]} ${className}`}
    >
      {children}
    </button>
  )
}
