import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { api } from '../lib/api'
import { Badge, Card, ErrorState, LoadingState, SectionHeader } from '../components/ui'

export function AuditPage() {
  const [filter, setFilter] = useState('')
  const { data, isLoading, error } = useQuery({ queryKey: ['audit'], queryFn: api.auditLogs })

  if (isLoading) return <LoadingState />
  if (error) return <ErrorState message={error instanceof Error ? error.message : 'Failed to load audit logs'} />

  const needle = filter.trim().toLowerCase()
  const items = (data?.items ?? []).filter((a) =>
    !needle
      ? true
      : a.action.toLowerCase().includes(needle) ||
        a.actor_email.toLowerCase().includes(needle) ||
        a.outcome.toLowerCase().includes(needle) ||
        a.resource_type.toLowerCase().includes(needle)
  )

  return (
    <div>
      <SectionHeader
        title="Audit Logs"
        description="Immutable tenant-scoped record of authentication, policy changes, threat updates, and gateway evaluations."
        actions={
          <input
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            placeholder="Filter action, actor, outcome..."
            className="w-60 rounded-lg border border-borderdim bg-obsidian px-3 py-1.5 text-xs text-white outline-none focus:border-cyan-500"
          />
        }
      />
      <Card className="overflow-x-auto p-0">
        <table className="w-full min-w-[760px] text-left text-sm">
          <thead className="border-b border-borderdim bg-obsidian/60 text-xs uppercase tracking-wider text-slate-400">
            <tr>
              <th className="px-4 py-3">Timestamp</th>
              <th className="px-4 py-3">Action</th>
              <th className="px-4 py-3">Actor</th>
              <th className="px-4 py-3">Role</th>
              <th className="px-4 py-3">Resource</th>
              <th className="px-4 py-3">Outcome</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-borderdim">
            {items.length === 0 && (
              <tr>
                <td colSpan={6} className="px-4 py-8 text-center text-xs text-slate-500">
                  No audit log events match the current filter.
                </td>
              </tr>
            )}
            {items.map((a) => (
              <tr key={a.id} className="hover:bg-slate-800/30">
                <td className="px-4 py-3 font-mono text-[11px] text-slate-400">{a.created_at}</td>
                <td className="px-4 py-3 font-mono text-xs text-cyan-300">{a.action}</td>
                <td className="px-4 py-3 text-xs text-slate-200">{a.actor_email}</td>
                <td className="px-4 py-3"><Badge tone="violet">{a.actor_role}</Badge></td>
                <td className="px-4 py-3 font-mono text-xs text-slate-400">{a.resource_type}:{a.resource_id ?? '—'}</td>
                <td className="px-4 py-3">
                  <Badge tone={a.outcome === 'blocked' ? 'red' : 'emerald'}>{a.outcome}</Badge>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
    </div>
  )
}
