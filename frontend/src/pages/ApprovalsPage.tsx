import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from '../lib/api'
import { useAuth } from '../lib/auth'
import { Badge, Button, Card, ErrorState, LoadingState, SectionHeader } from '../components/ui'
import type { ApprovalItem } from '../types/api'

function statusTone(status: ApprovalItem['status']): 'emerald' | 'amber' | 'red' | 'cyan' | 'slate' {
  if (status === 'executed') return 'emerald'
  if (status === 'pending') return 'amber'
  if (status === 'approved') return 'cyan'
  if (status === 'failed' || status === 'rejected') return 'red'
  return 'slate'
}

function policyTone(action: string | null | undefined): 'emerald' | 'amber' | 'red' | 'cyan' | 'slate' {
  if (action === 'block') return 'red'
  if (action === 'require_approval') return 'amber'
  if (action === 'redact') return 'cyan'
  if (action === 'allow') return 'emerald'
  return 'slate'
}

export function ApprovalsPage() {
  const { can } = useAuth()
  const qc = useQueryClient()
  const [notes, setNotes] = useState<Record<string, string>>({})
  const { data, isLoading, error } = useQuery({ queryKey: ['approvals'], queryFn: api.approvals })

  const decide = useMutation({
    mutationFn: ({ id, decision }: { id: string; decision: 'approve' | 'reject' }) =>
      api.decideApproval(id, decision, notes[id] ?? ''),
    onSuccess: (_res, variables) => {
      setNotes((prev) => ({ ...prev, [variables.id]: '' }))
      qc.invalidateQueries({ queryKey: ['approvals'] })
      qc.invalidateQueries({ queryKey: ['supportOrders'] })
      qc.invalidateQueries({ queryKey: ['toolCalls'] })
      qc.invalidateQueries({ queryKey: ['auditLogs'] })
    },
  })

  if (isLoading) return <LoadingState />
  if (error) return <ErrorState message={error instanceof Error ? error.message : 'Failed to load approvals'} />

  return (
    <div>
      <SectionHeader
        title="Approval Queue"
        description="Human-in-the-loop approval workflow with persistent idempotency, expiry, atomic execute-once decisions, and deterministic policy explanations."
      />
      <Card className="overflow-x-auto p-0">
        <table className="w-full min-w-[1100px] text-left text-sm">
          <thead className="border-b border-borderdim bg-obsidian/60 text-xs uppercase tracking-wider text-slate-400">
            <tr>
              <th className="px-4 py-3">Tool / Resource</th>
              <th className="px-4 py-3">Policy</th>
              <th className="px-4 py-3">Amount</th>
              <th className="px-4 py-3">Requested By</th>
              <th className="px-4 py-3">Idempotency</th>
              <th className="px-4 py-3">Expires</th>
              <th className="px-4 py-3">Status</th>
              <th className="px-4 py-3">Decision</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-borderdim">
            {data?.items.length === 0 && (
              <tr>
                <td colSpan={8} className="px-4 py-8 text-center text-xs text-slate-500">
                  No approval requests queued yet.
                </td>
              </tr>
            )}
            {data?.items.map((apr) => (
              <tr key={apr.id} className="align-top hover:bg-slate-800/30">
                <td className="px-4 py-3">
                  <p className="font-mono text-xs text-violet-300">{apr.tool_name}</p>
                  <p className="mt-1 font-mono text-[11px] text-cyan-300">{apr.resource_id ?? '—'}</p>
                  {apr.arguments && Object.keys(apr.arguments).length > 0 && (
                    <p className="mt-1 max-w-xs truncate font-mono text-[10px] text-slate-500">
                      {JSON.stringify(apr.arguments)}
                    </p>
                  )}
                </td>
                <td className="px-4 py-3">
                  {apr.policy_action ? (
                    <div className="flex flex-col gap-1">
                      <Badge tone={policyTone(apr.policy_action)}>{apr.policy_action}</Badge>
                      <span className="font-mono text-[10px] text-slate-500">
                        {apr.policy_id ?? 'default-deny'} · v{apr.policy_version ?? '—'}
                      </span>
                      <span className="font-mono text-[10px] text-slate-500">{apr.policy_decision_id ?? '—'}</span>
                    </div>
                  ) : (
                    <span className="text-xs text-slate-500">—</span>
                  )}
                </td>
                <td className="px-4 py-3 text-xs text-white">{apr.amount_usd ? `$${apr.amount_usd}` : '—'}</td>
                <td className="px-4 py-3 text-xs text-slate-300">
                  <p>{apr.requested_by}</p>
                  {apr.decision_by && <p className="mt-1 text-[11px] text-slate-500">decided by {apr.decision_by}</p>}
                </td>
                <td className="px-4 py-3 font-mono text-[10px] text-slate-400">
                  {apr.idempotency_key ?? '—'}
                </td>
                <td className="px-4 py-3 font-mono text-[10px] text-slate-400">{apr.expires_at ?? '—'}</td>
                <td className="px-4 py-3">
                  <Badge tone={statusTone(apr.status)}>{apr.status}</Badge>
                  {apr.decision_note && (
                    <p className="mt-1 max-w-[160px] text-[11px] text-slate-400">{apr.decision_note}</p>
                  )}
                  {apr.execution_result && (
                    <p className="mt-1 max-w-[200px] truncate font-mono text-[10px] text-emerald-300">
                      {typeof apr.execution_result.error === 'string'
                        ? apr.execution_result.error
                        : JSON.stringify(apr.execution_result.output ?? apr.execution_result)}
                    </p>
                  )}
                </td>
                <td className="px-4 py-3">
                  {apr.status === 'pending' && can('tools.approve') && (
                    <div className="flex flex-col gap-2">
                      <input
                        value={notes[apr.id] ?? ''}
                        onChange={(e) => setNotes((prev) => ({ ...prev, [apr.id]: e.target.value }))}
                        maxLength={300}
                        placeholder="Decision note (optional)"
                        className="w-40 rounded border border-borderdim bg-obsidian px-2 py-1 text-xs text-white outline-none focus:border-cyan-500"
                      />
                      <div className="flex gap-2">
                        <Button
                          disabled={decide.isPending}
                          onClick={() => decide.mutate({ id: apr.id, decision: 'approve' })}
                        >
                          Approve
                        </Button>
                        <Button
                          variant="danger"
                          disabled={decide.isPending}
                          onClick={() => decide.mutate({ id: apr.id, decision: 'reject' })}
                        >
                          Reject
                        </Button>
                      </div>
                    </div>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
      {decide.error && (
        <p className="mt-3 rounded-lg border border-red-500/30 bg-red-950/20 p-3 text-xs text-red-300">
          {decide.error instanceof Error ? decide.error.message : 'Approval action failed'}
        </p>
      )}
    </div>
  )
}
