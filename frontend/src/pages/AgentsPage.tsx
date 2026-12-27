import React, { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Plus } from 'lucide-react'
import { api } from '../lib/api'
import { useAuth } from '../lib/auth'
import { Badge, Button, Card, ErrorState, LoadingState, SectionHeader } from '../components/ui'

export function AgentsPage() {
  const { can } = useAuth()
  const qc = useQueryClient()
  const [name, setName] = useState('')
  const [identity, setIdentity] = useState('')
  const [showForm, setShowForm] = useState(false)

  const { data, isLoading, error } = useQuery({ queryKey: ['agents'], queryFn: api.agents })

  const createMutation = useMutation({
    mutationFn: () =>
      api.createAgent({
        name,
        identity,
        owner_team: 'Platform AI',
        risk_tier: 'medium',
        permitted_tools: ['read_summary'],
        approval_required_tools: ['external_write'],
      }),
    onSuccess: () => {
      setName('')
      setIdentity('')
      setShowForm(false)
      qc.invalidateQueries({ queryKey: ['agents'] })
    },
  })

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault()
    if (!name.trim() || !identity.trim()) return
    createMutation.mutate()
  }

  if (isLoading) return <LoadingState />
  if (error) return <ErrorState message={error instanceof Error ? error.message : 'Failed to load agents'} />

  return (
    <div>
      <SectionHeader
        title="Agent Firewall"
        description="Registered autonomous agents, tool permissions, human-approval gates, and blocked attempts."
        actions={
          can('agents.configure') && (
            <Button onClick={() => setShowForm((v) => !v)}>
              <Plus className="h-4 w-4" /> Register Agent
            </Button>
          )
        }
      />

      {showForm && (
        <Card className="mb-6">
          <form onSubmit={handleSubmit} className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <input
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Agent Name"
              className="rounded-lg border border-borderdim bg-obsidian px-3 py-2 text-sm text-white outline-none focus:border-cyan-500"
            />
            <input
              required
              value={identity}
              onChange={(e) => setIdentity(e.target.value)}
              placeholder="svc-agent@company.ai"
              className="rounded-lg border border-borderdim bg-obsidian px-3 py-2 text-sm text-white outline-none focus:border-cyan-500"
            />
            <Button type="submit" disabled={createMutation.isPending}>Save Agent</Button>
          </form>
        </Card>
      )}

      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        {data?.items.map((a) => (
          <Card key={a.id}>
            <div className="flex items-start justify-between">
              <div>
                <h3 className="text-base font-semibold text-white">{a.name}</h3>
                <p className="font-mono text-xs text-slate-400">{a.identity}</p>
              </div>
              <Badge tone={a.risk_tier === 'critical' ? 'red' : a.risk_tier === 'high' ? 'amber' : 'cyan'}>
                {a.risk_tier} risk
              </Badge>
            </div>
            <div className="mt-4 space-y-2 text-xs">
              <div>
                <span className="text-slate-500">Permitted tools: </span>
                <div className="mt-1 flex flex-wrap gap-1">
                  {a.permitted_tools.map((t) => <Badge key={t} tone="emerald">{t}</Badge>)}
                </div>
              </div>
              <div>
                <span className="text-slate-500">Approval required: </span>
                <div className="mt-1 flex flex-wrap gap-1">
                  {a.approval_required_tools.map((t) => <Badge key={t} tone="amber">{t}</Badge>)}
                </div>
              </div>
              <p className="pt-2 text-slate-400">
                Blocked unauthorized attempts: <strong className="text-red-400">{a.blocked_attempts}</strong>
              </p>
            </div>
          </Card>
        ))}
      </div>
    </div>
  )
}
