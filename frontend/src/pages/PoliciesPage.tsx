import React, { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { History, Play, Plus, Save, X } from 'lucide-react'
import { api } from '../lib/api'
import { useAuth } from '../lib/auth'
import { Badge, Button, Card, ErrorState, LoadingState, SectionHeader } from '../components/ui'
import type { PolicyAction, PolicyItem, PolicyStage, PolicyStatus } from '../types/api'

const ACTIONS: PolicyAction[] = ['block', 'redact', 'require_approval', 'allow']
const STAGES: PolicyStage[] = ['all', 'input', 'output', 'tool', 'provider', 'approval']

function splitList(value: string): string[] {
  return value
    .split(',')
    .map((item) => item.trim())
    .filter(Boolean)
}

function actionTone(action: PolicyAction): 'red' | 'amber' | 'cyan' | 'emerald' {
  if (action === 'block') return 'red'
  if (action === 'require_approval') return 'amber'
  if (action === 'redact') return 'cyan'
  return 'emerald'
}

function statusTone(status: PolicyStatus): 'emerald' | 'amber' | 'slate' | 'red' {
  if (status === 'active') return 'emerald'
  if (status === 'draft') return 'amber'
  if (status === 'disabled') return 'slate'
  return 'red'
}

export function PoliciesPage() {
  const { can } = useAuth()
  const qc = useQueryClient()
  const [showForm, setShowForm] = useState(false)
  const [name, setName] = useState('')
  const [description, setDescription] = useState('')
  const [decision, setDecision] = useState<PolicyAction>('block')
  const [priority, setPriority] = useState(50)
  const [stage, setStage] = useState<PolicyStage>('input')
  const [categories, setCategories] = useState('')
  const [tools, setTools] = useState('')
  const [editingId, setEditingId] = useState<string | null>(null)
  const [editName, setEditName] = useState('')
  const [editDescription, setEditDescription] = useState('')
  const [editDecision, setEditDecision] = useState<PolicyAction>('block')
  const [editPriority, setEditPriority] = useState(50)
  const [editStage, setEditStage] = useState<PolicyStage>('all')
  const [historyId, setHistoryId] = useState<string | null>(null)
  const [simStage, setSimStage] = useState<PolicyStage>('input')
  const [simCategories, setSimCategories] = useState('email')
  const [simRiskScore, setSimRiskScore] = useState(25)
  const [simToolName, setSimToolName] = useState('')
  const [simApprovalRequested, setSimApprovalRequested] = useState(false)

  const { data, isLoading, error } = useQuery({ queryKey: ['policies'], queryFn: api.policies })
  const decisionsQuery = useQuery({
    queryKey: ['policyDecisions'],
    queryFn: () => api.policyDecisions({ limit: 20 }),
  })
  const versionsQuery = useQuery({
    queryKey: ['policyVersions', historyId],
    queryFn: () => api.policyVersions(historyId as string),
    enabled: Boolean(historyId),
  })

  const invalidatePolicies = () => {
    qc.invalidateQueries({ queryKey: ['policies'] })
    qc.invalidateQueries({ queryKey: ['policyDecisions'] })
    qc.invalidateQueries({ queryKey: ['policyVersions'] })
  }

  const createPolicy = useMutation({
    mutationFn: () => {
      const conditions: Record<string, unknown> = {}
      const categoryList = splitList(categories)
      const toolList = splitList(tools)
      if (categoryList.length) conditions.categories = categoryList
      if (toolList.length) conditions.tools = toolList
      return api.createPolicy({
        name: name.trim(),
        description: description.trim(),
        decision,
        priority,
        stage,
        conditions,
        rules: [],
      })
    },
    onSuccess: () => {
      setName('')
      setDescription('')
      setCategories('')
      setTools('')
      setPriority(50)
      setStage('input')
      setDecision('block')
      setShowForm(false)
      invalidatePolicies()
    },
  })

  const updatePolicy = useMutation({
    mutationFn: (policy: PolicyItem) =>
      api.updatePolicy(policy.id, {
        name: editName.trim(),
        description: editDescription.trim(),
        decision: editDecision,
        priority: editPriority,
        stage: editStage,
        expected_version: policy.version,
      }),
    onSuccess: () => {
      setEditingId(null)
      invalidatePolicies()
    },
  })

  const updateStatus = useMutation({
    mutationFn: ({ item, status }: { item: PolicyItem; status: PolicyStatus }) =>
      api.updatePolicyStatus(item.id, status, item.version),
    onSuccess: () => invalidatePolicies(),
  })

  const simulate = useMutation({
    mutationFn: () =>
      api.simulatePolicy({
        stage: simStage,
        categories: splitList(simCategories),
        risk_score: Math.max(0, Math.min(100, simRiskScore)),
        tool_name: simToolName.trim() || null,
        approval_requested: simApprovalRequested,
      }),
  })

  const startEdit = (policy: PolicyItem) => {
    setEditingId(policy.id)
    setEditName(policy.name)
    setEditDescription(policy.description)
    setEditDecision(policy.decision)
    setEditPriority(policy.priority)
    setEditStage(policy.stage)
  }

  const handleCreate = (e: React.FormEvent) => {
    e.preventDefault()
    if (!name.trim()) return
    createPolicy.mutate()
  }

  const handleUpdate = (e: React.FormEvent, policy: PolicyItem) => {
    e.preventDefault()
    if (!editName.trim()) return
    updatePolicy.mutate(policy)
  }

  const handleSimulate = (e: React.FormEvent) => {
    e.preventDefault()
    simulate.mutate()
  }

  if (isLoading) return <LoadingState />
  if (error) return <ErrorState message={error instanceof Error ? error.message : 'Failed to load policies'} />

  const simulation = simulate.data?.decision

  return (
    <div>
      <SectionHeader
        title="Policy Management"
        description="Versioned, tenant-scoped deterministic policies with priority resolution, stage targeting, simulation, and persisted decision explanations."
        actions={
          can('policies.create') && (
            <Button onClick={() => setShowForm((v) => !v)}>
              <Plus className="h-4 w-4" /> New Policy
            </Button>
          )
        }
      />

      {showForm && can('policies.create') && (
        <Card className="mb-6">
          <form onSubmit={handleCreate} className="grid grid-cols-1 gap-3 md:grid-cols-4">
            <input
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Policy name"
              className="rounded-lg border border-borderdim bg-obsidian px-3 py-2 text-sm text-white outline-none focus:border-cyan-500"
            />
            <input
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Description"
              className="rounded-lg border border-borderdim bg-obsidian px-3 py-2 text-sm text-white outline-none focus:border-cyan-500"
            />
            <select
              value={decision}
              onChange={(e) => setDecision(e.target.value as PolicyAction)}
              className="rounded-lg border border-borderdim bg-obsidian px-3 py-2 text-sm text-white outline-none focus:border-cyan-500"
            >
              {ACTIONS.map((action) => <option key={action} value={action}>{action}</option>)}
            </select>
            <select
              value={stage}
              onChange={(e) => setStage(e.target.value as PolicyStage)}
              className="rounded-lg border border-borderdim bg-obsidian px-3 py-2 text-sm text-white outline-none focus:border-cyan-500"
            >
              {STAGES.map((item) => <option key={item} value={item}>stage: {item}</option>)}
            </select>
            <input
              type="number"
              min={1}
              max={9999}
              value={priority}
              onChange={(e) => setPriority(Number(e.target.value))}
              placeholder="Priority (lower wins)"
              className="rounded-lg border border-borderdim bg-obsidian px-3 py-2 text-sm text-white outline-none focus:border-cyan-500"
            />
            <input
              value={categories}
              onChange={(e) => setCategories(e.target.value)}
              placeholder="Categories e.g. email, phone"
              className="rounded-lg border border-borderdim bg-obsidian px-3 py-2 text-sm text-white outline-none focus:border-cyan-500"
            />
            <input
              value={tools}
              onChange={(e) => setTools(e.target.value)}
              placeholder="Tools e.g. lookup_order"
              className="rounded-lg border border-borderdim bg-obsidian px-3 py-2 text-sm text-white outline-none focus:border-cyan-500"
            />
            <div className="flex gap-2">
              <Button type="submit" disabled={createPolicy.isPending}>Create Draft</Button>
              <Button type="button" variant="secondary" onClick={() => setShowForm(false)}>Cancel</Button>
            </div>
          </form>
          {createPolicy.error && (
            <p className="mt-2 text-xs text-red-400">
              {createPolicy.error instanceof Error ? createPolicy.error.message : 'Policy creation failed'}
            </p>
          )}
        </Card>
      )}

      {(createPolicy.error || updatePolicy.error || updateStatus.error) && !showForm && (
        <p className="mb-4 rounded border border-red-500/30 bg-red-950/20 p-3 text-xs text-red-300">
          {[createPolicy.error, updatePolicy.error, updateStatus.error]
            .filter(Boolean)
            .map((err) => (err instanceof Error ? err.message : 'Policy action failed'))
            .join(' · ')}
        </p>
      )}

      <div className="mb-6 grid grid-cols-1 gap-6 xl:grid-cols-3">
        <Card className="xl:col-span-2">
          <h2 className="mb-3 flex items-center gap-2 text-sm font-semibold text-white">
            <Play className="h-4 w-4 text-cyan-400" /> Policy Decision Simulator
          </h2>
          <form onSubmit={handleSimulate} className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
            <select
              value={simStage}
              onChange={(e) => setSimStage(e.target.value as PolicyStage)}
              className="rounded-lg border border-borderdim bg-obsidian px-3 py-2 text-sm text-white outline-none focus:border-cyan-500"
            >
              {STAGES.map((item) => <option key={item} value={item}>stage: {item}</option>)}
            </select>
            <input
              value={simCategories}
              onChange={(e) => setSimCategories(e.target.value)}
              placeholder="Categories e.g. email, prompt_injection"
              className="rounded-lg border border-borderdim bg-obsidian px-3 py-2 text-sm text-white outline-none focus:border-cyan-500"
            />
            <input
              type="number"
              min={0}
              max={100}
              value={simRiskScore}
              onChange={(e) => setSimRiskScore(Number(e.target.value))}
              placeholder="Risk score 0-100"
              className="rounded-lg border border-borderdim bg-obsidian px-3 py-2 text-sm text-white outline-none focus:border-cyan-500"
            />
            <input
              value={simToolName}
              onChange={(e) => setSimToolName(e.target.value)}
              placeholder="Tool name (optional)"
              className="rounded-lg border border-borderdim bg-obsidian px-3 py-2 text-sm text-white outline-none focus:border-cyan-500"
            />
            <label className="flex items-center gap-2 text-xs text-slate-300">
              <input
                type="checkbox"
                checked={simApprovalRequested}
                onChange={(e) => setSimApprovalRequested(e.target.checked)}
              />
              Approval requested
            </label>
            <Button type="submit" disabled={simulate.isPending}>Simulate Policy</Button>
          </form>
          {simulate.error && (
            <p className="mt-2 text-xs text-red-400">
              {simulate.error instanceof Error ? simulate.error.message : 'Simulation failed'}
            </p>
          )}
          {simulation && (
            <div className="mt-4 rounded-lg border border-borderdim bg-obsidian/70 p-3 text-xs">
              <div className="flex flex-wrap items-center gap-2">
                <Badge tone={actionTone(simulation.action)}>{simulation.action}</Badge>
                {simulation.default_applied && <Badge tone="red">fail-closed default</Badge>}
                <Badge tone="cyan">{simulation.stage}</Badge>
                <span className="font-mono text-slate-500">{simulation.decision_id}</span>
              </div>
              <p className="mt-2 text-slate-300">{simulation.reason}</p>
              <p className="mt-1 font-mono text-[11px] text-slate-500">
                policy: {simulation.policy_id ?? 'default-deny'} · v{simulation.policy_version ?? '—'} · evaluated {simulation.evaluated_policy_count} · applicable {simulation.applicable_policy_count}
              </p>
              {simulation.matched_rules.length > 0 && (
                <ul className="mt-2 list-disc pl-5 text-slate-400">
                  {simulation.matched_rules.map((rule, idx) => (
                    <li key={`${rule.policy_id}-${rule.rule_index}-${idx}`}>{rule.explanation}</li>
                  ))}
                </ul>
              )}
            </div>
          )}
        </Card>

        <Card>
          <h2 className="mb-3 text-sm font-semibold text-white">Recent Policy Explanations</h2>
          <div className="max-h-64 space-y-2 overflow-y-auto text-xs">
            {decisionsQuery.data?.items.map((item) => (
              <div key={item.id} className="rounded border border-borderdim bg-obsidian/60 p-2.5">
                <div className="flex flex-wrap items-center gap-1.5">
                  <Badge tone={actionTone(item.action)}>{item.action}</Badge>
                  <Badge tone="violet">{item.stage}</Badge>
                  {item.default_applied && <Badge tone="red">default-deny</Badge>}
                </div>
                <p className="mt-1 text-slate-400">{item.reason}</p>
                <p className="mt-1 font-mono text-[10px] text-slate-500">
                  {item.policy_id ?? 'none'} · v{item.policy_version ?? '—'} · {item.created_at}
                </p>
              </div>
            ))}
            {!decisionsQuery.data?.items.length && (
              <p className="py-4 text-center text-slate-500">No policy decisions recorded yet.</p>
            )}
          </div>
        </Card>
      </div>

      <div className="space-y-3">
        {data?.items.map((p) => (
          <Card key={p.id} className="flex flex-col gap-3">
            <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
              <div>
                <div className="flex flex-wrap items-center gap-2">
                  <Badge tone="cyan">P{p.priority}</Badge>
                  <Badge tone={actionTone(p.decision)}>{p.decision}</Badge>
                  <Badge tone={statusTone(p.status)}>{p.status}</Badge>
                  <Badge tone="violet">stage: {p.stage}</Badge>
                  <span className="font-mono text-xs text-slate-500">v{p.version}</span>
                </div>
                <h3 className="mt-1.5 text-sm font-semibold text-white">{p.name}</h3>
                <p className="text-xs text-slate-400">{p.description}</p>
                <p className="mt-1 font-mono text-[10px] text-slate-500">
                  conditions: {JSON.stringify(p.conditions)} · rules: {p.rules?.length ?? 0} · updated by {p.updated_by ?? '—'}
                </p>
              </div>
              <div className="flex flex-wrap gap-2">
                {can('policies.update') && editingId !== p.id && (
                  <Button variant="secondary" onClick={() => startEdit(p)}>Edit</Button>
                )}
                <Button variant="secondary" onClick={() => setHistoryId(historyId === p.id ? null : p.id)}>
                  <History className="h-3.5 w-3.5" /> History
                </Button>
                {can('policies.activate') && p.status !== 'active' && (
                  <Button onClick={() => updateStatus.mutate({ item: p, status: 'active' })}>Activate</Button>
                )}
                {can('policies.activate') && p.status === 'active' && (
                  <Button variant="secondary" onClick={() => updateStatus.mutate({ item: p, status: 'disabled' })}>
                    Disable
                  </Button>
                )}
                {can('policies.activate') && p.status !== 'archived' && (
                  <Button variant="danger" onClick={() => updateStatus.mutate({ item: p, status: 'archived' })}>
                    Archive
                  </Button>
                )}
              </div>
            </div>

            {can('policies.update') && editingId === p.id && (
              <form onSubmit={(e) => handleUpdate(e, p)} className="grid grid-cols-1 gap-2 border-t border-borderdim pt-3 md:grid-cols-6">
                <input
                  required
                  value={editName}
                  onChange={(e) => setEditName(e.target.value)}
                  className="rounded-lg border border-borderdim bg-obsidian px-3 py-2 text-sm text-white outline-none focus:border-cyan-500"
                />
                <input
                  value={editDescription}
                  onChange={(e) => setEditDescription(e.target.value)}
                  className="rounded-lg border border-borderdim bg-obsidian px-3 py-2 text-sm text-white outline-none focus:border-cyan-500 md:col-span-2"
                />
                <select
                  value={editDecision}
                  onChange={(e) => setEditDecision(e.target.value as PolicyAction)}
                  className="rounded-lg border border-borderdim bg-obsidian px-3 py-2 text-sm text-white outline-none focus:border-cyan-500"
                >
                  {ACTIONS.map((action) => <option key={action} value={action}>{action}</option>)}
                </select>
                <input
                  type="number"
                  min={1}
                  max={9999}
                  value={editPriority}
                  onChange={(e) => setEditPriority(Number(e.target.value))}
                  className="rounded-lg border border-borderdim bg-obsidian px-3 py-2 text-sm text-white outline-none focus:border-cyan-500"
                />
                <select
                  value={editStage}
                  onChange={(e) => setEditStage(e.target.value as PolicyStage)}
                  className="rounded-lg border border-borderdim bg-obsidian px-3 py-2 text-sm text-white outline-none focus:border-cyan-500"
                >
                  {STAGES.map((item) => <option key={item} value={item}>stage: {item}</option>)}
                </select>
                <div className="flex gap-2 md:col-span-6">
                  <Button type="submit" disabled={updatePolicy.isPending}><Save className="h-3.5 w-3.5" /> Save Version</Button>
                  <Button type="button" variant="secondary" onClick={() => setEditingId(null)}><X className="h-3.5 w-3.5" /> Cancel</Button>
                </div>
              </form>
            )}

            {historyId === p.id && (
              <div className="border-t border-borderdim pt-3">
                <p className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">Version History</p>
                {versionsQuery.isLoading ? (
                  <p className="text-xs text-slate-500">Loading versions...</p>
                ) : versionsQuery.error ? (
                  <p className="text-xs text-red-400">Failed to load version history.</p>
                ) : (
                  <div className="space-y-1.5">
                    {versionsQuery.data?.items.map((version) => (
                      <div key={version.id} className="flex flex-wrap items-center gap-2 rounded border border-borderdim bg-obsidian/50 px-2.5 py-1.5 font-mono text-[11px] text-slate-400">
                        <span className="text-cyan-300">v{version.version}</span>
                        <Badge tone={actionTone(version.decision)}>{version.decision}</Badge>
                        <span>P{version.priority}</span>
                        <span>stage:{version.stage}</span>
                        <span>{version.status}</span>
                        <span className="ml-auto">{version.created_by} · {version.created_at}</span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </Card>
        ))}
      </div>
    </div>
  )
}
