import { useQuery } from '@tanstack/react-query'
import { Activity, Bot, CheckCircle2, Lock, ShieldAlert, XCircle } from 'lucide-react'
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { api } from '../lib/api'
import { Badge, Card, ErrorState, LoadingState, SectionHeader, StatCard } from '../components/ui'

export function OverviewPage() {
  const { data, isLoading, error } = useQuery({
    queryKey: ['overview'],
    queryFn: api.overview,
    refetchInterval: 10000,
  })

  if (isLoading) return <LoadingState />
  if (error || !data) return <ErrorState message={error instanceof Error ? error.message : 'Failed to load overview'} />

  const { metrics, gateway_health, recent_events } = data
  const chartData = [
    { name: 'Allowed', count: metrics.allowed_requests },
    { name: 'Redacted', count: metrics.redacted_requests },
    { name: 'Blocked', count: metrics.blocked_requests },
    { name: 'Approvals', count: metrics.approval_required_requests },
    { name: 'PII Hits', count: metrics.pii_detections },
    { name: 'Threats', count: metrics.open_threats },
    { name: 'Tool Blocks', count: metrics.unauthorized_tool_attempts },
  ]

  return (
    <div>
      <SectionHeader
        title="Security Overview"
        description="Real-time posture across AI requests, privacy validation, prompt-injection defense, and agent tools."
        actions={<Badge tone="emerald">Gateway: {gateway_health.status.toUpperCase()}</Badge>}
      />

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard label="Total AI Requests" value={metrics.total_requests} sub="Tenant-scoped gateway traffic" icon={Activity} tone="cyan" />
        <StatCard label="Requests Allowed" value={metrics.allowed_requests} sub="Passed minimization & framing" icon={CheckCircle2} tone="emerald" />
        <StatCard label="Requests Redacted" value={metrics.redacted_requests} sub="Sanitized before provider" icon={Lock} tone="cyan" />
        <StatCard label="Requests Blocked" value={metrics.blocked_requests} sub="Fail-closed safety rejections" icon={XCircle} tone="red" />
        <StatCard label="Approval Required" value={metrics.approval_required_requests} sub="High-risk tool actions" icon={ShieldAlert} tone="violet" />
        <StatCard label="PII Detections" value={metrics.pii_detections} sub="Heuristic pattern matches" icon={Lock} tone="amber" />
        <StatCard label="Open Threats" value={metrics.open_threats} sub="Prompt injection & evasion" icon={ShieldAlert} tone="violet" />
        <StatCard label="Blocked Tool Attempts" value={metrics.unauthorized_tool_attempts} sub="Enforced by Agent Firewall" icon={Bot} tone="red" />
      </div>

      <div className="mt-6 grid grid-cols-1 gap-6 lg:grid-cols-5">
        <Card className="lg:col-span-3">
          <div className="mb-4 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-white">Security Decision Breakdown</h2>
            <Badge tone="amber">Simulated Telemetry</Badge>
          </div>
          <div className="h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={chartData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1c2638" />
                <XAxis dataKey="name" stroke="#94a3b8" fontSize={12} />
                <YAxis stroke="#94a3b8" fontSize={12} allowDecimals={false} />
                <Tooltip
                  contentStyle={{ backgroundColor: '#0b1019', borderColor: '#1c2638', borderRadius: 8 }}
                  labelStyle={{ color: '#e2e8f0' }}
                />
                <Bar dataKey="count" fill="#06b6d4" radius={[6, 6, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Card>

        <Card className="lg:col-span-2">
          <h2 className="mb-4 text-sm font-semibold text-white">Recent Security Events</h2>
          <div className="space-y-3">
            {recent_events.length === 0 && (
              <p className="rounded-lg border border-borderdim bg-obsidian/60 p-4 text-center text-xs text-slate-500">
                No security events recorded for this tenant yet.
              </p>
            )}
            {recent_events.slice(0, 5).map((ev) => (
              <div key={ev.id} className="rounded-lg border border-borderdim bg-obsidian/60 p-3">
                <div className="flex items-center justify-between gap-2">
                  <Badge tone={ev.decision === 'allowed' ? 'emerald' : ev.decision === 'redacted' ? 'cyan' : ev.decision === 'require_approval' ? 'amber' : 'red'}>{ev.decision}</Badge>
                  <span className="font-mono text-[11px] text-slate-500">{ev.latency_ms}ms</span>
                </div>
                <p className="mt-1.5 truncate text-xs text-slate-200">{ev.raw_query_redacted}</p>
                <div className="mt-1.5 flex flex-wrap gap-1">
                  {ev.security_tags.map((tag) => <Badge key={tag} tone="violet">{tag}</Badge>)}
                </div>
                {ev.error_code && <p className="mt-1 font-mono text-[10px] text-red-400">{ev.error_code}</p>}
              </div>
            ))}
          </div>
        </Card>
      </div>
    </div>
  )
}
