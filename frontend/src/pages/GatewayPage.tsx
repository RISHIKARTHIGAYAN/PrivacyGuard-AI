import { useQuery } from '@tanstack/react-query'
import { Cpu, Server } from 'lucide-react'
import { api } from '../lib/api'
import { Badge, Card, ErrorState, LoadingState, SectionHeader } from '../components/ui'

export function GatewayPage() {
  const { data, isLoading, error } = useQuery({ queryKey: ['providers'], queryFn: api.providers })
  const statusQuery = useQuery({
    queryKey: ['providerStatus'],
    queryFn: api.providerStatus,
    refetchInterval: 10000,
  })

  if (isLoading) return <LoadingState />
  if (error) return <ErrorState message={error instanceof Error ? error.message : 'Failed to load providers'} />

  const ps = statusQuery.data

  return (
    <div>
      <SectionHeader
        title="AI Gateway"
        description="Registered LLM providers, active Groq/Mock backend configuration, latency metrics, and integration health."
      />

      {statusQuery.error && (
        <ErrorState message={`Provider status unavailable: ${statusQuery.error instanceof Error ? statusQuery.error.message : 'request failed'}`} />
      )}

      {ps && (
        <Card className="mb-6 border-cyan-500/30">
          <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex items-center gap-3">
              <div className="rounded-lg border border-violet-500/30 bg-violet-500/10 p-2.5 text-violet-400">
                <Cpu className="h-5 w-5" />
              </div>
              <div>
                <p className="text-xs uppercase tracking-wider text-slate-400">Active LLM Backend</p>
                <p className="text-base font-semibold text-white">
                  {ps.provider.toUpperCase()} — <span className="font-mono text-cyan-300">{ps.model}</span>
                </p>
              </div>
            </div>
            <div className="flex flex-wrap gap-2">
              <Badge tone={ps.mode === 'real' ? 'emerald' : 'amber'}>
                {ps.mode === 'real' ? 'REAL GROQ MODE' : 'SIMULATED MODE'}
              </Badge>
              <Badge tone={ps.connection_status === 'connected' ? 'emerald' : ps.connection_status === 'error' ? 'red' : 'slate'}>
                {ps.connection_status}
              </Badge>
              <Badge tone={ps.api_key_configured ? 'cyan' : 'slate'}>
                {ps.api_key_configured ? 'Key Configured (Hidden)' : 'No API Key'}
              </Badge>
            </div>
          </div>

          <div className="mt-4 grid grid-cols-1 gap-3 border-t border-borderdim pt-4 text-xs sm:grid-cols-3">
            <div>
              <p className="text-slate-500">Last Successful Request</p>
              <p className="mt-0.5 font-mono text-slate-200">{ps.last_success_at ?? 'None yet'}</p>
            </div>
            <div>
              <p className="text-slate-500">Last Latency / Timeout</p>
              <p className="mt-0.5 font-mono text-cyan-300">
                {ps.last_latency_ms ? `${ps.last_latency_ms}ms` : '—'} / {ps.timeout_seconds}s
              </p>
            </div>
            <div>
              <p className="text-slate-500">Last Provider Error</p>
              <p className="mt-0.5 font-mono text-red-400">{ps.last_error ?? 'None'}</p>
            </div>
            <div>
              <p className="text-slate-500">Provider Requests</p>
              <p className="mt-0.5 font-mono text-slate-200">{ps.total_requests ?? 0} total</p>
            </div>
            <div>
              <p className="text-slate-500">Successful / Failed</p>
              <p className="mt-0.5 font-mono text-slate-200">{ps.successful_requests ?? 0} / {ps.failed_requests ?? 0}</p>
            </div>
            <div>
              <p className="text-slate-500">Last Failure</p>
              <p className="mt-0.5 font-mono text-slate-200">{ps.last_failure_at ?? 'None yet'}</p>
            </div>
          </div>
        </Card>
      )}

      <div className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-3">
        {data?.items.map((p) => (
          <Card key={p.id}>
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-center gap-2.5">
                <div className="rounded-lg border border-cyan-500/30 bg-cyan-500/10 p-2 text-cyan-400">
                  <Server className="h-4 w-4" />
                </div>
                <div>
                  <h3 className="text-sm font-semibold text-white">{p.name}</h3>
                  <p className="font-mono text-[11px] text-slate-500">{p.provider_type}</p>
                </div>
              </div>
              <Badge tone={p.status === 'healthy' ? 'emerald' : 'amber'}>{p.status}</Badge>
            </div>
            <p className="mt-3 truncate font-mono text-xs text-slate-400">{p.endpoint}</p>
            <div className="mt-4 grid grid-cols-3 gap-2 border-t border-borderdim pt-3 text-center">
              <div>
                <p className="text-[10px] uppercase text-slate-500">Volume</p>
                <p className="font-mono text-sm text-white">{p.request_volume}</p>
              </div>
              <div>
                <p className="text-[10px] uppercase text-slate-500">Latency</p>
                <p className="font-mono text-sm text-cyan-300">{p.avg_latency_ms}ms</p>
              </div>
              <div>
                <p className="text-[10px] uppercase text-slate-500">Error Rate</p>
                <p className="font-mono text-sm text-slate-200">{(p.error_rate * 100).toFixed(2)}%</p>
              </div>
            </div>
            <div className="mt-3">
              <Badge tone={p.mode === 'simulated' ? 'amber' : 'violet'}>{p.mode}</Badge>
            </div>
          </Card>
        ))}
      </div>
    </div>
  )
}
