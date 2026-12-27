import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from '../lib/api'
import { Badge, Button, Card, ErrorState, LoadingState, SectionHeader } from '../components/ui'
import type { ThreatItem } from '../types/api'

export function ThreatsPage() {
  const qc = useQueryClient()
  const { data, isLoading, error } = useQuery({ queryKey: ['threats'], queryFn: api.threats })

  const updateStatus = useMutation({
    mutationFn: ({ id, status }: { id: string; status: ThreatItem['status'] }) =>
      api.updateThreat(id, status),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['threats'] })
      qc.invalidateQueries({ queryKey: ['overview'] })
    },
  })

  if (isLoading) return <LoadingState />
  if (error) return <ErrorState message={error instanceof Error ? error.message : 'Failed to load threats'} />

  return (
    <div>
      <SectionHeader
        title="Threat Intelligence"
        description="Investigate prompt-injection incidents, malicious retrieved content, and PII evasion attempts."
      />
      {updateStatus.error && (
        <p className="mb-4 rounded-lg border border-red-500/30 bg-red-950/20 p-3 text-xs text-red-300">
          {updateStatus.error instanceof Error ? updateStatus.error.message : 'Failed to update threat status'}
        </p>
      )}
      <div className="space-y-4">
        {(!data?.items || data.items.length === 0) && (
          <Card>
            <p className="text-center text-xs text-slate-500">No threat incidents recorded for this tenant.</p>
          </Card>
        )}
        {data?.items.map((t) => (
          <Card key={t.id}>
            <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
              <div>
                <div className="flex flex-wrap items-center gap-2">
                  <Badge tone={t.severity === 'critical' ? 'red' : t.severity === 'high' ? 'amber' : 'cyan'}>
                    {t.severity}
                  </Badge>
                  <Badge tone="violet">{t.attack_type}</Badge>
                  <Badge tone={t.status === 'resolved' ? 'emerald' : 'slate'}>{t.status}</Badge>
                </div>
                <h3 className="mt-2 text-base font-semibold text-white">{t.title}</h3>
                <p className="mt-1 text-sm text-slate-400">{t.summary}</p>
                <div className="mt-3 flex flex-wrap gap-1.5">
                  {t.indicators.map((ind) => (
                    <code key={ind} className="rounded border border-borderdim bg-obsidian px-2 py-0.5 font-mono text-[11px] text-cyan-300">
                      {ind}
                    </code>
                  ))}
                </div>
              </div>
              <div className="flex shrink-0 gap-2">
                {t.status !== 'investigating' && t.status !== 'resolved' && (
                  <Button variant="secondary" onClick={() => updateStatus.mutate({ id: t.id, status: 'investigating' })}>
                    Investigate
                  </Button>
                )}
                {t.status !== 'resolved' && (
                  <Button onClick={() => updateStatus.mutate({ id: t.id, status: 'resolved' })}>
                    Resolve
                  </Button>
                )}
              </div>
            </div>
          </Card>
        ))}
      </div>
    </div>
  )
}
