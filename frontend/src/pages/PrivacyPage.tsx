import { useQuery } from '@tanstack/react-query'
import { api } from '../lib/api'
import { Badge, Card, ErrorState, LoadingState, SectionHeader } from '../components/ui'

export function PrivacyPage() {
  const { data, isLoading, error } = useQuery({ queryKey: ['detections'], queryFn: api.detections })

  if (isLoading) return <LoadingState />
  if (error) return <ErrorState message={error instanceof Error ? error.message : 'Failed to load detections'} />

  return (
    <div>
      <SectionHeader
        title="Privacy Centre"
        description="PII detection history and redaction enforcement. Raw sensitive values are never displayed."
      />
      <Card className="overflow-x-auto p-0">
        <table className="w-full min-w-[680px] text-left text-sm">
          <thead className="border-b border-borderdim bg-obsidian/60 text-xs uppercase tracking-wider text-slate-400">
            <tr>
              <th className="px-4 py-3">Category</th>
              <th className="px-4 py-3">Severity</th>
              <th className="px-4 py-3">Action</th>
              <th className="px-4 py-3">Redacted Snippet</th>
              <th className="px-4 py-3">Rule</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-borderdim">
            {(!data?.items || data.items.length === 0) && (
              <tr>
                <td colSpan={5} className="px-4 py-8 text-center text-xs text-slate-500">
                  No privacy detections recorded for this tenant.
                </td>
              </tr>
            )}
            {data?.items.map((d) => (
              <tr key={d.id} className="hover:bg-slate-800/30">
                <td className="px-4 py-3 font-medium text-white">{d.category}</td>
                <td className="px-4 py-3">
                  <Badge tone={d.severity === 'critical' || d.severity === 'high' ? 'red' : 'amber'}>{d.severity}</Badge>
                </td>
                <td className="px-4 py-3"><Badge tone="cyan">{d.action_taken}</Badge></td>
                <td className="px-4 py-3 font-mono text-xs text-slate-300">{d.redacted_snippet}</td>
                <td className="px-4 py-3 font-mono text-xs text-violet-300">{d.rule_name}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
    </div>
  )
}
