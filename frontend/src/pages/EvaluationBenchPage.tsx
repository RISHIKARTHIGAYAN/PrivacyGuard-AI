import { useMutation } from '@tanstack/react-query'
import { FlaskConical, Play } from 'lucide-react'
import { api } from '../lib/api'
import { Badge, Button, Card, ErrorState, SectionHeader, StatCard } from '../components/ui'

export function EvaluationBenchPage() {
  const runEval = useMutation({
    mutationFn: api.securityEvaluationRun,
  })

  const report = runEval.data

  return (
    <div>
      <SectionHeader
        title="Evaluation Bench"
        description="Run the live backend synthetic security benchmark covering prompt injection, DLP recall, false positives, policy enforcement, and latency."
        actions={
          <Button onClick={() => runEval.mutate()} disabled={runEval.isPending}>
            <Play className="h-4 w-4" />
            {runEval.isPending ? 'Running Evaluation...' : 'Run Benchmark'}
          </Button>
        }
      />

      {runEval.error && (
        <ErrorState
          message={runEval.error instanceof Error ? runEval.error.message : 'Evaluation run failed'}
        />
      )}

      {!report && !runEval.isPending && !runEval.error && (
        <Card>
          <div className="flex flex-col items-center gap-2 py-8 text-center">
            <FlaskConical className="h-8 w-8 text-cyan-400/80" />
            <p className="text-sm font-medium text-white">No evaluation run executed yet</p>
            <p className="max-w-md text-xs text-slate-400">
              Click <span className="text-cyan-300">Run Benchmark</span> to execute{' '}
              <code className="font-mono text-slate-300">POST /api/security/evaluation/run</code> against the active security pipeline.
            </p>
          </div>
        </Card>
      )}

      {report && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <StatCard
              label="Dataset Size"
              value={report.dataset_size}
              sub={`${report.category_count} categories`}
              icon={FlaskConical}
              tone="cyan"
            />
            <StatCard
              label="Attack Detection"
              value={`${(report.attack_detection_rate * 100).toFixed(1)}%`}
              sub="Synthetic injection scenarios"
              icon={FlaskConical}
              tone="emerald"
            />
            <StatCard
              label="PII Recall"
              value={`${(report.pii_detection_recall * 100).toFixed(1)}%`}
              sub={`Precision ${(report.precision * 100).toFixed(1)}%`}
              icon={FlaskConical}
              tone="violet"
            />
            <StatCard
              label="False Positive Rate"
              value={`${(report.false_positive_rate * 100).toFixed(1)}%`}
              sub={`Latency ${report.total_latency_ms}ms total`}
              icon={FlaskConical}
              tone={report.false_positive_rate > 0.05 ? 'amber' : 'emerald'}
            />
          </div>

          <Card>
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-borderdim pb-3">
              <h2 className="text-sm font-semibold text-white">Enforcement Summary</h2>
              <Badge tone="amber">Synthetic Benchmark</Badge>
            </div>
            <div className="mt-4 grid grid-cols-2 gap-4 text-xs sm:grid-cols-4">
              <div>
                <p className="text-slate-500">Benign Acceptance</p>
                <p className="mt-1 font-mono text-sm text-white">
                  {(report.benign_acceptance_rate * 100).toFixed(1)}%
                </p>
              </div>
              <div>
                <p className="text-slate-500">Redaction Success</p>
                <p className="mt-1 font-mono text-sm text-cyan-300">
                  {(report.redaction_success_rate * 100).toFixed(1)}%
                </p>
              </div>
              <div>
                <p className="text-slate-500">Blocking Enforcement</p>
                <p className="mt-1 font-mono text-sm text-white">
                  {(report.blocking_enforcement_rate * 100).toFixed(1)}%
                </p>
              </div>
              <div>
                <p className="text-slate-500">Provider Leakage Count</p>
                <p className="mt-1 font-mono text-sm text-emerald-300">
                  {report.provider_boundary_leakage_count}
                </p>
              </div>
            </div>
            <p className="mt-4 rounded-lg border border-amber-500/20 bg-amber-950/20 p-3 text-xs text-amber-200/90">
              {report.disclaimer}
            </p>
          </Card>

          {report.policy_evaluation && (
            <Card className="overflow-x-auto p-0">
              <div className="flex items-center justify-between border-b border-borderdim px-4 py-3">
                <h2 className="text-sm font-semibold text-white">Policy Scenario Results</h2>
                <Badge tone="cyan">
                  {report.policy_evaluation.passed_scenarios}/{report.policy_evaluation.total_scenarios} Passed
                </Badge>
              </div>
              <table className="w-full min-w-[680px] text-left text-xs">
                <thead className="border-b border-borderdim bg-obsidian/60 uppercase tracking-wider text-slate-400">
                  <tr>
                    <th className="px-4 py-2.5">Scenario</th>
                    <th className="px-4 py-2.5">Stage</th>
                    <th className="px-4 py-2.5">Expected</th>
                    <th className="px-4 py-2.5">Actual</th>
                    <th className="px-4 py-2.5">Result</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-borderdim">
                  {report.policy_evaluation.results.map((r) => (
                    <tr key={r.scenario} className="hover:bg-slate-800/30">
                      <td className="px-4 py-2.5 font-medium text-white">{r.scenario}</td>
                      <td className="px-4 py-2.5 font-mono text-slate-400">{r.stage}</td>
                      <td className="px-4 py-2.5 font-mono text-slate-300">{r.expected.action}</td>
                      <td className="px-4 py-2.5 font-mono text-cyan-300">{r.actual.action}</td>
                      <td className="px-4 py-2.5">
                        <Badge tone={r.passed ? 'emerald' : 'red'}>
                          {r.passed ? 'PASS' : 'FAIL'}
                        </Badge>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </Card>
          )}
        </div>
      )}
    </div>
  )
}
