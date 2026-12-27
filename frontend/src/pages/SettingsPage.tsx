import React, { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from '../lib/api'
import { useAuth } from '../lib/auth'
import { Badge, Button, Card, ErrorState, LoadingState, SectionHeader } from '../components/ui'

export function SettingsPage() {
  const { can } = useAuth()
  const qc = useQueryClient()
  const { data, isLoading, error } = useQuery({ queryKey: ['settings'], queryFn: api.settings })
  const [retention, setRetention] = useState(90)
  const [rpm, setRpm] = useState(120)
  const [residency, setResidency] = useState('eu-west-1')
  const [failClosed, setFailClosed] = useState(true)
  const [saved, setSaved] = useState(false)

  useEffect(() => {
    if (data?.settings) {
      setRetention(data.settings.retention_days)
      setRpm(data.settings.rate_limit_rpm)
      setResidency(data.settings.data_residency)
      setFailClosed(Boolean(data.settings.fail_closed_enabled))
    }
  }, [data])

  const mutation = useMutation({
    mutationFn: () =>
      api.updateSettings({
        retention_days: retention,
        rate_limit_rpm: rpm,
        data_residency: residency,
        fail_closed_enabled: failClosed,
      }),
    onSuccess: () => {
      setSaved(true)
      qc.invalidateQueries({ queryKey: ['settings'] })
      setTimeout(() => setSaved(false), 2500)
    },
  })

  if (isLoading) return <LoadingState />
  if (error) return <ErrorState message={error instanceof Error ? error.message : 'Failed to load settings'} />

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault()
    mutation.mutate()
  }

  return (
    <div>
      <SectionHeader
        title="System Settings"
        description="Tenant security defaults, retention windows, rate limiting, and fail-closed controls."
        actions={saved && <Badge tone="emerald">Settings Saved</Badge>}
      />
      <Card className="max-w-2xl">
        <form onSubmit={handleSubmit} className="space-y-4">
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs uppercase tracking-wider text-slate-400">Retention (days)</label>
              <input type="number" min={7} max={3650} value={retention} onChange={(e) => setRetention(Number(e.target.value))} className="w-full rounded-lg border border-borderdim bg-obsidian px-3 py-2 text-sm text-white outline-none focus:border-cyan-500" />
            </div>
            <div>
              <label className="mb-1 block text-xs uppercase tracking-wider text-slate-400">Rate Limit (RPM)</label>
              <input type="number" min={10} max={10000} value={rpm} onChange={(e) => setRpm(Number(e.target.value))} className="w-full rounded-lg border border-borderdim bg-obsidian px-3 py-2 text-sm text-white outline-none focus:border-cyan-500" />
            </div>
          </div>
          <div>
            <label className="mb-1 block text-xs uppercase tracking-wider text-slate-400">Data Residency Region</label>
            <input value={residency} onChange={(e) => setResidency(e.target.value)} className="w-full rounded-lg border border-borderdim bg-obsidian px-3 py-2 text-sm text-white outline-none focus:border-cyan-500" />
          </div>
          <label className="flex items-center gap-2 text-sm text-slate-200">
            <input type="checkbox" checked={failClosed} onChange={(e) => setFailClosed(e.target.checked)} className="accent-cyan-500" />
            Enforce strict fail-closed pipeline behavior on downstream errors
          </label>
          {can('tenant.manage') && (
            <Button type="submit" disabled={mutation.isPending}>Save Configuration</Button>
          )}
        </form>
      </Card>
    </div>
  )
}
