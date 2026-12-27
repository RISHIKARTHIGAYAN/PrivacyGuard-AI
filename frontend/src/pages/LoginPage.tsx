import React, { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Lock, Shield } from 'lucide-react'
import { useAuth } from '../lib/auth'
import { Button, Card } from '../components/ui'

const DEMO_MODE = import.meta.env.DEV || import.meta.env.VITE_DEMO_MODE === 'true'

export function LoginPage() {
  const { login } = useAuth()
  const navigate = useNavigate()
  const [email, setEmail] = useState(DEMO_MODE ? 'admin@privacyguard.ai' : '')
  const [password, setPassword] = useState(DEMO_MODE ? 'PrivacyGuard!2026' : '')
  const [error, setError] = useState<string | null>(null)
  const [submitting, setSubmitting] = useState(false)

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setError(null)
    setSubmitting(true)
    try {
      await login(email, password)
      navigate('/')
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Sign-in failed')
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className="flex min-h-screen items-center justify-center p-4">
      <div className="w-full max-w-md">
        <div className="mb-8 text-center">
          <div className="mx-auto mb-4 flex h-14 w-14 items-center justify-center rounded-2xl border border-cyan-500/40 bg-cyan-500/10 text-cyan-400 cyber-glow-cyan">
            <Shield className="h-7 w-7" />
          </div>
          <h1 className="text-2xl font-semibold tracking-tight text-white">PrivacyGuard AI</h1>
          <p className="mt-1 text-sm text-slate-400">Enterprise AI Security &amp; Privacy Gateway</p>
        </div>

        <Card>
          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-slate-400">
                Work Email
              </label>
              <input
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className="w-full rounded-lg border border-borderdim bg-obsidian px-3.5 py-2.5 text-sm text-white outline-none focus:border-cyan-500"
                placeholder="you@company.com"
              />
            </div>

            <div>
              <label className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-slate-400">
                Password
              </label>
              <input
                type="password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="w-full rounded-lg border border-borderdim bg-obsidian px-3.5 py-2.5 text-sm text-white outline-none focus:border-cyan-500"
              />
            </div>

            {error && (
              <div className="rounded-lg border border-red-500/40 bg-red-950/30 px-3 py-2 text-xs text-red-300">
                {error}
              </div>
            )}

            <Button type="submit" disabled={submitting} className="w-full py-2.5">
              <Lock className="h-4 w-4" />
              {submitting ? 'Authenticating...' : 'Sign in to Security Console'}
            </Button>
          </form>

          {DEMO_MODE && (
            <div className="mt-5 rounded-lg border border-borderdim bg-obsidian/60 p-3 text-[11px] text-slate-400">
              <p className="mb-1 font-medium text-slate-300">Demo Accounts (dev/demo mode only — Password: <code className="text-cyan-300">PrivacyGuard!2026</code>)</p>
              <div className="grid grid-cols-2 gap-1">
                <button type="button" className="text-left hover:text-cyan-300" onClick={() => setEmail('admin@privacyguard.ai')}>• Super Admin</button>
                <button type="button" className="text-left hover:text-cyan-300" onClick={() => setEmail('analyst@acme.ai')}>• Security Analyst</button>
                <button type="button" className="text-left hover:text-cyan-300" onClick={() => setEmail('operator@acme.ai')}>• AI Operator</button>
                <button type="button" className="text-left hover:text-cyan-300" onClick={() => setEmail('admin@nordicbank.example')}>• Nordic Tenant</button>
              </div>
            </div>
          )}
        </Card>
      </div>
    </div>
  )
}
