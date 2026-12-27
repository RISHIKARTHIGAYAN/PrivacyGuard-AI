import React, { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Plus } from 'lucide-react'
import { api } from '../lib/api'
import { Badge, Button, Card, ErrorState, LoadingState, SectionHeader } from '../components/ui'

export function UsersPage() {
  const qc = useQueryClient()
  const [showForm, setShowForm] = useState(false)
  const [email, setEmail] = useState('')
  const [fullName, setFullName] = useState('')
  const [password, setPassword] = useState('ChangeMe!2026')
  const [role, setRole] = useState('security_analyst')

  const { data, isLoading, error } = useQuery({ queryKey: ['users'], queryFn: api.users })

  const createUser = useMutation({
    mutationFn: () => api.createUser({ email, full_name: fullName, password, role }),
    onSuccess: () => {
      setEmail('')
      setFullName('')
      setShowForm(false)
      qc.invalidateQueries({ queryKey: ['users'] })
    },
  })

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault()
    if (!email.trim() || !fullName.trim()) return
    createUser.mutate()
  }

  if (isLoading) return <LoadingState />
  if (error) return <ErrorState message={error instanceof Error ? error.message : 'Failed to load users'} />

  return (
    <div>
      <SectionHeader
        title="Users & RBAC"
        description="Manage tenant users and assign fine-grained enterprise security roles."
        actions={
          <Button onClick={() => setShowForm((v) => !v)}>
            <Plus className="h-4 w-4" /> Add User
          </Button>
        }
      />

      {showForm && (
        <Card className="mb-6">
          <form onSubmit={handleSubmit} className="grid grid-cols-1 gap-3 md:grid-cols-5">
            <input required value={fullName} onChange={(e) => setFullName(e.target.value)} placeholder="Full name" className="rounded-lg border border-borderdim bg-obsidian px-3 py-2 text-sm text-white outline-none focus:border-cyan-500" />
            <input required type="email" value={email} onChange={(e) => setEmail(e.target.value)} placeholder="user@company.ai" className="rounded-lg border border-borderdim bg-obsidian px-3 py-2 text-sm text-white outline-none focus:border-cyan-500" />
            <input required type="password" value={password} onChange={(e) => setPassword(e.target.value)} placeholder="Temp password" className="rounded-lg border border-borderdim bg-obsidian px-3 py-2 text-sm text-white outline-none focus:border-cyan-500" />
            <select value={role} onChange={(e) => setRole(e.target.value)} className="rounded-lg border border-borderdim bg-obsidian px-3 py-2 text-sm text-white outline-none focus:border-cyan-500">
              <option value="super_admin">super_admin</option>
              <option value="tenant_admin">tenant_admin</option>
              <option value="security_analyst">security_analyst</option>
              <option value="ai_operator">ai_operator</option>
              <option value="auditor">auditor</option>
              <option value="viewer">viewer</option>
            </select>
            <Button type="submit" disabled={createUser.isPending}>Create User</Button>
          </form>
        </Card>
      )}

      {createUser.error && (
        <p className="mb-4 rounded-lg border border-red-500/30 bg-red-950/20 p-3 text-xs text-red-300">
          {createUser.error instanceof Error ? createUser.error.message : 'Failed to create user'}
        </p>
      )}

      <Card className="overflow-x-auto p-0">
        <table className="w-full min-w-[650px] text-left text-sm">
          <thead className="border-b border-borderdim bg-obsidian/60 text-xs uppercase tracking-wider text-slate-400">
            <tr>
              <th className="px-4 py-3">User</th>
              <th className="px-4 py-3">Email</th>
              <th className="px-4 py-3">Role</th>
              <th className="px-4 py-3">Status</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-borderdim">
            {(!data?.items || data.items.length === 0) && (
              <tr>
                <td colSpan={4} className="px-4 py-8 text-center text-xs text-slate-500">
                  No users found for this tenant.
                </td>
              </tr>
            )}
            {data?.items.map((u) => (
              <tr key={u.id} className="hover:bg-slate-800/30">
                <td className="px-4 py-3 font-medium text-white">{u.full_name}</td>
                <td className="px-4 py-3 font-mono text-xs text-slate-300">{u.email}</td>
                <td className="px-4 py-3"><Badge tone="cyan">{u.role}</Badge></td>
                <td className="px-4 py-3"><Badge tone={u.status === 'active' ? 'emerald' : 'red'}>{u.status}</Badge></td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
    </div>
  )
}
