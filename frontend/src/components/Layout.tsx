import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { NavLink, Outlet, useNavigate } from 'react-router-dom'
import {
  Activity,
  Bot,
  FileText,
  FlaskConical,
  Lock,
  LogOut,
  Menu,
  Network,
  Settings,
  Shield,
  ShieldAlert,
  Sliders,
  Users,
  X,
} from 'lucide-react'
import { api } from '../lib/api'
import { useAuth } from '../lib/auth'
import { Badge } from './ui'

const NAV_ITEMS = [
  { to: '/', label: 'Security Overview', icon: Shield, perm: 'dashboard.read' },
  { to: '/activity', label: 'Live Activity', icon: Activity, perm: 'requests.read' },
  { to: '/support-agent', label: 'Support Agent', icon: Bot, perm: 'requests.read' },
  { to: '/approvals', label: 'Approval Queue', icon: ShieldAlert, perm: 'requests.read' },
  { to: '/gateway', label: 'AI Gateway', icon: Network, perm: 'dashboard.read' },
  { to: '/privacy', label: 'Privacy Centre', icon: Lock, perm: 'requests.read' },
  { to: '/threats', label: 'Threat Intelligence', icon: ShieldAlert, perm: 'threats.investigate' },
  { to: '/evaluation', label: 'Evaluation Bench', icon: FlaskConical, perm: 'threats.investigate' },
  { to: '/agents', label: 'Agent Firewall', icon: Bot, perm: 'agents.read' },
  { to: '/policies', label: 'Policy Management', icon: Sliders, perm: 'policies.read' },
  { to: '/audit', label: 'Audit Logs', icon: FileText, perm: 'audit.read' },
  { to: '/users', label: 'Users & RBAC', icon: Users, perm: 'users.manage' },
  { to: '/settings', label: 'System Settings', icon: Settings, perm: 'dashboard.read' },
]

export function Layout() {
  const { user, logout, can } = useAuth()
  const navigate = useNavigate()
  const [mobileOpen, setMobileOpen] = useState(false)
  const providerStatus = useQuery({
    queryKey: ['providerStatus'],
    queryFn: api.providerStatus,
    enabled: can('dashboard.read'),
    staleTime: 30000,
  })

  const handleLogout = () => {
    logout()
    navigate('/login')
  }

  const visibleNav = NAV_ITEMS.filter((item) => can(item.perm))

  const sidebarContent = (
    <div className="flex h-full flex-col">
      <div className="flex items-center gap-3 border-b border-borderdim px-5 py-4">
        <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-cyan-500/40 bg-cyan-500/10 text-cyan-400 cyber-glow-cyan">
          <Shield className="h-5 w-5" />
        </div>
        <div>
          <p className="text-sm font-semibold tracking-wide text-white">PrivacyGuard AI</p>
          <p className="text-[11px] text-cyan-400/80">Enterprise Security Gateway</p>
        </div>
      </div>

      <nav className="flex-1 space-y-1 overflow-y-auto px-3 py-4">
        {visibleNav.map((item) => {
          const Icon = item.icon
          return (
            <NavLink
              key={item.to}
              to={item.to}
              end={item.to === '/'}
              onClick={() => setMobileOpen(false)}
              className={({ isActive }) =>
                `flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium transition ${
                  isActive
                    ? 'border border-cyan-500/30 bg-cyan-500/10 text-cyan-300'
                    : 'border border-transparent text-slate-400 hover:bg-slate-800/60 hover:text-slate-100'
                }`
              }
            >
              <Icon className="h-4 w-4 shrink-0" />
              <span>{item.label}</span>
            </NavLink>
          )
        })}
      </nav>

      <div className="border-t border-borderdim p-4">
        <div className="mb-3 rounded-lg border border-borderdim bg-obsidian/70 p-3">
          <p className="truncate text-xs font-medium text-white">{user?.full_name}</p>
          <p className="truncate text-[11px] text-slate-400">{user?.email}</p>
          <div className="mt-2 flex flex-wrap gap-1.5">
            <Badge tone="cyan">{user?.role}</Badge>
            <Badge tone="violet">{user?.tenant_slug}</Badge>
          </div>
        </div>
        <button
          onClick={handleLogout}
          className="flex w-full items-center justify-center gap-2 rounded-lg border border-slate-700/80 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-300 transition hover:border-red-500/40 hover:text-red-300"
        >
          <LogOut className="h-3.5 w-3.5" />
          Sign out
        </button>
      </div>
    </div>
  )

  return (
    <div className="flex min-h-screen bg-obsidian">
      {/* Desktop sidebar */}
      <aside className="hidden w-64 shrink-0 border-r border-borderdim bg-charcoal/95 lg:block">
        {sidebarContent}
      </aside>

      {/* Mobile drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div className="w-64 border-r border-borderdim bg-charcoal">{sidebarContent}</div>
          <button
            aria-label="Close menu"
            className="flex-1 bg-black/70"
            onClick={() => setMobileOpen(false)}
          />
        </div>
      )}

      {/* Main area */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex items-center justify-between border-b border-borderdim bg-charcoal/85 px-4 py-3 backdrop-blur-md lg:px-8">
          <div className="flex items-center gap-3">
            <button
              aria-label="Toggle menu"
              className="rounded-lg border border-borderdim p-1.5 text-slate-300 lg:hidden"
              onClick={() => setMobileOpen((v) => !v)}
            >
              {mobileOpen ? <X className="h-5 w-5" /> : <Menu className="h-5 w-5" />}
            </button>
            <div className="hidden items-center gap-2 sm:flex">
              <span className="h-2 w-2 rounded-full bg-emerald-400 shadow-[0_0_8px_#34d399]" />
              <span className="text-xs font-medium text-slate-300">Fail-Closed Gateway Active</span>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <Badge tone={providerStatus.data?.mode === 'real' ? 'emerald' : 'amber'}>
              {providerStatus.data?.mode === 'real' ? 'LIVE GROQ MODE' : 'SIMULATED LLM MODE'}
            </Badge>
            <Badge tone="slate">{user?.tenant_name}</Badge>
          </div>
        </header>

        <main className="mx-auto w-full max-w-7xl flex-1 p-4 lg:p-8">
          <Outlet />
        </main>
      </div>
    </div>
  )
}
