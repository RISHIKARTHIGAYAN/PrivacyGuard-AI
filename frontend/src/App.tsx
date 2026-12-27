import { lazy, Suspense } from 'react'
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { AuthProvider, useAuth } from './lib/auth'
import { Layout } from './components/Layout'
import { LoadingState } from './components/ui'

const LoginPage = lazy(() => import('./pages/LoginPage').then((m) => ({ default: m.LoginPage })))
const OverviewPage = lazy(() => import('./pages/OverviewPage').then((m) => ({ default: m.OverviewPage })))
const ActivityPage = lazy(() => import('./pages/ActivityPage').then((m) => ({ default: m.ActivityPage })))
const SupportAgentPage = lazy(() => import('./pages/SupportAgentPage').then((m) => ({ default: m.SupportAgentPage })))
const ApprovalsPage = lazy(() => import('./pages/ApprovalsPage').then((m) => ({ default: m.ApprovalsPage })))
const GatewayPage = lazy(() => import('./pages/GatewayPage').then((m) => ({ default: m.GatewayPage })))
const PrivacyPage = lazy(() => import('./pages/PrivacyPage').then((m) => ({ default: m.PrivacyPage })))
const ThreatsPage = lazy(() => import('./pages/ThreatsPage').then((m) => ({ default: m.ThreatsPage })))
const EvaluationBenchPage = lazy(() => import('./pages/EvaluationBenchPage').then((m) => ({ default: m.EvaluationBenchPage })))
const AgentsPage = lazy(() => import('./pages/AgentsPage').then((m) => ({ default: m.AgentsPage })))
const PoliciesPage = lazy(() => import('./pages/PoliciesPage').then((m) => ({ default: m.PoliciesPage })))
const AuditPage = lazy(() => import('./pages/AuditPage').then((m) => ({ default: m.AuditPage })))
const UsersPage = lazy(() => import('./pages/UsersPage').then((m) => ({ default: m.UsersPage })))
const SettingsPage = lazy(() => import('./pages/SettingsPage').then((m) => ({ default: m.SettingsPage })))

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: 1,
      refetchOnWindowFocus: false,
    },
  },
})

function ProtectedRoutes() {
  const { user, loading } = useAuth()
  if (loading) return <LoadingState label="Initializing PrivacyGuard AI..." />
  if (!user) return <Navigate to="/login" replace />
  return <Layout />
}

export function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <AuthProvider>
        <BrowserRouter>
          <Suspense fallback={<LoadingState label="Loading module..." />}>
            <Routes>
              <Route path="/login" element={<LoginPage />} />
              <Route element={<ProtectedRoutes />}>
                <Route path="/" element={<OverviewPage />} />
                <Route path="/activity" element={<ActivityPage />} />
                <Route path="/support-agent" element={<SupportAgentPage />} />
                <Route path="/approvals" element={<ApprovalsPage />} />
                <Route path="/gateway" element={<GatewayPage />} />
                <Route path="/privacy" element={<PrivacyPage />} />
                <Route path="/threats" element={<ThreatsPage />} />
                <Route path="/evaluation" element={<EvaluationBenchPage />} />
                <Route path="/agents" element={<AgentsPage />} />
                <Route path="/policies" element={<PoliciesPage />} />
                <Route path="/audit" element={<AuditPage />} />
                <Route path="/users" element={<UsersPage />} />
                <Route path="/settings" element={<SettingsPage />} />
              </Route>
              <Route path="*" element={<Navigate to="/" replace />} />
            </Routes>
          </Suspense>
        </BrowserRouter>
      </AuthProvider>
    </QueryClientProvider>
  )
}

export default App
