import type {
  AgentItem,
  AIRequestItem,
  ApprovalItem,
  AuditLogItem,
  EvaluateResponse,
  LoginResponse,
  ManagedUserItem,
  OverviewResponse,
  PolicyCreatePayload,
  PolicyEvaluationRow,
  PolicyItem,
  PolicySimulationResponse,
  PolicyStatus,
  PolicyUpdatePayload,
  PolicyVersion,
  PrivacyDetectionItem,
  ProviderItem,
  ProviderStatus,
  SecurityEvaluationResponse,
  SecurityInspectionResponse,
  SupportChatResponse,
  TenantSettings,
  ThreatItem,
  UserProfile,
} from '../types/api'

const TOKEN_KEY = 'privacyguard_token'

export function getToken(): string | null {
  return localStorage.getItem(TOKEN_KEY)
}

export function setToken(token: string | null): void {
  if (token) {
    localStorage.setItem(TOKEN_KEY, token)
  } else {
    localStorage.removeItem(TOKEN_KEY)
  }
}

export class ApiError extends Error {
  status: number
  constructor(message: string, status: number) {
    super(message)
    this.status = status
  }
}

async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  const token = getToken()
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...((options.headers as Record<string, string>) || {}),
  }
  if (token) {
    headers.Authorization = `Bearer ${token}`
  }
  const res = await fetch(path, { ...options, headers })
  if (!res.ok) {
    let detail = `Request failed (${res.status})`
    try {
      const data = await res.json()
      if (typeof data?.detail === 'string') detail = data.detail
    } catch {
      // ignore json parse errors
    }
    throw new ApiError(detail, res.status)
  }
  return res.json() as Promise<T>
}

export const api = {
  login: (email: string, password: string) =>
    request<LoginResponse>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, password }),
    }),
  logout: () =>
    request<{ ok: boolean; revoked: boolean }>('/api/auth/logout', {
      method: 'POST',
    }),
  me: () => request<{ user: UserProfile }>('/api/auth/me'),
  overview: () => request<OverviewResponse>('/api/overview'),
  requests: (decision?: string) =>
    request<{ items: AIRequestItem[] }>(
      `/api/requests${decision ? `?decision=${encodeURIComponent(decision)}` : ''}`
    ),
  evaluate: (raw_request: string, city = 'Amsterdam', simulate_failure?: string) =>
    request<EvaluateResponse>('/api/gateway/evaluate', {
      method: 'POST',
      body: JSON.stringify({ raw_request, city, simulate_failure: simulate_failure || null }),
    }),
  providers: () => request<{ items: ProviderItem[] }>('/api/gateway/providers'),
  providerStatus: () => request<ProviderStatus>('/api/gateway/provider-status'),
  createSupportSession: () =>
    request<{ id: string; provider: string; model: string; mode: string }>('/api/support-agent/sessions', {
      method: 'POST',
    }),
  supportChat: (sessionId: string, message: string, idempotencyKey?: string) =>
    request<SupportChatResponse>(`/api/support-agent/sessions/${sessionId}/chat`, {
      method: 'POST',
      headers: idempotencyKey ? { 'Idempotency-Key': idempotencyKey } : undefined,
      body: JSON.stringify({ message, ...(idempotencyKey ? { idempotency_key: idempotencyKey } : {}) }),
    }),
  securityInspect: (
    text: string,
    options?: { stage?: string; tool_name?: string; tool_risk?: string; approval_requested?: boolean }
  ) =>
    request<SecurityInspectionResponse>('/api/security/inspect', {
      method: 'POST',
      body: JSON.stringify({ text, ...options }),
    }),
  securityEvaluationRun: () =>
    request<SecurityEvaluationResponse>('/api/security/evaluation/run', {
      method: 'POST',
    }),
  supportOrders: () =>
    request<{
      items: Array<{
        id: string
        order_number: string
        customer_ref: string
        item_summary: string
        amount_usd: number
        status: string
        refund_eligible: boolean
        refund_status: string
      }>
    }>('/api/support-agent/orders'),
  toolCalls: () =>
    request<{
      items: Array<{
        id: string
        tool_name: string
        risk_level: string
        status: string
        decision_reason: string
        actor_email: string
        created_at: string
      }>
    }>('/api/support-agent/tool-calls'),
  approvals: () => request<{ items: ApprovalItem[] }>('/api/approvals'),
  decideApproval: (id: string, decision: 'approve' | 'reject', note = '') =>
    request<{
      ok: boolean
      id: string
      status: string
      executed: boolean
      execution_result: unknown
    }>(`/api/approvals/${id}/decision`, {
      method: 'POST',
      body: JSON.stringify({ decision, note }),
    }),
  detections: () => request<{ items: PrivacyDetectionItem[] }>('/api/privacy/detections'),
  threats: () => request<{ items: ThreatItem[] }>('/api/threats'),
  updateThreat: (id: string, status: ThreatItem['status']) =>
    request<{ ok: boolean }>(`/api/threats/${id}`, {
      method: 'PATCH',
      body: JSON.stringify({ status }),
    }),
  agents: () => request<{ items: AgentItem[] }>('/api/agents'),
  createAgent: (payload: {
    name: string
    identity: string
    owner_team: string
    risk_tier: string
    permitted_tools: string[]
    approval_required_tools: string[]
  }) =>
    request<{ id: string }>('/api/agents', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  policies: () => request<{ items: PolicyItem[] }>('/api/policies'),
  createPolicy: (payload: PolicyCreatePayload) =>
    request<{ id: string; name: string; status: PolicyStatus; version: number; item: PolicyItem }>('/api/policies', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updatePolicy: (id: string, payload: PolicyUpdatePayload) =>
    request<{ ok: boolean; id: string; version: number; item: PolicyItem }>(`/api/policies/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  updatePolicyStatus: (id: string, status: PolicyStatus, expectedVersion?: number) =>
    request<{ ok: boolean; id: string; status: PolicyStatus; version: number; item: PolicyItem }>(
      `/api/policies/${id}/status`,
      {
        method: 'PATCH',
        body: JSON.stringify({ status, ...(expectedVersion !== undefined ? { expected_version: expectedVersion } : {}) }),
      }
    ),
  archivePolicy: (id: string) =>
    request<{ ok: boolean; id: string; status: PolicyStatus }>(`/api/policies/${id}`, {
      method: 'DELETE',
    }),
  policyVersions: (id: string) =>
    request<{ items: PolicyVersion[] }>(`/api/policies/${id}/versions`),
  simulatePolicy: (payload: {
    stage: string
    categories: string[]
    classification?: string
    risk_level?: string
    risk_score?: number
    tool_name?: string | null
    tool_risk?: string | null
    source_app?: string | null
    approval_requested?: boolean
  }) =>
    request<PolicySimulationResponse>('/api/policies/simulate', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  policyDecisions: (params?: { limit?: number; stage?: string }) => {
    const query = new URLSearchParams()
    if (params?.limit) query.set('limit', String(params.limit))
    if (params?.stage) query.set('stage', params.stage)
    const suffix = query.toString() ? `?${query.toString()}` : ''
    return request<{ items: PolicyEvaluationRow[] }>(`/api/policy-decisions${suffix}`)
  },
  auditLogs: () => request<{ items: AuditLogItem[] }>('/api/audit-logs'),
  users: () => request<{ items: ManagedUserItem[] }>('/api/users'),
  createUser: (payload: {
    email: string
    full_name: string
    password: string
    role: string
  }) =>
    request<{ id: string }>('/api/users', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  settings: () => request<{ settings: TenantSettings }>('/api/settings'),
  updateSettings: (payload: {
    retention_days: number
    fail_closed_enabled: boolean
    rate_limit_rpm: number
    data_residency: string
  }) =>
    request<{ ok: boolean }>('/api/settings', {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),
}
