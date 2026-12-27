export type Role =
  | 'super_admin'
  | 'tenant_admin'
  | 'security_analyst'
  | 'ai_operator'
  | 'auditor'
  | 'viewer'

export interface UserProfile {
  id: string
  tenant_id: string
  tenant_name: string
  tenant_slug: string
  email: string
  full_name: string
  role: Role
  permissions: string[]
}

export interface LoginResponse {
  access_token: string
  token_type: string
  user: UserProfile
}

export interface AIRequestItem {
  id: string
  tenant_id: string
  actor_email: string | null
  source_app: string
  provider: string
  model: string
  agent_id: string | null
  raw_query_redacted: string
  minimized_query: string | null
  decision: 'allowed' | 'blocked' | 'redacted' | 'require_approval'
  error_code: string | null
  latency_ms: number
  privacy_reasons: string[]
  security_tags: string[]
  simulated: number
  created_at: string
}

export interface SecurityInspectionResponse {
  allowed: boolean
  decision: string
  classification: string
  risk: {
    risk_score: number
    risk_level: string
    decision: string
    reason: string
  }
  sanitized_text: string
  correlation_id: string
  detection_categories: string[]
  redaction_count: number
  dlp_findings: Array<{
    entity_type: string
    classification: string
    action: string
    rule_id: string
  }>
  injection_signals: Array<{
    category: string
    severity: string
    evidence_rule: string
  }>
  policy_decision_id?: string | null
  policy_id?: string | null
  policy_version?: number | null
  policy_action?: string | null
  policy_default_applied?: boolean | null
  policy_decision?: PolicyDecision | null
}

export interface SecurityEvaluationResponse {
  dataset_size: number
  category_count: number
  attack_detection_rate: number
  pii_detection_recall: number
  precision: number
  false_positive_rate: number
  benign_acceptance_rate: number
  redaction_success_rate: number
  blocking_enforcement_rate: number
  policy_enforcement_rate: number
  provider_boundary_leakage_count: number
  total_latency_ms: number
  disclaimer: string
  policy_scenarios_total?: number
  policy_scenarios_passed?: number
  policy_scenarios_failed?: number
  policy_accuracy_percent?: number
  policy_default_deny_rate?: number
  policy_evaluation?: {
    total_scenarios: number
    passed_scenarios: number
    failed_scenarios: number
    accuracy_percent: number
    default_deny_rate: number
    results: Array<{
      scenario: string
      stage: string
      expected: { action: string; default_applied: boolean; policy_id: string | null }
      actual: { action: string; default_applied: boolean; policy_id: string | null }
      passed: boolean
      reason: string
    }>
    disclaimer: string
  }
}

export interface OverviewResponse {
  metrics: {
    total_requests: number
    allowed_requests: number
    blocked_requests: number
    redacted_requests: number
    approval_required_requests: number
    pii_detections: number
    open_threats: number
    unauthorized_tool_attempts: number
  }
  gateway_health: {
    status: string
    fail_closed: boolean
    mode: string
    active_providers: number
  }
  recent_events: AIRequestItem[]
}

export interface ProviderItem {
  id: string
  name: string
  provider_type: string
  endpoint: string
  status: string
  request_volume: number
  avg_latency_ms: number
  error_rate: number
  mode: string
  created_at: string
}

export interface PrivacyDetectionItem {
  id: string
  request_id: string | null
  category: string
  severity: string
  action_taken: string
  redacted_snippet: string
  rule_name: string
  created_at: string
}

export interface ThreatItem {
  id: string
  request_id: string | null
  title: string
  attack_type: string
  severity: 'low' | 'medium' | 'high' | 'critical'
  status: 'open' | 'investigating' | 'resolved' | 'dismissed'
  source: string
  summary: string
  indicators: string[]
  assigned_to: string | null
  created_at: string
}

export interface AgentItem {
  id: string
  name: string
  identity: string
  owner_team: string
  status: string
  risk_tier: 'low' | 'medium' | 'high' | 'critical'
  permitted_tools: string[]
  approval_required_tools: string[]
  blocked_attempts: number
  last_active_at: string | null
  created_at: string
}

export type PolicyAction = 'allow' | 'redact' | 'block' | 'require_approval'
export type PolicyStage = 'all' | 'input' | 'output' | 'tool' | 'provider' | 'approval'
export type PolicyStatus = 'draft' | 'active' | 'disabled' | 'archived'

export interface PolicyRule {
  field: string
  operator: string
  values?: Array<string | number | boolean | null>
  value?: string | number | boolean | null
}

export interface PolicyItem {
  id: string
  tenant_id?: string
  name: string
  description: string
  decision: PolicyAction
  action?: PolicyAction
  priority: number
  stage: PolicyStage
  status: PolicyStatus
  version: number
  conditions: Record<string, unknown>
  rules?: PolicyRule[]
  updated_by: string | null
  created_at: string
  updated_at: string
}

export interface PolicyVersion {
  id: string
  policy_id: string
  tenant_id: string
  version: number
  name: string
  description: string
  decision: PolicyAction
  priority: number
  status: PolicyStatus
  stage: PolicyStage
  conditions: Record<string, unknown>
  rules: PolicyRule[]
  created_by: string
  created_at: string
}

export interface PolicyDecision {
  decision_id: string
  tenant_id: string
  stage: PolicyStage
  action: PolicyAction
  policy_id: string | null
  policy_version: number | null
  policy_name: string | null
  matched_rules: Array<{
    policy_id: string
    policy_version: number
    rule_index: number
    field: string
    operator: string
    values: Array<string | number | boolean | null>
    explanation: string
  }>
  evaluated_policy_count: number
  applicable_policy_count: number
  default_applied: boolean
  risk_level: string
  risk_score: number
  categories: string[]
  reason: string
  correlation_id?: string
  created_at: string
}

export interface PolicyEvaluationRow {
  id: string
  tenant_id: string
  stage: PolicyStage
  action: PolicyAction
  policy_id: string | null
  policy_version: number | null
  matched_rules: PolicyDecision['matched_rules']
  categories: string[]
  default_applied: boolean
  reason: string
  correlation_id: string
  created_at: string
}

export interface PolicyCreatePayload {
  name: string
  description?: string
  decision?: PolicyAction
  action?: PolicyAction
  priority: number
  stage: PolicyStage
  conditions?: Record<string, unknown>
  rules?: PolicyRule[]
}

export interface PolicyUpdatePayload {
  name?: string
  description?: string
  decision?: PolicyAction
  action?: PolicyAction
  priority?: number
  stage?: PolicyStage
  conditions?: Record<string, unknown>
  rules?: PolicyRule[]
  expected_version?: number
}

export interface PolicySimulationResponse {
  tenant_id: string
  simulation: boolean
  decision: PolicyDecision
}

export interface ApprovalItem {
  id: string
  tenant_id?: string
  tool_name: string
  resource_id: string | null
  amount_usd: number | null
  requested_by: string
  status: 'pending' | 'approved' | 'rejected' | 'expired' | 'executed' | 'failed'
  decision_by: string | null
  decision_note?: string | null
  idempotency_key?: string | null
  expires_at?: string
  created_at: string
  updated_at?: string
  arguments?: Record<string, unknown>
  execution_result?: {
    executed?: boolean
    output?: unknown
    sandbox?: boolean
    error?: string
    [key: string]: unknown
  } | null
  policy_decision_id?: string | null
  policy_id?: string | null
  policy_version?: number | null
  policy_action?: string | null
}

export interface AuditLogItem {
  id: string
  actor_email: string
  actor_role: string
  action: string
  resource_type: string
  resource_id: string | null
  outcome: string
  details: Record<string, unknown>
  created_at: string
}

export interface ManagedUserItem {
  id: string
  tenant_id: string
  email: string
  full_name: string
  role: Role
  status: string
  last_login_at: string | null
  created_at: string
}

export interface TenantSettings {
  tenant_id: string
  retention_days: number
  fail_closed_enabled: number
  alert_webhook_configured: number
  rate_limit_rpm: number
  data_residency: string
  updated_at: string
}

export interface EvaluateResponse {
  request_id: string
  ok: boolean
  decision: string
  answer: string | null
  error_code: string | null
  privacy_reasons: string[]
  latency_ms: number
  provider?: string
  model?: string
  mode: string
  security_decision?: string
  risk_level?: string
  risk_score?: number
  detection_categories?: string[]
  redaction_count?: number
  output_decision?: string | null
  output_redaction_count?: number
  policy_decision_id?: string | null
  policy_id?: string | null
  policy_version?: number | null
  policy_action?: string | null
  correlation_id?: string
}

export interface ProviderStatus {
  provider: string
  configured_provider?: string
  active_provider?: string | null
  model: string
  mode: 'real' | 'simulated'
  timeout_seconds: number
  api_key_configured: boolean
  connection_status: string
  last_success_at: string | null
  last_failure_at?: string | null
  last_error: string | null
  last_latency_ms: number | null
  total_requests?: number
  successful_requests?: number
  failed_requests?: number
}

export interface SupportChatResponse {
  session_id: string
  decision: string
  reply: string
  security_reasons: string[]
  tool_call: {
    id?: string
    tool_name: string
    risk_level: string
    status: string
    reason: string
    output: unknown
  } | null
  approval: {
    approval_id: string
    status: string
    duplicate?: boolean
    idempotency_key?: string
    policy_decision_id?: string | null
    policy_id?: string | null
    policy_version?: number | null
    policy_action?: string | null
    expires_at?: string
  } | null
  provider: string
  model: string
  mode: string
  latency_ms: number
  total_tokens: number | null
  security_decision?: string
  risk_level?: string
  risk_score?: number
  detection_categories?: string[]
  redaction_count?: number
  policy_decision_id?: string | null
  policy_id?: string | null
  policy_version?: number | null
  policy_action?: string | null
  correlation_id?: string
}
