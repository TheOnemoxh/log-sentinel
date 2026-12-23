export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'informational'
export type AlertStatus = 'new' | 'investigating' | 'closed_true_positive' | 'closed_false_positive'
export type Role = 'admin' | 'analyst' | 'viewer'

export interface User {
  id: string
  email: string
  name: string
  role: Role
}

export interface TokenOut {
  access_token: string
  user: User
}

export interface EventItem {
  id: string
  ts: string
  source: string
  host: string | null
  category: string
  action: string
  outcome: string
  src_ip: string | null
  user: string | null
  message: string
  fields: Record<string, unknown>
}

export interface EventPage {
  items: EventItem[]
  total: number
  histogram: { t: string; count: number }[]
}

export interface Alert {
  id: string
  rule_id: string
  title: string
  description: string
  severity: Severity
  status: AlertStatus
  detector: 'rule' | 'ml'
  entity: string
  group_key: Record<string, string>
  mitre: string[]
  count: number
  first_seen: string
  last_seen: string
  assignee_id: string | null
  created_at: string
  updated_at: string
}

export interface Comment {
  id: string
  body: string
  created_at: string
  author: User
}

export interface FeatureDriver {
  feature: string
  label: string
  z_score: number
  direction: 'above' | 'below'
}

export interface AlertDetail extends Alert {
  explanation: {
    tactics?: string[]
    aggregation?: string
    value?: number
    threshold?: string
    timeframe_seconds?: number
    sequence?: Record<string, number>
    timespan_seconds?: number
    anomaly_score?: number
    out_of_range?: string[]
    top_features?: FeatureDriver[]
    features?: Record<string, number>
    model_version?: string
  }
  events: EventItem[]
  comments: Comment[]
}

export interface AlertPage {
  items: Alert[]
  total: number
}

export interface Rule {
  id: string
  title: string
  description: string
  level: Severity
  status: string
  tags: string[]
  mitre: string[]
  tactics: string[]
  logsource: Record<string, string>
  kind: 'event' | 'correlation'
  generate: boolean
  source: string
  enabled: boolean
  hits: number
  last_hit: string | null
}

export interface RuleTestResult {
  rule_id: string
  events_scanned: number
  matches: { entity: string; ts: string; count: number; event: EventItem }[]
}

export interface AgentInfo {
  id: string
  name: string
  key_prefix: string | null // admins only
  is_active: boolean
  events_received: number
  last_seen: string | null
  created_at: string
}

export interface Stats {
  generated_at: string
  events_last_hour: number
  events_per_minute: { t: string; count: number }[]
  open_alerts: Partial<Record<Severity, number>>
  top_sources: { src_ip: string; alerts: number; hits: number }[]
  techniques: { technique: string; alerts: number }[]
  alerts_by_rule: { rule_id: string; title: string; alerts: number }[]
  queue_lag: number
}

export interface LiveAlert {
  id: string
  rule_id: string
  title: string
  severity: Severity
  status: AlertStatus
  entity: string
  count: number
  created: boolean
}
