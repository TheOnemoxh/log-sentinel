import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, query } from './api'
import type { AgentInfo, AlertDetail, AlertPage, AlertStatus, EventPage, Rule, RuleTestResult, Stats, User } from './types'

export const useStats = () =>
  useQuery({ queryKey: ['stats'], queryFn: () => api<Stats>('/stats'), refetchInterval: 15_000 })

export interface AlertFilters {
  status?: string[]
  severity?: string[]
  entity?: string
  offset?: number
}

export const useAlerts = (f: AlertFilters) =>
  useQuery({
    queryKey: ['alerts', f],
    queryFn: () => api<AlertPage>(`/alerts${query({ status: f.status, severity: f.severity, entity: f.entity, offset: f.offset, limit: 50 })}`),
    placeholderData: (prev) => prev,
  })

export const useAlert = (id: string) =>
  useQuery({ queryKey: ['alerts', 'detail', id], queryFn: () => api<AlertDetail>(`/alerts/${id}`) })

export function useUpdateAlert(id: string) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (body: { status?: AlertStatus; assignee_id?: string; unassign?: boolean }) =>
      api<AlertDetail>(`/alerts/${id}`, { method: 'PATCH', body: JSON.stringify(body) }),
    onSuccess: (data) => {
      qc.setQueryData(['alerts', 'detail', id], data)
      void qc.invalidateQueries({ queryKey: ['alerts'] })
    },
  })
}

export function useComment(id: string) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (body: string) => api(`/alerts/${id}/comments`, { method: 'POST', body: JSON.stringify({ body }) }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['alerts', 'detail', id] }),
  })
}

// Only analysts and admins may list users (assignees); viewers would get a 403.
export const useUsers = (enabled = true) =>
  useQuery({ queryKey: ['users'], queryFn: () => api<User[]>('/users'), enabled })

export const useEvents = (q: string, minutes: number, offset: number) =>
  useQuery({
    queryKey: ['events', q, minutes, offset],
    queryFn: () => {
      const end = new Date()
      const start = new Date(end.getTime() - minutes * 60_000)
      return api<EventPage>(`/events${query({ q, start: start.toISOString(), end: end.toISOString(), limit: 100, offset })}`)
    },
    placeholderData: (prev) => prev,
    retry: false,
  })

export const useRules = () => useQuery({ queryKey: ['rules'], queryFn: () => api<Rule[]>('/rules') })

export function useToggleRule() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ id, enabled }: { id: string; enabled: boolean }) =>
      api<Rule>(`/rules/${id}`, { method: 'PATCH', body: JSON.stringify({ enabled }) }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['rules'] }),
  })
}

export const useTestRule = () =>
  useMutation({
    mutationFn: (body: { source: string; minutes: number }) =>
      api<RuleTestResult>('/rules/test', { method: 'POST', body: JSON.stringify(body) }),
  })

export const useAgents = () =>
  useQuery({ queryKey: ['agents'], queryFn: () => api<AgentInfo[]>('/agents'), refetchInterval: 10_000 })

export function useCreateAgent() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (name: string) => api<AgentInfo & { api_key: string }>('/agents', { method: 'POST', body: JSON.stringify({ name }) }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['agents'] }),
  })
}

export function useRevokeAgent() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (id: string) => api(`/agents/${id}`, { method: 'DELETE' }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['agents'] }),
  })
}
