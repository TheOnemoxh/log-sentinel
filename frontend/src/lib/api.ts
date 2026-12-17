import type { TokenOut } from './types'

// Same origin by default: nginx (or the Vite dev server) proxies /api to the backend.
export const API_URL = (import.meta.env.VITE_API_URL as string | undefined) ?? ''
const TOKEN = 'sentinel.token'

export class ApiError extends Error {
  readonly status: number

  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

// sessionStorage: the session ends with the tab, which suits a shared SOC workstation.
export const session = {
  get token() {
    return sessionStorage.getItem(TOKEN)
  },
  save(out: TokenOut) {
    sessionStorage.setItem(TOKEN, out.access_token)
  },
  clear() {
    sessionStorage.removeItem(TOKEN)
  },
}

export function messageFrom(body: unknown, status: number): string {
  if (body && typeof body === 'object' && 'detail' in body) {
    const detail = (body as { detail: unknown }).detail
    if (typeof detail === 'string') return detail
    if (Array.isArray(detail) && detail[0]?.msg) {
      const field = detail[0].loc?.slice(-1)[0]
      return field ? `${field}: ${detail[0].msg}` : String(detail[0].msg)
    }
  }
  return `Request failed (${status})`
}

let onUnauthorized: () => void = () => {}
export function setUnauthorizedHandler(fn: () => void) {
  onUnauthorized = fn
}

export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers)
  if (init.body && !headers.has('Content-Type')) headers.set('Content-Type', 'application/json')
  if (session.token) headers.set('Authorization', `Bearer ${session.token}`)
  const res = await fetch(`${API_URL}/api/v1${path}`, { ...init, headers })
  if (res.status === 204) return undefined as T
  const body: unknown = await res.json().catch(() => null)
  if (!res.ok) {
    if (res.status === 401 && !path.startsWith('/auth/')) onUnauthorized()
    throw new ApiError(res.status, messageFrom(body, res.status))
  }
  return body as T
}

export function query(params: Record<string, string | number | string[] | undefined | null>) {
  const q = new URLSearchParams()
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === null || v === '') continue
    if (Array.isArray(v)) v.forEach((x) => q.append(k, x))
    else q.set(k, String(v))
  }
  const s = q.toString()
  return s ? `?${s}` : ''
}
