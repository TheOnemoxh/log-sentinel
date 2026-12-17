import { afterEach, describe, expect, it, vi } from 'vitest'
import { api, ApiError, messageFrom, query, session, setUnauthorizedHandler } from './api'

afterEach(() => {
  vi.restoreAllMocks()
  sessionStorage.clear()
})

describe('messageFrom', () => {
  it('reads FastAPI error shapes', () => {
    expect(messageFrom({ detail: 'Invalid credentials' }, 401)).toBe('Invalid credentials')
    expect(messageFrom({ detail: [{ loc: ['body', 'email'], msg: 'bad email' }] }, 422)).toBe('email: bad email')
    expect(messageFrom(null, 500)).toBe('Request failed (500)')
  })
})

describe('query', () => {
  it('skips empty values and repeats arrays', () => {
    expect(query({ q: 'action:ssh_login', limit: 50, empty: '', none: null, status: ['new', 'investigating'] })).toBe(
      '?q=action%3Assh_login&limit=50&status=new&status=investigating',
    )
    expect(query({})).toBe('')
  })
})

describe('api', () => {
  it('sends the bearer token and parses JSON', async () => {
    session.save({ access_token: 'tok', user: { id: '1', email: 'a@b.c', name: 'A', role: 'analyst' } })
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response(JSON.stringify({ ok: true }), { status: 200 }))
    await expect(api('/stats/overview')).resolves.toEqual({ ok: true })
    const [url, init] = fetchMock.mock.calls[0]
    expect(url).toBe('/api/v1/stats/overview')
    expect(new Headers(init?.headers).get('Authorization')).toBe('Bearer tok')
  })

  it('calls the unauthorized handler on 401 outside auth routes', async () => {
    const handler = vi.fn()
    setUnauthorizedHandler(handler)
    vi.spyOn(globalThis, 'fetch').mockImplementation(async () => new Response(JSON.stringify({ detail: 'Expired' }), { status: 401 }))
    await expect(api('/alerts')).rejects.toBeInstanceOf(ApiError)
    expect(handler).toHaveBeenCalledTimes(1)
    await expect(api('/auth/login', { method: 'POST', body: '{}' })).rejects.toThrow('Expired')
    expect(handler).toHaveBeenCalledTimes(1)
  })
})
