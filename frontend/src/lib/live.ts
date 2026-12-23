import { useQueryClient } from '@tanstack/react-query'
import { useEffect, useRef, useState } from 'react'
import { API_URL, session } from './api'
import type { LiveAlert } from './types'

export type LiveStatus = 'connecting' | 'live' | 'offline'

function socketUrl(): string {
  const base = API_URL || window.location.origin
  return `${base.replace(/^http/, 'ws')}/api/v1/ws/alerts`
}

/** Streams alert changes, refreshes cached queries and reports new alerts to `onNew`. */
export function useLiveAlerts(onNew: (a: LiveAlert) => void): LiveStatus {
  const qc = useQueryClient()
  const [status, setStatus] = useState<LiveStatus>('connecting')
  const handler = useRef(onNew)
  handler.current = onNew

  useEffect(() => {
    let ws: WebSocket | null = null
    let retry = 1000
    let timer: ReturnType<typeof setTimeout> | undefined
    let stopped = false
    let refresh: ReturnType<typeof setTimeout> | undefined

    const connect = () => {
      const token = session.token
      if (!token || stopped) return
      setStatus('connecting')
      ws = new WebSocket(socketUrl())
      ws.onopen = () => ws?.send(token) // first message authenticates; tokens never go in URLs
      ws.onmessage = (msg) => {
        const data = JSON.parse(String(msg.data)) as LiveAlert | { type: 'ready' | 'ping' }
        if ('type' in data) {
          setStatus('live')
          retry = 1000
          return
        }
        if (data.created) handler.current(data)
        clearTimeout(refresh) // coalesce bursts into one refetch
        refresh = setTimeout(() => {
          void qc.invalidateQueries({ queryKey: ['alerts'] })
          void qc.invalidateQueries({ queryKey: ['stats'] })
        }, 400)
      }
      ws.onclose = () => {
        setStatus('offline')
        if (!stopped) timer = setTimeout(connect, (retry = Math.min(retry * 2, 30000)))
      }
    }
    connect()
    return () => {
      stopped = true
      clearTimeout(timer)
      clearTimeout(refresh)
      ws?.close()
    }
  }, [qc])

  return status
}
