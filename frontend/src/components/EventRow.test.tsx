import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import type { EventItem } from '../lib/types'
import { EventRow } from './EventRow'

const hostile: EventItem = {
  id: '1',
  ts: '2026-12-17T12:00:00Z',
  source: 'nginx',
  host: 'web-01',
  category: 'web',
  action: 'http_request',
  outcome: 'failure',
  src_ip: '203.0.113.7',
  user: null,
  message: 'GET /?q=<img src=x onerror=alert(1)> 404',
  fields: { 'http.user_agent': '<script>alert(1)</script>', 'http.status': 404 },
}

describe('EventRow', () => {
  it('renders hostile log content as plain text', async () => {
    const { container } = render(
      <ul>
        <EventRow event={hostile} />
      </ul>,
    )
    expect(screen.getByText(/onerror=alert/)).toBeInTheDocument()
    expect(container.querySelector('img')).toBeNull()

    await userEvent.click(screen.getByRole('button'))
    expect(screen.getByText('<script>alert(1)</script>')).toBeInTheDocument()
    expect(container.querySelector('script')).toBeNull()
    expect(screen.getByText('203.0.113.7')).toBeInTheDocument()
    expect(screen.queryByText('user')).toBeNull()
  })
})
