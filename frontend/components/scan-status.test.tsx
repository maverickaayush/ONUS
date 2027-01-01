import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, render, screen } from '@testing-library/react'
import { ScanStatus } from './scan-status'
import { getScanModules, getScanStatus } from '@/lib/api'

vi.mock('next/link', () => ({
  default: ({
    href,
    children,
  }: {
    href: string
    children: React.ReactNode
  }) => <a href={href}>{children}</a>,
}))

vi.mock('next/navigation', () => ({
  useRouter: () => ({
    push: vi.fn(),
    refresh: vi.fn(),
  }),
}))

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>()

  return {
    ...actual,
    getScanModules: vi.fn(),
    getScanStatus: vi.fn(),
    postScanDecision: vi.fn(),
  }
})

const failedScan = {
  job_id: 'test-job-123',
  domain: 'example.com',
  status: 'failed' as const,
  progress: 40,
  started_at: null,
  modules: {},
}

const pausedScan = {
  job_id: 'test-job-123',
  domain: 'example.com',
  status: 'awaiting_user_decision' as const,
  progress: 40,
  started_at: null,
  modules: {
    url: 'failed' as const,
  },
  module_errors: {
    url: 'URL scan could not complete',
  },
  can_retry: true,
}

beforeEach(() => {
  vi.mocked(getScanModules).mockResolvedValue([])
})

afterEach(() => {
  cleanup()
  vi.clearAllMocks()
})

describe('ScanStatus', () => {
  it('shows accessible failure status and the new scan action', async () => {
    vi.mocked(getScanStatus).mockResolvedValue(failedScan)

    render(<ScanStatus jobId="test-job-123" />)

    expect(
      await screen.findByText('The scan failed and cannot continue.'),
    ).toBeTruthy()

    expect(screen.getByRole('link', { name: 'Start a new scan' }).getAttribute('href')).toBe('/scan/new')
  })

  it('shows the paused decision dialog and its available actions', async () => {
    vi.mocked(getScanStatus).mockResolvedValue(pausedScan)

    render(<ScanStatus jobId="test-job-123" />)

    expect(
      await screen.findByRole('dialog', {
        name: 'Module failure decision',
      }),
    ).toBeTruthy()

    expect(
      screen.getByRole('heading', {
        name: 'Some modules did not complete',
      }),
    ).toBeTruthy()

    expect(
      screen.getByRole('button', { name: 'Retry Failed Modules' }),
    ).toBeTruthy()

    expect(
      screen.getByRole('button', { name: 'Continue Without Them' }),
    ).toBeTruthy()

    expect(
      screen.getByRole('button', { name: 'Cancel Scan' }),
    ).toBeTruthy()
  })
})
