// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import type { ReactNode } from 'react'
import {
  ReportDashboard,
  compareCvssScores,
  mapFinding,
  normalizeCvssScore,
} from './report-dashboard'
import * as api from '../lib/api'

vi.mock('recharts', () => ({
  ResponsiveContainer: ({ children }: { children: ReactNode }) => <div>{children}</div>,
  BarChart: ({ children }: { children: ReactNode }) => <div>{children}</div>,
  Bar: () => null,
  Cell: () => null,
  Tooltip: () => null,
  XAxis: () => null,
  YAxis: () => null,
}))

vi.mock('../lib/analytics', () => ({
  trackEvent: vi.fn(),
}))

afterEach(() => {
  cleanup()
  vi.restoreAllMocks()
})

describe('CVSS score normalization and sorting', () => {
  it('distinguishes genuine 0.0 from missing or null legacy CVSS values', () => {
    expect(normalizeCvssScore(7.5)).toBe(7.5)
    expect(normalizeCvssScore(0)).toBe(0)
    expect(normalizeCvssScore(null)).toBeNull()
    expect(normalizeCvssScore(undefined)).toBeNull()
    expect(normalizeCvssScore(Number.NaN)).toBeNull()

    const legacyFinding = mapFinding(
      {
        title: 'Legacy finding without cvss_score',
        severity: 'Medium',
        evidence: 'header missing',
        module: 'headers',
        priority: 2,
      },
      0,
    )
    expect(legacyFinding.cvss).toBeNull()
    expect(legacyFinding.severity).toBe('Medium')
    expect(legacyFinding.priority).toBe(2)

    const zeroFinding = mapFinding(
      {
        title: 'Genuine zero finding',
        severity: 'Informational',
        cvss_score: 0,
        evidence: 'info banner',
        module: 'headers',
        priority: 4,
      },
      1,
    )
    expect(zeroFinding.cvss).toBe(0)
  })

  it('always places unscored findings after scored ones in both sort directions', () => {
    const scores: Array<number | null> = [null, 0, 8.1, null, 4.2]

    const asc = [...scores].sort((a, b) => compareCvssScores(a, b, 1))
    expect(asc).toEqual([0, 4.2, 8.1, null, null])

    const desc = [...scores].sort((a, b) => compareCvssScores(a, b, -1))
    expect(desc).toEqual([8.1, 4.2, 0, null, null])
  })
})

describe('ReportDashboard CVSS display and sorting', () => {
  it('renders positive, zero, and unscored values and keeps unscored rows last on CVSS sort', async () => {
    vi.spyOn(api, 'getScanStatus').mockResolvedValue({
      job_id: 'scan-1',
      domain: 'example.com',
      status: 'complete',
      progress: 100,
      started_at: '2027-01-01T00:00:00Z',
      modules: {},
    })
    vi.spyOn(api, 'getFindings').mockResolvedValue({
      executive_summary: 'Summary',
      risk_score: 42,
      total_critical: 0,
      total_high: 1,
      total_medium: 1,
      total_low: 0,
      total_informational: 1,
      findings: [
        {
          title: 'Legacy unscored observation',
          severity: 'Medium',
          evidence: 'e1',
          module: 'ssl_tls',
          priority: 1,
        },
        {
          title: 'Genuine zero score finding',
          severity: 'Informational',
          cvss_score: 0,
          evidence: 'e2',
          module: 'headers',
          priority: 2,
        },
        {
          title: 'Positive score finding',
          severity: 'High',
          cvss_score: 8.2,
          evidence: 'e3',
          module: 'nuclei',
          priority: 3,
        },
      ],
    })

    render(<ReportDashboard jobId="scan-1" />)

    await waitFor(() => {
      expect(screen.getByText('Legacy unscored observation')).toBeTruthy()
    })

    const getRowOrder = () => {
      const tbody = document.querySelector('tbody')!
      return Array.from(tbody.querySelectorAll('tr')).map((row) => row.textContent || '')
    }

    // Initial priority order preserves 1, 2, 3 and displays distinct CVSS labels
    const initialRows = getRowOrder()
    expect(initialRows[0]).toContain('Legacy unscored observation')
    expect(initialRows[0]).toContain('Unscored')
    expect(initialRows[0]).not.toContain('0.0')
    expect(initialRows[1]).toContain('Genuine zero score finding')
    expect(initialRows[1]).toContain('0.0')
    expect(initialRows[2]).toContain('Positive score finding')
    expect(initialRows[2]).toContain('8.2')

    const cvssHeaderBtn = screen.getByRole('button', { name: /CVSS/i })

    // First click sorts CVSS descending; Unscored stays last
    fireEvent.click(cvssHeaderBtn)
    const descRows = getRowOrder()
    expect(descRows[0]).toContain('Positive score finding')
    expect(descRows[1]).toContain('Genuine zero score finding')
    expect(descRows[2]).toContain('Legacy unscored observation')

    // Second click sorts CVSS ascending; Unscored still stays last
    fireEvent.click(cvssHeaderBtn)
    const ascRows = getRowOrder()
    expect(ascRows[0]).toContain('Genuine zero score finding')
    expect(ascRows[1]).toContain('Positive score finding')
    expect(ascRows[2]).toContain('Legacy unscored observation')
  })
})
