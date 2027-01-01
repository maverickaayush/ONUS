import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { ReportDashboard } from './report-dashboard'
import { getFindings, getScanStatus } from '@/lib/api'

vi.mock('recharts', () => {
  const Box = ({ children }: { children?: React.ReactNode }) => <div>{children}</div>
  return {
    ResponsiveContainer: Box,
    BarChart: Box,
    Bar: Box,
    Cell: () => null,
    XAxis: () => null,
    YAxis: () => null,
    Tooltip: () => null,
  }
})

vi.mock('./recon-topology', () => ({
  ReconTopology: () => null,
}))

vi.mock('@/lib/analytics', () => ({
  trackEvent: vi.fn(),
}))

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>()
  return {
    ...actual,
    getFindings: vi.fn(),
    getScanStatus: vi.fn(),
  }
})

const syntheticReport = {
  job_id: 'synth-job-1',
  risk_score: 72,
  executive_summary: 'Synthetic report for confidence filter tests.',
  total_critical: 1,
  total_high: 2,
  total_medium: 1,
  total_low: 0,
  total_informational: 0,
  findings: [
    {
      title: 'Confirmed SQL injection',
      severity: 'Critical' as const,
      cvss_score: 9.8,
      owasp_category: 'A03',
      module: 'sqli',
      priority: 1,
      description: 'Confirmed finding.',
      evidence: 'id=1',
      remediation: 'Use parameterized queries.',
      confidence: 'confirmed' as const,
    },
    {
      title: 'Probable XSS reflection',
      severity: 'High' as const,
      cvss_score: 7.4,
      owasp_category: 'A03',
      module: 'xss',
      priority: 2,
      description: 'Probable finding.',
      evidence: 'q=test',
      remediation: 'Escape HTML output.',
      confidence: 'probable' as const,
    },
    {
      title: 'Unverified SSRF indicator',
      severity: 'High' as const,
      cvss_score: 8.1,
      owasp_category: 'A10',
      module: 'ssrf',
      priority: 3,
      description: 'Unverified finding.',
      evidence: 'url=http://127.0.0.1',
      remediation: 'Validate outbound URLs.',
      confidence: 'unverified' as const,
    },
    {
      title: 'Legacy missing confidence header',
      severity: 'Medium' as const,
      cvss_score: 5.0,
      owasp_category: 'A05',
      module: 'headers',
      priority: 4,
      description: 'Older finding without confidence.',
      evidence: 'missing CSP',
      remediation: 'Add CSP header.',
    },
  ],
}

beforeEach(() => {
  vi.mocked(getFindings).mockResolvedValue(syntheticReport)
  vi.mocked(getScanStatus).mockResolvedValue({
    job_id: 'synth-job-1',
    domain: 'example.test',
    status: 'complete' as const,
    progress: 100,
    started_at: null,
    modules: {},
  })
})

afterEach(() => {
  cleanup()
  vi.clearAllMocks()
})

describe('ReportDashboard confidence filter', () => {
  it('filters by confirmed, probable, unverified, and missing without changing totals', async () => {
    render(<ReportDashboard jobId="synth-job-1" />)

    expect(await screen.findByText('Confirmed SQL injection')).toBeTruthy()
    expect(screen.getByText('Probable XSS reflection')).toBeTruthy()
    expect(screen.getByText('Unverified SSRF indicator')).toBeTruthy()
    expect(screen.getByText('Legacy missing confidence header')).toBeTruthy()

    const confSelect = screen.getByLabelText('Filter by confidence') as HTMLSelectElement
    const totalHeading = () => screen.getByRole('heading', { name: /Findings/ }).textContent

    expect(totalHeading()).toContain('(4)')

    fireEvent.change(confSelect, { target: { value: 'confirmed' } })
    expect(screen.getByText('Confirmed SQL injection')).toBeTruthy()
    expect(screen.queryByText('Probable XSS reflection')).toBeNull()
    expect(screen.queryByText('Unverified SSRF indicator')).toBeNull()
    expect(screen.queryByText('Legacy missing confidence header')).toBeNull()
    expect(totalHeading()).toContain('(4)')

    fireEvent.change(confSelect, { target: { value: 'probable' } })
    expect(screen.getByText('Probable XSS reflection')).toBeTruthy()
    expect(screen.queryByText('Confirmed SQL injection')).toBeNull()

    fireEvent.change(confSelect, { target: { value: 'unverified' } })
    expect(screen.getByText('Unverified SSRF indicator')).toBeTruthy()
    expect(screen.queryByText('Probable XSS reflection')).toBeNull()

    fireEvent.change(confSelect, { target: { value: 'missing' } })
    expect(screen.getByText('Legacy missing confidence header')).toBeTruthy()
    expect(screen.queryByText('Unverified SSRF indicator')).toBeNull()
    expect(totalHeading()).toContain('(4)')

    // Clearing via the keyboard-accessible Clear button restores all rows
    fireEvent.click(screen.getByRole('button', { name: 'Clear confidence filter' }))
    expect(confSelect.value).toBe('All')
    expect(screen.getByText('Confirmed SQL injection')).toBeTruthy()
    expect(screen.getByText('Probable XSS reflection')).toBeTruthy()
    expect(screen.getByText('Unverified SSRF indicator')).toBeTruthy()
    expect(screen.getByText('Legacy missing confidence header')).toBeTruthy()
  })

  it('composes confidence filter with severity and search filters', async () => {
    render(<ReportDashboard jobId="synth-job-1" />)
    await screen.findByText('Unverified SSRF indicator')

    const sevSelect = screen.getByLabelText('Filter by severity')
    const confSelect = screen.getByLabelText('Filter by confidence')
    const searchInput = screen.getByLabelText('Search findings by title')

    fireEvent.change(sevSelect, { target: { value: 'High' } })
    fireEvent.change(confSelect, { target: { value: 'unverified' } })
    expect(screen.getByText('Unverified SSRF indicator')).toBeTruthy()
    expect(screen.queryByText('Probable XSS reflection')).toBeNull()

    fireEvent.change(searchInput, { target: { value: 'xss' } })
    expect(screen.getByText('No findings match your filters.')).toBeTruthy()

    fireEvent.change(searchInput, { target: { value: 'ssrf' } })
    expect(screen.getByText('Unverified SSRF indicator')).toBeTruthy()
  })
})
