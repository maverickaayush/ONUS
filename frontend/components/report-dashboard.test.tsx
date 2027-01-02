import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { ReportDashboard } from './report-dashboard'
import { ApiError, getFindings, getScanStatus, submitScan } from '@/lib/api'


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

vi.mock('next/link', () => ({
  default: ({ href, children }: { href: string; children: React.ReactNode }) => <a href={href}>{children}</a>,
}))

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>()
  return {
    ...actual,
    getFindings: vi.fn(),
    getScanStatus: vi.fn(),
    submitScan: vi.fn(),
  }
})

const processingError = new ApiError(202, 'Scan not yet complete')

const successReport = {
  executive_summary: 'All clear.',
  risk_score: 0,
  total_critical: 0,
  total_high: 0,
  total_medium: 0,
  total_low: 0,
  total_informational: 0,
  findings: [],
}

beforeEach(() => {
  vi.mocked(getScanStatus).mockResolvedValue({
    job_id: 'job-1',
    domain: 'example.com',
    status: 'analysing',
    progress: 50,
    started_at: null,
    modules: {},
  })
})

afterEach(() => {
  cleanup()
  vi.clearAllMocks()
})

describe('ReportDashboard', () => {
  it('shows a distinct accessible processing state on HTTP 202', async () => {
    vi.mocked(getFindings).mockRejectedValue(processingError)

    render(<ReportDashboard jobId="job-1" />)

    const status = await screen.findByRole('status')
    expect(status).toBeTruthy()
    expect(screen.getByText(/processing/i)).toBeTruthy()
    expect(screen.getByRole('button', { name: /check again/i })).toBeTruthy()
  })

  it('shows a distinct accessible error state on a fetch failure', async () => {
    vi.mocked(getFindings).mockRejectedValue(new Error('Failed to fetch'))

    render(<ReportDashboard jobId="job-1" />)

    const alert = await screen.findByRole('alert')
    expect(alert).toBeTruthy()
    expect(screen.getByText(/failed to fetch/i)).toBeTruthy()
    expect(screen.getByRole('button', { name: /retry/i })).toBeTruthy()
  })

  it('shows a distinct accessible error state on an HTTP error', async () => {
    vi.mocked(getFindings).mockRejectedValue(new ApiError(500, 'Server exploded'))

    render(<ReportDashboard jobId="job-1" />)

    const alert = await screen.findByRole('alert')
    expect(alert).toBeTruthy()
    expect(screen.getByText(/server exploded/i)).toBeTruthy()
  })

  it('keeps a zero-findings response as a successful empty state', async () => {
    vi.mocked(getFindings).mockResolvedValue(successReport)

    render(<ReportDashboard jobId="job-1" />)

    expect(await screen.findByText('No issues identified')).toBeTruthy()
  })

  it('retries successfully after processing', async () => {
    vi.mocked(getFindings)
      .mockRejectedValueOnce(processingError)
      .mockResolvedValueOnce(successReport)

    render(<ReportDashboard jobId="job-1" />)

    const btn = await screen.findByRole('button', { name: /check again/i })
    fireEvent.click(btn)

    expect(await screen.findByText('No issues identified')).toBeTruthy()
    expect(vi.mocked(submitScan)).not.toHaveBeenCalled()
  })

  it('retries successfully after an error', async () => {
    vi.mocked(getFindings)
      .mockRejectedValueOnce(new Error('Failed to fetch'))
      .mockResolvedValueOnce(successReport)

    render(<ReportDashboard jobId="job-1" />)

    const btn = await screen.findByRole('button', { name: /retry/i })
    fireEvent.click(btn)

    expect(await screen.findByText('No issues identified')).toBeTruthy()
    expect(vi.mocked(submitScan)).not.toHaveBeenCalled()
  })

  it('prevents duplicate simultaneous retry requests', async () => {
    let resolveSecond: (v: typeof successReport) => void = () => {}
    vi.mocked(getFindings)
      .mockRejectedValueOnce(processingError)
      .mockImplementationOnce(
        () =>
          new Promise((resolve) => {
            resolveSecond = resolve
          }),
      )

    render(<ReportDashboard jobId="job-1" />)

    const btn = await screen.findByRole('button', { name: /check again/i })
    fireEvent.click(btn)
    // button should be disabled while in flight
    await waitFor(() => expect((btn as HTMLButtonElement).disabled).toBe(true))
    // clicking again should not call getFindings a third time
    fireEvent.click(btn)
    expect(vi.mocked(getFindings)).toHaveBeenCalledTimes(2)

    resolveSecond(successReport)
    expect(await screen.findByText('No issues identified')).toBeTruthy()
  })

  it('ignores a late response from a previous report', async () => {
    let resolveFindingsA: (value: typeof successReport) => void = () => {}
    let resolveFindingsB: (value: typeof successReport) => void = () => {}
    let resolveStatusA: (value: { job_id: string; domain: string; status: 'analysing'; progress: number; started_at: null; modules: Record<string, never> }) => void = () => {}
    let resolveStatusB: (value: { job_id: string; domain: string; status: 'analysing'; progress: number; started_at: null; modules: Record<string, never> }) => void = () => {}

    vi.mocked(getFindings)
      .mockImplementationOnce(() => new Promise((resolve) => { resolveFindingsA = resolve }))
      .mockImplementationOnce(() => new Promise((resolve) => { resolveFindingsB = resolve }))
    vi.mocked(getScanStatus)
      .mockImplementationOnce(() => new Promise((resolve) => { resolveStatusA = resolve }))
      .mockImplementationOnce(() => new Promise((resolve) => { resolveStatusB = resolve }))

    const { rerender } = render(<ReportDashboard jobId="job-a" />)
    rerender(<ReportDashboard jobId="job-b" />)

    // Report B is loading and does not show report A's eventual data.
    expect(screen.queryByText('No issues identified')).toBeNull()

    resolveStatusB({ job_id: 'job-b', domain: 'example-b.com', status: 'analysing', progress: 50, started_at: null, modules: {} })
    resolveFindingsB(successReport)
    expect(await screen.findByText('No issues identified')).toBeTruthy()
    expect(screen.getByRole('heading', { name: 'example-b.com' })).toBeTruthy()

    // The late report A response must not overwrite report B.
    resolveStatusA({ job_id: 'job-a', domain: 'example-a.com', status: 'analysing', progress: 50, started_at: null, modules: {} })
    resolveFindingsA({
      ...successReport,
      executive_summary: 'Late A',
      findings: [{
        title: 'Late finding from A',
        severity: 'Low',
        cvss_score: 1,
        evidence: 'late',
        module: 'recon',
      }],
    } as any)

    await new Promise((resolve) => setTimeout(resolve, 0))
    expect(screen.getByRole('heading', { name: 'example-b.com' })).toBeTruthy()
    expect(screen.queryByText('example-a.com')).toBeNull()
    expect(screen.queryByText('Late finding from A')).toBeNull()
  })

  it('allows a new report to load while the previous request is pending', async () => {
    let resolveFindingsA: (value: typeof successReport) => void = () => {}
    vi.mocked(getFindings)
      .mockImplementationOnce(() => new Promise((resolve) => { resolveFindingsA = resolve }))
      .mockResolvedValueOnce(successReport)
    vi.mocked(getScanStatus).mockResolvedValue({
      job_id: 'job-b',
      domain: 'example-b.com',
      status: 'analysing',
      progress: 50,
      started_at: null,
      modules: {},
    })

    const { rerender } = render(<ReportDashboard jobId="job-a" />)
    rerender(<ReportDashboard jobId="job-b" />)

    expect(await screen.findByText('No issues identified')).toBeTruthy()
    expect(screen.getByRole('heading', { name: 'example-b.com' })).toBeTruthy()

    resolveFindingsA(successReport)
    await new Promise((resolve) => setTimeout(resolve, 0))
    expect(screen.getByRole('heading', { name: 'example-b.com' })).toBeTruthy()
  })

  it('does not let a stale finally unlock a newer request', async () => {
    let resolveFindingsA: (value: typeof successReport) => void = () => {}
    vi.mocked(getFindings)
      .mockImplementationOnce(() => new Promise((resolve) => { resolveFindingsA = resolve }))
      .mockImplementationOnce(() => new Promise(() => {}))
    vi.mocked(getScanStatus).mockResolvedValue({
      job_id: 'job-b',
      domain: 'example-b.com',
      status: 'analysing',
      progress: 50,
      started_at: null,
      modules: {},
    })

    const { rerender } = render(<ReportDashboard jobId="job-a" />)
    rerender(<ReportDashboard jobId="job-b" />)

    resolveFindingsA(successReport)
    await new Promise((resolve) => setTimeout(resolve, 0))
    expect(screen.queryByText('No issues identified')).toBeNull()
    expect(screen.getByRole('heading', { name: 'example-b.com' })).toBeTruthy()
  })

  it('does not let a late response overwrite a processing report', async () => {
    let resolveFindingsA: (value: typeof successReport) => void = () => {}
    vi.mocked(getFindings)
      .mockImplementationOnce(() => new Promise((resolve) => { resolveFindingsA = resolve }))
      .mockRejectedValueOnce(processingError)
    vi.mocked(getScanStatus).mockResolvedValue({
      job_id: 'job-b',
      domain: 'example-b.com',
      status: 'analysing',
      progress: 50,
      started_at: null,
      modules: {},
    })

    const { rerender } = render(<ReportDashboard jobId="job-a" />)
    rerender(<ReportDashboard jobId="job-b" />)

    expect(await screen.findByRole('status')).toBeTruthy()
    expect(screen.getByText(/processing/i)).toBeTruthy()

    resolveFindingsA(successReport)
    await new Promise((resolve) => setTimeout(resolve, 0))

    expect(screen.getByRole('status')).toBeTruthy()
    expect(screen.getByText(/processing/i)).toBeTruthy()
    expect(screen.queryByText('No issues identified')).toBeNull()
    expect(screen.getByRole('heading', { name: 'example-b.com' })).toBeTruthy()
  })

  it('does not let a late response overwrite an error report', async () => {
    let resolveFindingsA: (value: typeof successReport) => void = () => {}
    vi.mocked(getFindings)
      .mockImplementationOnce(() => new Promise((resolve) => { resolveFindingsA = resolve }))
      .mockRejectedValueOnce(new Error('Failed to fetch'))
    vi.mocked(getScanStatus).mockResolvedValue({
      job_id: 'job-b',
      domain: 'example-b.com',
      status: 'analysing',
      progress: 50,
      started_at: null,
      modules: {},
    })

    const { rerender } = render(<ReportDashboard jobId="job-a" />)
    rerender(<ReportDashboard jobId="job-b" />)

    expect(await screen.findByRole('alert')).toBeTruthy()
    expect(screen.getByText(/failed to fetch/i)).toBeTruthy()

    resolveFindingsA(successReport)
    await new Promise((resolve) => setTimeout(resolve, 0))

    expect(screen.getByRole('alert')).toBeTruthy()
    expect(screen.getByText(/failed to fetch/i)).toBeTruthy()
    expect(screen.queryByText('No issues identified')).toBeNull()
    expect(screen.getByRole('heading', { name: 'example-b.com' })).toBeTruthy()
  })

  it('shows a terminal failure message when 202 is paired with a failed scan', async () => {
    vi.mocked(getScanStatus).mockResolvedValue({
      job_id: 'job-1',
      domain: 'example.com',
      status: 'failed',
      progress: 100,
      started_at: null,
      modules: {},
    })
    vi.mocked(getFindings).mockRejectedValue(processingError)

    render(<ReportDashboard jobId="job-1" />)

    const alert = await screen.findByRole('alert')
    expect(alert).toBeTruthy()
    expect(screen.getByText(/failed/i)).toBeTruthy()
    expect(screen.queryByText(/processing/i)).toBeNull()
  })

  it('shows a terminal cancellation message when 202 is paired with a cancelled scan', async () => {
    vi.mocked(getScanStatus).mockResolvedValue({
      job_id: 'job-1',
      domain: 'example.com',
      status: 'cancelled',
      progress: 100,
      started_at: null,
      modules: {},
    })
    vi.mocked(getFindings).mockRejectedValue(processingError)

    render(<ReportDashboard jobId="job-1" />)

    const alert = await screen.findByRole('alert')
    expect(alert).toBeTruthy()
    expect(screen.getByText(/cancelled/i)).toBeTruthy()
    expect(screen.queryByText(/processing/i)).toBeNull()
  })

  it('still shows processing when 202 is paired with an in-progress scan', async () => {
    vi.mocked(getScanStatus).mockResolvedValue({
      job_id: 'job-1',
      domain: 'example.com',
      status: 'analysing',
      progress: 50,
      started_at: null,
      modules: {},
    })
    vi.mocked(getFindings).mockRejectedValue(processingError)

    render(<ReportDashboard jobId="job-1" />)

    const status = await screen.findByRole('status')
    expect(status).toBeTruthy()
    expect(screen.getByText(/processing/i)).toBeTruthy()
    expect(screen.queryByRole('alert')).toBeNull()
  })

  it('shows a status-unavailable message when scan status cannot be verified after 202', async () => {
    vi.mocked(getScanStatus).mockRejectedValue(new Error('status failed'))
    vi.mocked(getFindings).mockRejectedValue(processingError)

    render(<ReportDashboard jobId="job-1" />)

    const status = await screen.findByRole('status')
    expect(status).toBeTruthy()
    expect(screen.getByText(/could not verify/i)).toBeTruthy()
    expect(screen.getByRole('button', { name: /check again/i })).toBeTruthy()
    expect(screen.queryByText(/still processing/i)).toBeNull()
    expect(vi.mocked(getScanStatus)).toHaveBeenCalledTimes(1)
  })

  it('retries successfully after a terminal 202 response', async () => {
    vi.mocked(getScanStatus).mockResolvedValueOnce({
      job_id: 'job-1',
      domain: 'example.com',
      status: 'failed',
      progress: 100,
      started_at: null,
      modules: {},
    })
    vi.mocked(getFindings)
      .mockRejectedValueOnce(processingError)
      .mockResolvedValueOnce(successReport)

    render(<ReportDashboard jobId="job-1" />)

    const retry = await screen.findByRole('button', { name: /retry/i })
    fireEvent.click(retry)

    expect(await screen.findByText('No issues identified')).toBeTruthy()
  })

  it('does not let a stale 202 overwrite a newer report', async () => {
    let rejectFindingsA: (reason?: unknown) => void = () => {}

    vi.mocked(getFindings)
      .mockImplementationOnce(
        () =>
          new Promise((_, reject) => {
            rejectFindingsA = reject
          }),
      )
      .mockRejectedValueOnce(processingError)
    vi.mocked(getScanStatus)
      .mockResolvedValueOnce({
        job_id: 'job-a',
        domain: 'example-a.com',
        status: 'analysing',
        progress: 50,
        started_at: null,
        modules: {},
      })
      .mockResolvedValueOnce({
        job_id: 'job-b',
        domain: 'example-b.com',
        status: 'analysing',
        progress: 50,
        started_at: null,
        modules: {},
      })

    const { rerender } = render(<ReportDashboard jobId="job-a" />)
    rerender(<ReportDashboard jobId="job-b" />)

    expect(await screen.findByRole('status')).toBeTruthy()
    expect(screen.getByText(/processing/i)).toBeTruthy()

    rejectFindingsA(processingError)
    await new Promise((resolve) => setTimeout(resolve, 0))

    expect(screen.getByRole('status')).toBeTruthy()
    expect(screen.getByText(/processing/i)).toBeTruthy()
    expect(screen.getByRole('heading', { name: 'example-b.com' })).toBeTruthy()
    expect(screen.queryByText('example-a.com')).toBeNull()
  })

})


const syntheticConfidenceReport = {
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

describe('ReportDashboard confidence filter', () => {
  beforeEach(() => {
    vi.mocked(getFindings).mockResolvedValue(syntheticConfidenceReport)
    vi.mocked(getScanStatus).mockResolvedValue({
      job_id: 'synth-job-1',
      domain: 'example.test',
      status: 'complete' as const,
      progress: 100,
      started_at: null,
      modules: {},
    })
  })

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

    // Clearing via the keyboard-accessible Clear button restores all rows and returns focus
    fireEvent.click(screen.getByRole('button', { name: 'Clear confidence filter' }))
    expect(confSelect.value).toBe('All')
    expect(document.activeElement).toBe(confSelect)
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
