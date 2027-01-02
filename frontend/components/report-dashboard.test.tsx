// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { ApiError, getFindings, getScanStatus, submitScan, type ApiFinding } from '@/lib/api'
import { ReportDashboard } from './report-dashboard'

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

const reportA = {
  ...successReport,
  total_high: 1,
  total_low: 1,
  findings: [
    {
      title: 'SQL injection vulnerability',
      description: 'SQL injection description marker',
      severity: 'High' as const,
      cvss_score: 8.5,
      evidence: 'api.example.com returned an unsafe SQL response',
      remediation: 'Use parameterized queries',
      priority: 1,
      module: 'API',
    },
    {
      title: 'Missing security header',
      description: 'Security header description marker',
      severity: 'Low' as const,
      cvss_score: 3.1,
      evidence: 'www.example.com is missing a security header',
      remediation: 'Configure the required header',
      priority: 5,
      module: 'Web',
    },
  ],
}

const reportB = {
  ...successReport,
  total_low: 1,
  findings: [
    {
      title: 'Open redirect vulnerability',
      description: 'Open redirect description marker',
      severity: 'Low' as const,
      cvss_score: 4.2,
      evidence: 'Redirect validation is missing',
      remediation: 'Validate redirect destinations',
      priority: 3,
      module: 'Web',
    },
  ],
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

    await waitFor(() => expect((btn as HTMLButtonElement).disabled).toBe(true))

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

    expect(screen.queryByText('No issues identified')).toBeNull()

    resolveStatusB({ job_id: 'job-b', domain: 'example-b.com', status: 'analysing', progress: 50, started_at: null, modules: {} })
    resolveFindingsB(successReport)

    expect(await screen.findByText('No issues identified')).toBeTruthy()
    expect(screen.getByRole('heading', { name: 'example-b.com' })).toBeTruthy()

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

  it('resets report-specific filters and expanded rows when switching reports', async () => {
    vi.mocked(getFindings)
      .mockResolvedValueOnce(reportA)
      .mockResolvedValueOnce(reportB)

    const { rerender } = render(<ReportDashboard jobId="job-a" />)

    expect(await screen.findByText('SQL injection vulnerability')).toBeTruthy()

    fireEvent.change(screen.getByRole('combobox', { name: 'Filter by severity' }), {
      target: { value: 'High' },
    })

    fireEvent.change(screen.getByRole('textbox', { name: 'Search findings by title' }), {
      target: { value: 'SQL' },
    })

    fireEvent.click(screen.getByRole('button', { name: /SQL injection vulnerability/i }))

    expect(screen.getByText('SQL injection description marker')).toBeTruthy()

    rerender(<ReportDashboard jobId="job-b" />)

    expect(await screen.findByText('Open redirect vulnerability')).toBeTruthy()

    expect(screen.getByRole('combobox', { name: 'Filter by severity' })).toHaveProperty(
      'value',
      'All',
    )

    expect(screen.getByRole('textbox', { name: 'Search findings by title' })).toHaveProperty(
      'value',
      '',
    )

    expect(screen.queryByText('SQL injection description marker')).toBeNull()
    expect(screen.queryByText('Open redirect description marker')).toBeNull()
  })

  it('preserves filters and expanded rows when rerendering the same report', async () => {
    vi.mocked(getFindings).mockResolvedValue(reportA)

    const { rerender } = render(<ReportDashboard jobId="job-a" />)

    expect(await screen.findByText('SQL injection vulnerability')).toBeTruthy()

    fireEvent.change(screen.getByRole('combobox', { name: 'Filter by severity' }), {
      target: { value: 'High' },
    })

    fireEvent.change(screen.getByRole('textbox', { name: 'Search findings by title' }), {
      target: { value: 'SQL' },
    })

    fireEvent.click(screen.getByRole('button', { name: /SQL injection vulnerability/i }))

    expect(screen.getByText('SQL injection description marker')).toBeTruthy()

    rerender(<ReportDashboard jobId="job-a" />)

    expect(screen.getByRole('combobox', { name: 'Filter by severity' })).toHaveProperty(
      'value',
      'High',
    )

    expect(screen.getByRole('textbox', { name: 'Search findings by title' })).toHaveProperty(
      'value',
      'SQL',
    )

    expect(screen.getByText('SQL injection description marker')).toBeTruthy()
    expect(vi.mocked(getFindings)).toHaveBeenCalledTimes(1)
  })
})

async function expandFinding(finding: ApiFinding) {
  vi.mocked(getScanStatus).mockResolvedValue({
    domain: 'synthetic', job_id: 'test', status: 'complete', progress: 100, started_at: null, modules: {},
  })
  vi.mocked(getFindings).mockResolvedValue({
    executive_summary: '', risk_score: 0, total_critical: 0, total_high: 1,
    total_medium: 0, total_low: 0, total_informational: 0, findings: [finding],
  })
  render(<ReportDashboard jobId="test" />)
  fireEvent.click(await screen.findByRole('button', { name: /Synthetic finding/ }))
  const label = screen.getByText('Sources')
  return within(label.parentElement!)
}

const finding: ApiFinding = {
  title: 'Synthetic finding', severity: 'High', cvss_score: 7, evidence: 'Synthetic evidence', module: 'headers',
}

describe('expanded finding sources', () => {
  it('shows every merged source', async () => {
    const sources = await expandFinding({ ...finding, found_by: ['owasp-zap', 'nuclei'] })
    expect(sources.getByText('owasp-zap')).toBeTruthy()
    expect(sources.getByText('nuclei')).toBeTruthy()
  })

  it('falls back to the module for a legacy finding', async () => {
    const sources = await expandFinding(finding)
    expect(sources.getByText('headers')).toBeTruthy()
  })
})
