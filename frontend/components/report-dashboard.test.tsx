// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, within } from '@testing-library/react'
import { getFindings, getScanStatus, type ApiFinding } from '@/lib/api'
import { ReportDashboard } from './report-dashboard'

vi.mock('@/lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/api')>()),
  getFindings: vi.fn(),
  getScanStatus: vi.fn(),
}))

afterEach(() => {
  cleanup()
  vi.resetAllMocks()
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
