// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { ApiError, submitScan } from '@/lib/api'
import { NewScan } from './new-scan'

vi.mock('next/navigation', () => ({ useRouter: () => ({ push: vi.fn() }) }))

vi.mock('@/lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/api')>()),
  getScanModules: vi.fn().mockResolvedValue([]),
  getAuthProviders: vi.fn().mockResolvedValue({ require_auth: false }),
  submitScan: vi.fn(),
}))

afterEach(cleanup)

describe('NewScan rate limit feedback', () => {
  it('shows the wait message on HTTP 429 and does not resubmit', async () => {
    vi.mocked(submitScan).mockRejectedValue(new ApiError(429, 'HTTP 429'))
    render(<NewScan />)

    fireEvent.change(screen.getByLabelText('Target Domain'), { target: { value: 'example.com' } })
    fireEvent.click(screen.getByRole('checkbox'))
    fireEvent.click(screen.getByRole('button', { name: /begin assessment/i }))

    expect((await screen.findByRole('alert')).textContent).toContain(
      'Scan limit reached. Please wait before trying again.',
    )
    // Give an unwanted automatic retry a chance to happen.
    await new Promise((resolve) => setTimeout(resolve, 1500))
    expect(submitScan).toHaveBeenCalledTimes(1)
  })
})
