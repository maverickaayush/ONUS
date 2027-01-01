import { describe, expect, it } from 'vitest'
import { ApiError, scanSubmissionErrorMessage } from './api'

describe('scan submission errors', () => {
  it('provides a useful 429 message without suggesting immediate retry', () => {
    expect(scanSubmissionErrorMessage(new ApiError(429, 'HTTP 429'))).toMatch(/wait before trying again/i)
  })
  it('keeps authorization guidance', () => {
    expect(scanSubmissionErrorMessage(new ApiError(403, 'Forbidden'))).toMatch(/authorization confirmation/i)
  })
  it('handles a connection failure', () => {
    expect(scanSubmissionErrorMessage(new Error('failed to fetch'))).toMatch(/backend running/i)
  })
})
