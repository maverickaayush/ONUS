// @vitest-environment jsdom
import { afterEach, describe, expect, it } from 'vitest'
import { cleanup, render, screen } from '@testing-library/react'
import { HostingNotice } from './hosting-notice'

afterEach(cleanup)

describe('HostingNotice', () => {
  it('links to the repository without giving the new tab access to the opener', () => {
    render(<HostingNotice />)
    const links = screen.getAllByRole('link')
    expect(links).toHaveLength(2)
    for (const link of links) {
      expect(link.getAttribute('href')).toBe('https://github.com/maverickaayush/ONUS')
      expect(link.getAttribute('rel')?.split(' ')).toContain('noopener')
      expect(link.getAttribute('rel')?.split(' ')).toContain('noreferrer')
    }
  })
})
