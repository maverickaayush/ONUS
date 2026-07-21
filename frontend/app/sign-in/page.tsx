'use client'

/**
 * ONUS AUTHENTICATION TERMINAL — reactive HUD sign-in (shared TerminalShell).
 * Wired to the real backend: login + inline OTP for an unverified email; on
 * success the emblem enters its "verified" state before routing to the dashboard.
 */
import { useEffect, useState } from 'react'
import { useRouter } from 'next/navigation'
import { ApiError, getMe, login, verifyOtp } from '@/lib/api'
import { ScrambleButton, TerminalError, TerminalShell } from '@/components/hud/terminal-shell'
import { KineticField, KineticPassword } from '@/components/hud/hud-input'
import { OAuthButtons } from '@/components/hud/oauth-buttons'
import { OtpInput } from '@/components/auth-ui'
import { HostingNotice } from '@/components/hosting-notice'

const CYAN = 'var(--color-accent)'
const msg = (e: unknown) => (e instanceof ApiError ? e.message : 'Cannot reach the server. Check your connection and try again.')

// Where to go after a successful login: the ?next= destination if it's a safe
// same-origin path, else /scan/new. Starting a scan is what someone signs in
// to do; an empty scans list is a worse first screen. The ?next= arm is
// unchanged, so a deep link the auth guard bounced still wins.
// Blocks open-redirects (//evil, http://).
function nextTarget(): string {
  if (typeof window === 'undefined') return '/scan/new'
  const n = new URLSearchParams(window.location.search).get('next')
  return n && n.startsWith('/') && !n.startsWith('//') ? n : '/scan/new'
}

export default function SignInTerminal() {
  const router = useRouter()
  const [phase, setPhase] = useState<'login' | 'otp' | 'verified'>('login')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  // OAuth callback bounced back with a failure.
  useEffect(() => {
    if (new URLSearchParams(window.location.search).get('error') === 'oauth') {
      setError('Provider sign-in failed. Try again, or use email + passphrase.')
    }
  }, [])

  // Already signed in? Don't show the sign-in form - go straight into the app.
  useEffect(() => {
    getMe().then((u) => { if (u?.next_step === 'ready') router.replace(nextTarget()) }).catch(() => {})
  }, [router])

  function succeed() {
    setPhase('verified')
    window.setTimeout(() => router.replace(nextTarget()), 1600)
  }

  async function onLogin(e: React.FormEvent) {
    e.preventDefault()
    setError(''); setBusy(true)
    try {
      const user = await login(email, password)
      if (user.next_step === 'verify_email') setPhase('otp')
      else succeed()
    } catch (err) { setError(msg(err)) } finally { setBusy(false) }
  }

  async function onOtp(code: string) {
    setError(''); setBusy(true)
    try { await verifyOtp(email, code); succeed() }
    catch (err) { setError(msg(err)) } finally { setBusy(false) }
  }

  return (
    <TerminalShell subtitle="Sign in to your account" verified={phase === 'verified'}>
      <TerminalError>{error}</TerminalError>
      {phase === 'verified' ? (
        <div className="py-6 text-center">
          <p className="text-[17px] font-bold text-ink">Signed in</p>
          <p className="mt-2 text-[13.5px] text-ink-dim">Taking you to your dashboard…</p>
        </div>
      ) : phase === 'otp' ? (
        <form onSubmit={(e) => e.preventDefault()}>
          <p className="mb-4 text-[13.5px] leading-relaxed text-ink-dim">
            Your email is not verified yet. We sent a six-digit code to {email}.
          </p>
          <OtpInput onComplete={onOtp} disabled={busy} />
        </form>
      ) : (
        <>
          <OAuthButtons />
          <form onSubmit={onLogin}>
            <KineticField label="Email" id="email" type="email" required autoComplete="email" placeholder="you@company.com" value={email} onChange={(e) => setEmail(e.target.value)} />
            <KineticPassword label="Password" id="password" required placeholder="••••••••••" value={password} onChange={(e) => setPassword(e.target.value)} />
            <ScrambleButton type="submit" label={busy ? 'Signing in…' : 'Sign in'} disabled={busy} />
            <p className="mt-5 text-center text-[13.5px] text-ink-dim">
              No account yet? <a href="/sign-up" className="underline" style={{ color: CYAN }}>Create one</a>
            </p>
          </form>
          <HostingNotice />
        </>
      )}
    </TerminalShell>
  )
}
