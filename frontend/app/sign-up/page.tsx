'use client'

/**
 * ONUS INITIALIZATION TERMINAL - HUD sign-up (shared TerminalShell), matching
 * the sign-in terminal. Flow: register -> email OTP -> dashboard. Domain
 * ownership is NOT part of onboarding. On verify, the emblem enters its
 * "verified" state before routing.
 */
import { useEffect, useState } from 'react'
import { useRouter } from 'next/navigation'
import { ApiError, getMe, resendOtp, signup, verifyOtp } from '@/lib/api'
import { ScrambleButton, TerminalError, TerminalShell } from '@/components/hud/terminal-shell'
import { KineticField, KineticPassword } from '@/components/hud/hud-input'
import { OAuthButtons } from '@/components/hud/oauth-buttons'
import { OtpInput, passwordScore } from '@/components/auth-ui'
import { HostingNotice } from '@/components/hosting-notice'

const CYAN = 'var(--color-accent)'
const msg = (e: unknown) => (e instanceof ApiError ? e.message : 'Cannot reach the server. Check your connection and try again.')

// Post-auth destination: the ?next= path if safe/same-origin, else the dashboard.
function nextTarget(): string {
  if (typeof window === 'undefined') return '/scan/new'
  const n = new URLSearchParams(window.location.search).get('next')
  return n && n.startsWith('/') && !n.startsWith('//') ? n : '/scan/new'
}

function SecurityMeter({ value }: { value: string }) {
  const score = passwordScore(value)
  return (
    <div className="mb-5 mt-[-8px] flex gap-1.5" aria-hidden="true">
      {[0, 1, 2, 3, 4].map((i) => (
        <span key={i} className="h-[3px] flex-1 rounded-none transition-colors duration-200"
          style={{ background: i < score ? CYAN : 'var(--color-line)', boxShadow: 'none' }} />
      ))}
    </div>
  )
}

export default function SignUpTerminal() {
  const router = useRouter()
  const [phase, setPhase] = useState<'register' | 'otp' | 'verified'>('register')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [expiresIn, setExpiresIn] = useState(0)
  const [resendIn, setResendIn] = useState(0)

  useEffect(() => {
    getMe().then((u) => { if (u?.next_step === 'ready') router.replace(nextTarget()) }).catch(() => {})
  }, [router])

  useEffect(() => {
    if (phase !== 'otp') return
    const id = window.setInterval(() => {
      setExpiresIn((s) => Math.max(0, s - 1))
      setResendIn((s) => Math.max(0, s - 1))
    }, 1000)
    return () => window.clearInterval(id)
  }, [phase])

  const mmss = (s: number) => `${String(Math.floor(s / 60)).padStart(2, '0')}:${String(s % 60).padStart(2, '0')}`

  async function onRegister(e: React.FormEvent) {
    e.preventDefault()
    setError(''); setBusy(true)
    try {
      const c = await signup(email, password)
      setExpiresIn(c.expires_in); setResendIn(c.resend_in)
      setPhase('otp')
    } catch (err) { setError(msg(err)) } finally { setBusy(false) }
  }

  async function onOtp(code: string) {
    setError(''); setBusy(true)
    try {
      await verifyOtp(email, code)
      setPhase('verified')
      window.setTimeout(() => router.replace(nextTarget()), 1600)
    } catch (err) { setError(msg(err)) } finally { setBusy(false) }
  }

  async function onResend() {
    setError('')
    try { const c = await resendOtp(email); setExpiresIn(c.expires_in); setResendIn(c.resend_in) }
    catch (err) { setError(msg(err)) }
  }

  return (
    <TerminalShell subtitle="Create your account" verified={phase === 'verified'}>
      <TerminalError>{error}</TerminalError>
      {phase === 'verified' ? (
        <div className="py-6 text-center">
          <p className="text-[17px] font-bold text-ink">Account created</p>
          <p className="mt-2 text-[13.5px] text-ink-dim">Taking you to your dashboard…</p>
        </div>
      ) : phase === 'otp' ? (
        <form onSubmit={(e) => e.preventDefault()}>
          <p className="mb-4 text-[13.5px] leading-relaxed text-ink-dim">
            We sent a six-digit verification code to {email}.
          </p>
          <OtpInput onComplete={onOtp} disabled={busy} />
          <div className="flex items-center justify-between text-[12.5px] text-ink-dim">
            <span>Expires in <span style={{ color: expiresIn > 0 ? CYAN : 'var(--color-crit)' }}>{mmss(expiresIn)}</span></span>
            <button type="button" onClick={onResend} disabled={resendIn > 0}
              className="uppercase tracking-wider transition-colors enabled:hover:text-ink disabled:opacity-40">
              {resendIn > 0 ? `Resend ${resendIn}s` : 'Resend'}
            </button>
          </div>
        </form>
      ) : (
        <>
          <OAuthButtons />
          <form onSubmit={onRegister}>
            <KineticField label="Email" id="email" type="email" required autoComplete="email" placeholder="you@company.com" value={email} onChange={(e) => setEmail(e.target.value)} />
            <KineticPassword label="Password" id="password" required placeholder="••••••••••" value={password} onChange={(e) => setPassword(e.target.value)} />
            <SecurityMeter value={password} />
            <ScrambleButton type="submit" label={busy ? 'Creating account…' : 'Create account'} disabled={busy} />
            <p className="mt-5 text-center text-[13.5px] text-ink-dim">
              Already have an account? <a href="/sign-in" className="underline" style={{ color: CYAN }}>Sign in</a>
            </p>
          </form>
          <HostingNotice />
        </>
      )}
    </TerminalShell>
  )
}
