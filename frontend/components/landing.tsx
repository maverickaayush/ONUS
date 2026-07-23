'use client'

/**
 * ONUS marketing landing — the one public route.
 *
 * Answers three questions above the fold: what ONUS does, why it matters, and
 * what to do next (sign up / sign in / start a scan).
 *
 * Visual language: printed field manual. Content rides a centered ruled sheet
 * on a flat pastel surround; full-bleed pastel section blocks alternate down
 * the sheet, each carrying its own tinted graph-paper grid. Cards are
 * neo-brutalist (2px ink border + hard offset shadow), headings are Instrument
 * Serif with one italic periwinkle accent phrase each.
 */
import { useEffect, useState } from 'react'
import Link from 'next/link'
import {
  ArrowRight,
  ChevronDown,
  FileText,
  Gauge,
  Lock,
  ScanLine,
  ShieldCheck,
  Terminal,
} from 'lucide-react'
import { getScanModules, type ScanModuleInfo } from '@/lib/api'
import { ModuleIcon, OnusMark } from './ui'
import { DecorDefs, Motif, Seal, Sunburst, Underline } from './decor'

// The API is the source of truth for the module list (CLAUDE.md 4.1) and is
// fetched on mount. This static list is a rendering fallback ONLY for when the
// backend is unreachable: a public marketing page must not render an empty
// section because an API call failed. It is never merged with, or preferred
// over, the fetched list.
//
// Copied verbatim from GET /api/scan/modules so the offline view cannot drift
// from the live one. Re-copy it if SCAN_MODULES changes.
const FALLBACK_MODULES: ScanModuleInfo[] = [
  { id: 'recon', label: 'Recon', icon_hint: 'network', description: 'DNS enumeration, subdomain discovery, WHOIS lookups, and open port detection.' },
  { id: 'webscan', label: 'Web Scan', icon_hint: 'web', description: 'Active vulnerability scanning via OWASP ZAP and Nikto, plus JS-aware crawling with Katana.' },
  { id: 'ssl_tls', label: 'SSL/TLS', icon_hint: 'lock', description: 'Certificate validity, cipher strength, protocol versions, and HSTS enforcement.' },
  { id: 'headers', label: 'Headers', icon_hint: 'list', description: 'Checks all security response headers: CSP, X-Frame-Options, HSTS, CORS, and more.' },
  { id: 'owasp', label: 'OWASP Top 10', icon_hint: 'alert', description: 'Tests for injection, broken auth, XSS, IDOR, security misconfigurations, and open redirects.' },
  { id: 'tech_fingerprint', label: 'Tech Fingerprint', icon_hint: 'fingerprint', description: 'Identifies CMS, frameworks, and outdated software; detects WAF presence.' },
  { id: 'nuclei', label: 'Nuclei CVE Scan', icon_hint: 'target', description: 'Template-based scanning for known CVEs, misconfigurations, and exposed panels.' },
  { id: 'enumeration', label: 'Dir Enumeration', icon_hint: 'folder', description: 'Brute-forces hidden files, directories, and admin panels via FFUF.' },
]

const CARD_TINT = ['bg-panel', 'bg-mint', 'bg-lilac', 'bg-peach'] as const

export function Landing() {
  const [modules, setModules] = useState<ScanModuleInfo[]>(FALLBACK_MODULES)

  useEffect(() => {
    getScanModules()
      .then((m) => {
        if (m.length) setModules(m)
      })
      .catch(() => {
        /* backend unreachable — keep the fallback list rendered */
      })
  }, [])

  return (
    // Flat pastel surround; all content rides the centered ruled sheet. z-10
    // lifts it over the body's fixed graph-paper layer so the surround stays
    // plain and each section supplies its own grid tint.
    <div className="relative z-10 min-h-screen bg-lilac">
      {/* Halftone pattern defs, referenced by every Motif on the page. */}
      <DecorDefs />
      <div className="sheet">
        <SiteNav />

        {/* ── HERO ───────────────────────────────────────────────────────── */}
        <section className="sec sec-cream border-b-2 border-border">
          {/* Collage layer: all aria-hidden + pointer-events-none, clipped by .sec */}
          <Motif kind="magnifier" tone="ink" rotate={-12}
            className="left-[-3%] top-[16%] hidden h-[300px] w-[300px] lg:block" />
          <Motif kind="compass" tone="indigo" rotate={8}
            className="right-[-4%] top-[8%] hidden h-[260px] w-[260px] lg:block" opacity={0.12} />
          <Motif kind="cabinet" tone="rust" rotate={-5}
            className="bottom-[6%] left-[6%] hidden h-[190px] w-[190px] xl:block" opacity={0.1} />
          <div className="relative mx-auto max-w-[1180px] px-6 pb-24 pt-16 md:px-10 md:pb-32 md:pt-24">
            <div className="flex flex-wrap items-center justify-center gap-3">
              <Badge tint="bg-lime">Eight scanners, one workflow</Badge>
              <Badge tint="bg-mint">Self-hostable or fully managed</Badge>
            </div>

            <h1 className="display mx-auto mt-12 max-w-[15ch] text-center text-[clamp(3rem,8.4vw,6.5rem)] text-ink">
              <span className="relative inline-block">
                <Sunburst className="left-1/2 top-1/2 h-[235%] w-[142%] -translate-x-1/2 -translate-y-1/2" />
                <span className="relative">Find</span>
              </span>{' '}
              security risks{' '}
              <span className="accent-word">before attackers do.</span>
            </h1>

            <p className="mx-auto mt-9 max-w-[56ch] text-center text-[clamp(1.05rem,1.5vw,1.3rem)] leading-relaxed text-ink-dim">
              ONUS scans your website with eight trusted security tools at once, then
              explains what it found in plain English, ranked by what to fix first.
            </p>

            <div className="mt-11 flex flex-col items-center justify-center gap-4 sm:flex-row">
              <BrutLink href="/sign-up" tint="bg-lime" size="lg">
                Start scanning free
                <ArrowRight className="h-[18px] w-[18px]" strokeWidth={2.4} />
              </BrutLink>
              <BrutLink href="#checks" tint="bg-panel" size="lg">
                See what it checks
                <ChevronDown className="h-[18px] w-[18px]" strokeWidth={2.4} />
              </BrutLink>
            </div>

            <Seal className="right-[3%] top-[55%] hidden h-[124px] w-[124px] lg:block" />
            <p className="mt-7 text-center font-mono text-[13px] text-ink-faint">
              Authorized targets only · No card required · Self-host or hosted
            </p>

            <ScanPreview />
          </div>
        </section>

        {/* ── HOW IT WORKS ───────────────────────────────────────────────── */}
        <section id="how" className="sec sec-peach border-b-2 border-border">
          <Motif kind="circuit" tone="rust" rotate={-6}
            className="right-[-3%] top-[8%] hidden h-[280px] w-[280px] lg:block" opacity={0.16} />
          <div className="mx-auto max-w-[1180px] px-6 py-24 md:px-10 md:py-32">
            <SectionHead
              eyebrow="How it works"
              lead="Three steps"
              accent="start to finish."
              sub="No tool-chaining, no parsing raw scanner output, no guessing which finding matters."
            />
            <ol className="mt-16 grid gap-7 md:grid-cols-3">
              {[
                {
                  icon: Terminal,
                  step: '01',
                  title: 'Point it at a domain',
                  body: 'Enter a host you are authorized to test and confirm authorization. ONUS refuses private ranges and unverified targets.',
                },
                {
                  icon: ScanLine,
                  step: '02',
                  title: 'Eight scanners run at once',
                  body: 'Recon, web, TLS, headers, OWASP, fingerprinting, CVEs and directory enumeration execute in parallel, not one after another.',
                },
                {
                  icon: FileText,
                  step: '03',
                  title: 'Get a prioritized report',
                  body: 'Findings are de-duplicated, re-verified, scored against CVSS v3.1, and written up in language a non-specialist can act on.',
                },
              ].map(({ icon: Icon, step, title, body }, i) => (
                // slight alternating tilt so the row reads as pinned-up cards
                // rather than a rigid grid
                <li
                  key={step}
                  className="brut press flex flex-col p-8"
                  style={{ rotate: `${[-1.3, 0.8, -0.6][i]}deg` }}
                >
                  <div className="flex items-center justify-between">
                    <span className="flex h-12 w-12 items-center justify-center rounded-[6px] border-2 border-border bg-lime">
                      <Icon className="h-[22px] w-[22px] text-ink" strokeWidth={2} />
                    </span>
                    {/* ink/20 read at 1.57:1 — below the 3:1 large-text floor. */}
                    <span className="font-mono text-[26px] font-bold text-ink-faint">{step}</span>
                  </div>
                  <h3 className="mt-6 text-[22px] font-bold leading-tight text-ink">{title}</h3>
                  <p className="mt-3 text-[15.5px] leading-relaxed text-ink-dim">{body}</p>
                </li>
              ))}
            </ol>
          </div>
        </section>

        {/* ── WHAT IT CHECKS ─────────────────────────────────────────────── */}
        <section id="checks" className="sec sec-cream border-b-2 border-border">
          <Motif kind="lockplate" tone="ink" rotate={7}
            className="right-[4%] top-[4%] hidden h-[210px] w-[210px] lg:block" opacity={0.11} />
          <div className="mx-auto max-w-[1180px] px-6 py-24 md:px-10 md:py-32">
            <SectionHead
              align="left"
              eyebrow="Coverage"
              lead="What ONUS actually"
              accent="looks at."
              sub="Every module is a real, industry-standard scanner, normalized into one report instead of eight incompatible outputs."
            />
            <div className="mt-16 grid gap-6 sm:grid-cols-2 lg:grid-cols-4">
              {modules.map((m, i) => (
                <article
                  key={m.id}
                  className={`brut press flex flex-col p-7 ${CARD_TINT[i % CARD_TINT.length]}`}
                >
                  <span className="flex h-11 w-11 items-center justify-center rounded-[6px] border-2 border-border bg-panel">
                    <ModuleIcon hint={m.icon_hint} className="h-5 w-5 text-ink" />
                  </span>
                  <h3 className="mt-5 text-[18px] font-bold leading-tight text-ink">{m.label}</h3>
                  <p className="mt-2.5 text-[14.5px] leading-relaxed text-ink-dim">{m.description}</p>
                </article>
              ))}
            </div>
          </div>
        </section>

        {/* ── WHY IT'S DIFFERENT ─────────────────────────────────────────── */}
        <section id="why" className="sec sec-butter border-b-2 border-border">
          <Motif kind="switchboard" tone="ink" rotate={-4}
            className="left-[-6%] top-[6%] hidden h-[210px] w-[210px] 2xl:block" opacity={0.11} />
          <div className="mx-auto max-w-[1180px] px-6 py-24 md:px-10 md:py-32">
            <SectionHead
              eyebrow="Why it matters"
              lead="A scan you can"
              accent="actually trust."
              sub="Most tools hand you a wall of raw output and a severity number you cannot audit. ONUS is built the other way around."
            />
            <div className="mt-16 grid gap-7 lg:grid-cols-3">
              {[
                {
                  icon: Gauge,
                  title: 'Scores are deterministic',
                  body: 'Every severity, CVSS score and priority is computed from the official CVSS v3.1 formula in code. Run the same scan twice and the numbers are byte-identical. The AI never produces a rating.',
                },
                {
                  icon: ShieldCheck,
                  title: 'Findings are re-verified',
                  body: 'Before anything is reported, ONUS passively re-observes each finding to check it still reproduces. Results are labelled confirmed, probable, or flagged for manual review, never quietly dropped.',
                },
                {
                  icon: FileText,
                  title: 'Written for humans',
                  body: 'Each finding gets a plain-English explanation of the real-world impact plus concrete remediation steps, so the people who have to fix it do not need a security background.',
                },
              ].map(({ icon: Icon, title, body }) => (
                <div key={title} className="brut press flex flex-col p-8">
                  <span className="flex h-12 w-12 items-center justify-center rounded-[6px] border-2 border-border bg-lilac">
                    <Icon className="h-[22px] w-[22px] text-ink" strokeWidth={2} />
                  </span>
                  <h3 className="mt-6 text-[21px] font-bold leading-tight text-ink">{title}</h3>
                  <p className="mt-3 text-[15.5px] leading-relaxed text-ink-dim">{body}</p>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* ── SECURITY & AUTHORIZATION ───────────────────────────────────── */}
        <section id="security" className="sec sec-mint border-b-2 border-border">
          <Motif kind="lockplate" tone="indigo" rotate={-9}
            className="left-[3%] top-[10%] hidden h-[230px] w-[230px] xl:block" opacity={0.12} />
          <div className="mx-auto max-w-[1180px] px-6 py-24 md:px-10 md:py-32">
            <div className="grid gap-16 lg:grid-cols-[0.95fr_1.05fr] lg:items-center">
              <div>
                <p className="signage text-[11px] text-accent">Security</p>
                <h2 className="display mt-5 text-[clamp(2.5rem,5.2vw,4.25rem)] text-ink">
                  Authorization is{' '}
                  <span className="accent-word relative inline-block">
                    not optional.
                    <Underline className="-bottom-2 left-0 h-3 w-full" />
                  </span>
                </h2>
                <p className="mt-7 max-w-[44ch] text-[16.5px] leading-relaxed text-ink-dim">
                  ONUS is a testing tool for systems you own or have written permission to
                  assess. Those limits are enforced in code, not left to a checkbox.
                </p>
                <a
                  href="#faq"
                  className="mt-9 inline-flex items-center gap-2 border-b-2 border-border pb-1 text-[16px] font-bold text-ink transition-colors hover:text-accent"
                >
                  Read how scans are governed
                  <ArrowRight className="h-4 w-4" strokeWidth={2.4} />
                </a>
              </div>

              <ul className="grid gap-5 sm:grid-cols-2">
                {[
                  { t: 'Explicit authorization', b: 'Every scan requires a confirmed authorization flag, logged with a timestamp and operator.' },
                  { t: 'Private ranges rejected', b: 'RFC 1918 addresses, loopback and localhost are refused before a job is ever queued.' },
                  { t: 'Non-destructive only', b: 'Active checks use read-only payloads. ONUS proves a weakness exists; it never weaponizes it.' },
                  { t: 'You choose where it runs', b: 'Self-hosted, every scan and the analysis that follows stay on infrastructure you control (the AI runs locally). On the hosted service, scanning and the deterministic scoring run on ours, but the plain-English write-ups are generated by a third-party model API, so findings text is sent there for that step.' },
                ].map(({ t, b }) => (
                  <li key={t} className="brut p-7">
                    <span className="flex h-10 w-10 items-center justify-center rounded-[6px] border-2 border-border bg-lime">
                      <Lock className="h-[18px] w-[18px] text-ink" strokeWidth={2.2} />
                    </span>
                    <h3 className="mt-5 text-[17px] font-bold leading-tight text-ink">{t}</h3>
                    <p className="mt-2.5 text-[14.5px] leading-relaxed text-ink-dim">{b}</p>
                  </li>
                ))}
              </ul>
            </div>
          </div>
        </section>

        {/* ── FAQ ────────────────────────────────────────────────────────── */}
        <section id="faq" className="sec sec-lilac border-b-2 border-border">
          <div className="mx-auto max-w-[900px] px-6 py-24 md:py-32">
            <h2 className="display text-center text-[clamp(2.75rem,6vw,4.5rem)] text-ink">
              Questions, <span className="accent-word">answered.</span>
            </h2>
            <div className="mt-14 space-y-4">
              {([
                {
                  q: 'Do I need a security background to use it?',
                  a: 'No. Every finding is written twice: a plain-English explanation of what it means and why it matters, and a set of concrete remediation steps for whoever implements the fix.',
                },
                {
                  q: 'What can I scan?',
                  a: 'Any domain or public IP you own or have written authorization to test. ONUS rejects private ranges and localhost outright, and full active scans require proving control of the target first.',
                },
                {
                  q: 'Where does my scan data go?',
                  a: 'That depends on how you run it. Self-hosted, scanning and analysis both execute on your own infrastructure and nothing about your targets leaves it — the AI runs locally via Ollama. On the hosted service at tryonus.tech, scanning and the severity/CVSS scoring run on our infrastructure, but the plain-English descriptions are generated by a third-party model API, so findings text — titles, short evidence snippets, and the target hostname — is sent there for that step only. The scoring is computed locally and is identical either way; only the narrative generation differs.',
                },
                {
                  q: 'How is the severity score calculated?',
                  a: 'From the official CVSS v3.1 base-score formula, implemented in code with a per-finding vector. The language model only writes prose. It never sets or overrides a number.',
                },
                {
                  q: 'How long does a scan take?',
                  a: 'The eight modules run in parallel rather than in sequence. Most assessments finish in minutes; timing depends on target size, latency and whether rate limiting is in play.',
                },
                {
                  q: 'Can I self-host it?',
                  a: (
                    <>
                      Yes. ONUS runs entirely on your own hardware via Docker Compose, with no
                      outbound dependencies at scan time. The source is on{' '}
                      <a
                        href="https://github.com/maverickaayush/ONUS"
                        target="_blank"
                        rel="noopener noreferrer"
                        className="font-semibold text-accent underline"
                      >
                        github.com/maverickaayush/ONUS
                      </a>
                      . A hosted tier is available if you would rather not operate it yourself.
                    </>
                  ),
                },
              ] as Array<{ q: string; a: React.ReactNode }>).map(({ q, a }) => (
                <details key={q} className="brut group px-7 py-6 [&_summary::-webkit-details-marker]:hidden">
                  <summary className="flex cursor-pointer list-none items-center justify-between gap-6 text-[18px] font-bold text-ink">
                    {q}
                    <ChevronDown
                      className="h-5 w-5 shrink-0 transition-transform group-open:rotate-180"
                      strokeWidth={2.4}
                    />
                  </summary>
                  <p className="mt-4 text-[15.5px] leading-relaxed text-ink-dim">{a}</p>
                </details>
              ))}
            </div>
          </div>
        </section>

        {/* ── CLOSING CTA ────────────────────────────────────────────────── */}
        <section className="sec sec-cream border-b-2 border-border">
          <div className="relative mx-auto max-w-[900px] px-6 py-28 text-center md:py-36">
            <h2 className="display mx-auto max-w-[18ch] text-[clamp(2.75rem,6.5vw,5rem)] text-ink">
              Know where you{' '}
              <span className="accent-word relative inline-block">
                <Sunburst className="left-[54%] top-1/2 h-[215%] w-[136%] -translate-x-1/2 -translate-y-1/2" />
                <span className="relative">stand.</span>
              </span>
            </h2>

            <div className="mt-11 flex flex-col items-center justify-center gap-4 sm:flex-row">
              <BrutLink href="/sign-up" tint="bg-lime" size="lg">
                Create a free account
                <ArrowRight className="h-[18px] w-[18px]" strokeWidth={2.4} />
              </BrutLink>
              <BrutLink href="/sign-in" tint="bg-panel" size="lg">
                Sign in
              </BrutLink>
            </div>

            {/* Required closing copy — the final paragraph on the page. */}
            <p className="mx-auto mt-16 max-w-[66ch] text-left text-[16.5px] leading-[1.8] text-ink-dim sm:text-center">
              ONUS helps you uncover vulnerabilities in your website, understand their real
              impact in plain English, and fix them with clear, prioritized guidance. It
              combines trusted security scanners into one workflow so both technical teams
              and non-security users can act on the results with confidence.
            </p>
          </div>
        </section>

        <SiteFooter />
      </div>
    </div>
  )
}

/* ── Pieces ─────────────────────────────────────────────────────────────── */

function SiteNav() {
  const [open, setOpen] = useState(false)
  const links = [
    ['How it works', '#how'],
    ['Coverage', '#checks'],
    ['Why ONUS', '#why'],
    ['Security', '#security'],
    ['FAQ', '#faq'],
  ] as const

  return (
    <header className="sticky top-0 z-50 border-b-2 border-border bg-canvas">
      <div className="mx-auto flex max-w-[1180px] items-center justify-between gap-6 px-6 py-4 md:px-10">
        <Link href="/" className="flex shrink-0 items-center gap-2.5" aria-label="ONUS home">
          <span className="flex h-9 w-9 items-center justify-center rounded-[6px] border-2 border-border bg-lime">
            <OnusMark className="h-[18px] w-[18px] text-ink" />
          </span>
          <span className="text-[20px] font-bold tracking-tight text-ink">ONUS</span>
        </Link>

        <nav className="hidden items-center gap-8 lg:flex">
          {links.map(([label, href]) => (
            <a
              key={href}
              href={href}
              className="text-[15px] font-medium text-ink-dim transition-colors hover:text-ink"
            >
              {label}
            </a>
          ))}
        </nav>

        <div className="flex items-center gap-2.5">
          <Link
            href="/sign-in"
            className="hidden rounded-[6px] px-3 py-2 text-[15px] font-semibold text-ink transition-colors hover:text-accent sm:block"
          >
            Sign in
          </Link>
          <BrutLink href="/sign-up" tint="bg-lime">
            Sign up
          </BrutLink>
          <button
            type="button"
            onClick={() => setOpen((v) => !v)}
            aria-expanded={open}
            aria-label="Toggle navigation"
            className="flex h-10 w-10 items-center justify-center rounded-[6px] border-2 border-border bg-panel lg:hidden"
          >
            <ChevronDown
              className={`h-4 w-4 text-ink transition-transform ${open ? 'rotate-180' : ''}`}
              strokeWidth={2.4}
            />
          </button>
        </div>
      </div>

      {open && (
        <nav className="border-t-2 border-border bg-panel px-6 py-3 lg:hidden">
          {links.map(([label, href]) => (
            <a
              key={href}
              href={href}
              onClick={() => setOpen(false)}
              className="block py-2.5 text-[15px] font-medium text-ink-dim hover:text-ink"
            >
              {label}
            </a>
          ))}
          {/* The header's "Sign in" is `hidden sm:block`, so below 640px it
              vanished and the menu carried section anchors only: a phone user
              had no way to sign in without scrolling to the closing CTA. */}
          <Link
            href="/sign-in"
            onClick={() => setOpen(false)}
            className="mt-1 block border-t-2 border-border py-3 text-[15px] font-bold text-ink"
          >
            Sign in
          </Link>
        </nav>
      )}
    </header>
  )
}

function SiteFooter() {
  const cols: Array<[string, Array<[string, string]>]> = [
    ['Product', [['Start a scan', '/scan/new'], ['Your scans', '/scans'], ['Sign up', '/sign-up'], ['Sign in', '/sign-in']]],
    ['Learn', [['How it works', '#how'], ['Coverage', '#checks'], ['Why ONUS', '#why'], ['FAQ', '#faq']]],
    ['Trust', [['Security', '#security'], ['Responsible use', '#security'], ['Self-hosting', '#faq']]],
  ]
  return (
    <footer className="sec sec-cream">
      <div className="mx-auto max-w-[1180px] px-6 py-20 md:px-10">
        <div className="grid gap-12 md:grid-cols-[1.4fr_repeat(3,1fr)]">
          <div>
            <div className="flex items-center gap-2.5">
              <span className="flex h-9 w-9 items-center justify-center rounded-[6px] border-2 border-border bg-lime">
                <OnusMark className="h-[18px] w-[18px] text-ink" />
              </span>
              <span className="text-[20px] font-bold tracking-tight text-ink">ONUS</span>
            </div>
            {/* Deliberately no descriptive paragraph here: the brief requires the
                closing CTA copy to be the final paragraph on the page, so the
                footer stays navigational (headings, links, and spans only). */}
          </div>

          {cols.map(([title, items]) => (
            <div key={title}>
              <h3 className="signage text-[10.5px] text-ink-faint">{title}</h3>
              <ul className="mt-5 space-y-3">
                {items.map(([label, href]) => (
                  <li key={label + href}>
                    <Link
                      href={href}
                      className="text-[14.5px] text-ink-dim transition-colors hover:text-ink"
                    >
                      {label}
                    </Link>
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </div>

        <div className="mt-16 flex flex-col items-start justify-between gap-3 border-t-2 border-border pt-7 sm:flex-row sm:items-center">
          <span className="font-mono text-[13px] text-ink-faint">
            © {new Date().getFullYear()} ONUS · Authorized assessments only
          </span>
          <span className="font-mono text-[13px] text-ink-faint">
            Scanning without permission is illegal.
          </span>
        </div>
      </div>
    </footer>
  )
}

function SectionHead({
  eyebrow,
  lead,
  accent,
  sub,
  align = 'center',
}: {
  eyebrow: string
  lead: string
  accent: string
  sub: string
  align?: 'center' | 'left'
}) {
  const centered = align === 'center'
  return (
    <div className={centered ? 'mx-auto max-w-[44ch] text-center' : 'max-w-[52ch]'}>
      <p className="signage text-[11px] text-accent">{eyebrow}</p>
      <h2 className="display mt-5 text-[clamp(2.5rem,5.6vw,4.25rem)] text-ink">
        {lead}{' '}
        <span className="accent-word relative inline-block">
          <span className="relative">{accent}</span>
        </span>
      </h2>
      <p className="mt-6 text-[16.5px] leading-relaxed text-ink-dim">{sub}</p>
    </div>
  )
}

function Badge({ children, tint }: { children: React.ReactNode; tint: string }) {
  return (
    <span
      className={`inline-flex items-center gap-2 rounded-full border-2 border-border px-4 py-1.5 text-[13.5px] font-semibold text-ink ${tint}`}
      style={{ boxShadow: 'var(--shadow-hard)' }}
    >
      {children}
    </span>
  )
}

function BrutLink({
  href,
  children,
  tint = 'bg-panel',
  size = 'md',
}: {
  href: string
  children: React.ReactNode
  tint?: string
  size?: 'md' | 'lg'
}) {
  return (
    <Link
      href={href}
      className={`press inline-flex items-center justify-center gap-2 rounded-[6px] border-2 border-border font-bold text-ink ${tint} ${
        size === 'lg' ? 'px-8 py-4 text-[16.5px]' : 'px-4 py-2 text-[15px]'
      }`}
      style={{ boxShadow: 'var(--shadow-hard-lg)' }}
    >
      {children}
    </Link>
  )
}

// A static, honest illustration of the product surface — the shape of the
// report a scan produces. Not live data and not a fabricated metric: the panel
// is labelled "sample" in its own chrome.
function ScanPreview() {
  const rows: Array<[string, string, string]> = [
    ['Critical', 'bg-crit', '2'],
    ['High', 'bg-high', '5'],
    ['Medium', 'bg-med', '8'],
    ['Low', 'bg-low', '4'],
  ]
  return (
    <div className="brut mx-auto mt-20 max-w-[880px] overflow-hidden p-0">
      <div className="flex items-center gap-2 border-b-2 border-border bg-raised-2 px-5 py-3">
        <span className="h-3 w-3 rounded-full border-2 border-border bg-crit" />
        <span className="h-3 w-3 rounded-full border-2 border-border bg-high" />
        <span className="h-3 w-3 rounded-full border-2 border-border bg-lime" />
        <span className="ml-2 font-mono text-[12.5px] text-ink-dim">
          onus · assessment report · sample
        </span>
      </div>
      <div className="grid gap-px bg-border sm:grid-cols-4">
        {rows.map(([label, tint, n]) => (
          <div key={label} className="bg-panel px-5 py-7 text-center">
            <span className={`mx-auto block h-2.5 w-12 rounded-full border-2 border-border ${tint}`} />
            <p className="tnum mt-4 font-mono text-[34px] font-bold leading-none text-ink">{n}</p>
            <p className="signage mt-2.5 text-[10px] text-ink-faint">{label}</p>
          </div>
        ))}
      </div>
      <div className="flex flex-wrap items-center justify-between gap-3 border-t-2 border-border px-5 py-4">
        <span className="text-[14.5px] text-ink-dim">
          Every finding: CVSS v3.1 score, evidence, and remediation steps.
        </span>
        <span className="keycap">↵</span>
      </div>
    </div>
  )
}
