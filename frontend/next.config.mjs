/** @type {import('next').NextConfig} */
const nextConfig = {
  output: 'standalone',
  // Production build enforces types (the app typechecks clean). A regression
  // that introduces a type error should fail the build, not ship silently.
  typescript: {
    ignoreBuildErrors: false,
  },
  // The circular badge that appeared bottom-left in every screenshot was the
  // Next.js dev-tools indicator (framework-injected, dev-only, never in prod and
  // never in this codebase) — not an account avatar. Disabled so the rail is
  // clean in dev too.
  devIndicators: false,
  images: {
    unoptimized: true,
  },
  async headers() {
    // Content-Security-Policy. Ships REPORT-ONLY first (CSP_ENFORCE=false):
    // report-only never blocks, so it can't break GA4/Vercel analytics or the
    // app's inline styles — it just reports what a strict policy WOULD catch.
    // Verify zero violations in the console across every page, then set
    // CSP_ENFORCE=true (one flag) to switch the header to enforcing.
    //
    // 'unsafe-inline' on script-src is required by Next's App Router without a
    // nonce (hydration data ships in inline <script> tags); nonce-based CSP is
    // the larger follow-up. style-src 'unsafe-inline' covers the UI's inline
    // styles. Third-party allowances are exactly GA4 (googletagmanager /
    // google-analytics) + Vercel Analytics (va.vercel-scripts.com); everything
    // else is 'self'. connect-src stays 'self' for the same-origin /api proxy.
    const csp = [
      "default-src 'self'",
      "script-src 'self' 'unsafe-inline' https://www.googletagmanager.com https://va.vercel-scripts.com",
      "style-src 'self' 'unsafe-inline'",
      "img-src 'self' data: blob: https://www.google-analytics.com https://*.google-analytics.com https://*.googletagmanager.com",
      "font-src 'self' data:",
      "connect-src 'self' https://www.google-analytics.com https://*.google-analytics.com https://*.analytics.google.com https://*.googletagmanager.com https://va.vercel-scripts.com",
      "frame-ancestors 'none'",
      "base-uri 'self'",
      "form-action 'self'",
      "object-src 'none'",
    ].join('; ')
    // ponytail: enforce is a single env flag flip, not a code change — set
    // CSP_ENFORCE=true once report-only comes back clean.
    const cspHeaderKey = process.env.CSP_ENFORCE === 'true'
      ? 'Content-Security-Policy'
      : 'Content-Security-Policy-Report-Only'
    return [
      {
        source: '/:path*',
        headers: [
          { key: cspHeaderKey, value: csp },
          { key: 'X-Frame-Options', value: 'DENY' },
          { key: 'X-Content-Type-Options', value: 'nosniff' },
          { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
          { key: 'Permissions-Policy', value: 'camera=(), microphone=(), geolocation=()' },
        ],
      },
    ]
  },
  async rewrites() {
    // Same-origin proxy: the browser only ever calls /api/* on this origin;
    // Next.js rewrites it server-side to the FastAPI backend. In Docker,
    // NEXT_INTERNAL_API_URL=http://backend:8000. Native dev falls back to
    // localhost:8000. Mirrors the existing frontend exactly and is what keeps
    // requests inside the backend's hardcoded CORS allowlist.
    const apiBase = process.env.NEXT_INTERNAL_API_URL || 'http://localhost:8000'
    return [
      {
        source: '/api/:path*',
        destination: `${apiBase}/api/:path*`,
      },
    ]
  },
}

export default nextConfig
