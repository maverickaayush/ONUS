# Re-skin follow-ups

Carried over from the Direction C ("Printed Field Manual") re-skin. Nothing here
is a known-broken behaviour: these are things that were **not verified**, so they
should not be assumed working.

## Blocked on the maintainer

- **OAuth round-trip.** Callback URLs being registered:
  `http://localhost:3002/api/auth/{google,github}/callback`, plus
  `http://localhost:3002` as a Google JavaScript origin. Both derive from
  `settings.APP_URL`, so production needs the `https://tryonus.tech` equivalents.
  Testable as soon as those are live.
- **clinkl.in domain verification.** Needed for the high-host-count topology
  test: the 40-host case is currently proven with synthetic data only, because
  a full scan (the mode that runs subdomain enumeration) requires proving
  control of the target. Flow is meta tag or `/.well-known/onus-challenge.txt`,
  driven from the Target Clearance modal on /scan/new.
- **Failed / cancelled scan states + the operator decision modal.** THIS HAS NOW
  SLIPPED THREE PASSES. To be given a pass of its own once tenancy is settled.
  Reaching it needs a module to report failed/timeout so the scan parks at
  `awaiting_user_decision` (CLAUDE.md 4.3b) - e.g. point a scan at a host that
  times out every module. Retry / Continue / Cancel are all still unexercised
  post-re-skin.

## Not verified — needs a later pass

- **Failed / cancelled scan states.** The verification scan completed cleanly, so
  the `failed` and `cancelled` renderings on `/scans` and `/scan/[id]/status`
  were never exercised against a real backend. Reproduce by killing the worker
  mid-scan, or by pointing a scan at a host that times out every module.
- **Operator decision modal** (`components/decision-modal.tsx`). Only reachable
  when a module reports `failed`/`timeout` and the scan parks at
  `awaiting_user_decision` (CLAUDE.md 4.3b). Never triggered. Retry / Continue /
  Cancel are all unexercised post-re-skin.
- **OAuth round-trip.** Both providers are configured and the buttons render and
  point at `/api/auth/{provider}/login`, but no Google or GitHub sign-in was
  completed end to end. Needs real provider credentials and a registered
  callback URL.
- **WebKit / mobile-safari: PERMANENTLY UNVERIFIED LOCALLY.** Decided, not
  outstanding. The binary installs but cannot launch (`browserType.launch: Host
  system is missing dependencies`, wants `libevent-2.1-7t64` et al via
  `sudo npx playwright install-deps`). A root escalation was judged not worth
  it. All 52 mobile-safari results are launch failures carrying zero product
  signal, so do not read them as regressions. Chromium, Firefox and
  mobile-chrome all pass. Re-evaluate only if Safari-specific breakage is
  reported in the wild.

## Open regression, not yet fixed

- **OAuth success lands on the marketing page.** `backend/routers/auth.py`
  `oauth_callback()` ends with `RedirectResponse(f"{front}/")`. That was the scan
  form before the re-skin; `/` is now the public landing, so a user who signs in
  with Google or GitHub is dropped on marketing instead of the app. Password
  sign-in is unaffected (it uses the frontend's own `nextTarget()`, already fixed
  to `/scan/new`). One-line backend change, deliberately not made: this pass was
  frontend-only and it is outside the agreed scope.

## Known flake, not chased

- **/scans axe `color-contrast: 1 node`, seen once, never reproduced.** One
  capture run reported it; five subsequent runs (including with an
  animation-settle wait, and a standalone axe run) came back clean. Working
  theory: axe sampled while the table still showed the loading row rather than
  the settled empty state, so it measured a mid-fade colour - the same class of
  false positive that caused the phantom Firefox contrast failures fixed in the
  Part E pass. Recorded rather than chased; re-open only if it recurs.

## Owed

- **Commit grouping proposal still owed.** Covers re-skin through Part D-2,
  ~62 files. Needed before Part 3/4 (public-repo push and the tryonus.tech
  deploy), so the work can land as separable, cherry-pickable commits rather
  than one undifferentiated blob.

## Backlog

- **Add a `host` field to findings (backend).** `GET /api/scan/{id}/findings`
  returns no host/target identifier, so the report topology's click-to-filter is
  a text match over `title + evidence` rather than a real join (see
  `components/recon-topology.tsx`). It works because recon happens to name the
  host in the title, but it silently misses any finding that concerns a host
  without repeating its name. Carrying `target` through from the normalized
  finding schema (CLAUDE.md 4.3, where it already exists) into the API response
  would make the join exact and let node tint be driven by real attribution
  rather than a heuristic.

## Known, deliberately not fixed

- **SSRF: subprocess-tool DNS-rebinding TOCTOU residual (finding H1).** The H1
  fix (`backend/net_guard.py`) pins the validated IP per connection for every
  client ONUS controls directly (`requests`-based modules + `ssl_tls`'s raw
  socket), so those are rebinding-safe. The subprocess tools — nmap, nuclei,
  ffuf, subfinder, amass, naabu, httpx, katana, testssl, sslscan, whatweb,
  wafw00f, and ZAP — resolve DNS themselves at connect time and cannot be
  IP-pinned from Python, so they are protected only by the dispatch-time gate
  (`dispatch.py`'s `assert_public_host`, which resolves + rejects non-public
  targets before a module runs). That leaves a resolve→connect TOCTOU window:
  a host that passes the gate as public but rebinds to a private/metadata IP
  before the tool's own lookup would not be re-checked. Low risk (the attacker
  must control authoritative DNS for a target the operator submitted, and the
  window is seconds), and it is unchanged from pre-fix behaviour for those
  tools — the gate is strictly an improvement. Closing it fully means teaching
  each tool to target-by-IP-with-a-Host-override (most CLIs don't support this
  cleanly), or routing all scan egress through a validating forward proxy that
  re-checks every connection — a much larger change, correctly out of scope for
  the H1 hotfix. Documented in `net_guard.py`'s module docstring; logged here so
  it doesn't live only in a code comment.
- **Admin pages** (`app/admin/**`, `lib/admin-api.ts`) call six `/api/admin/*`
  endpoints that the backend does not implement; all return 404. Untracked local
  WIP, left alone pending a decision on whether the admin surface ships.
- **e2e: hosted-queue spec** asserts a "waiting for capacity" banner behind
  `HOSTED_QUEUE_ENABLED`, which defaults off and is not deployed.
- **e2e: `@real` smoke journey** needs a live end-to-end scan; excluded from the
  normal run.

## Test data hygiene

**No seeded or test account may reach a promoted database.** The Part D/E passes
created `e2e.operator@example.com` in local Postgres to exercise real
authenticated flows. Local-only fixtures like this must be deleted before any
dump, restore, or promotion of a local DB toward staging or production, and must
never be created directly against a shared environment. Note that the `users`
row is FK-referenced by `scans.user_id`, so its scans have to be removed first.

## Verified working (for contrast, so this list is not misread)

Sign up + OTP + sign in + session persistence, scan submission and its
validation guardrails, live scan status polling, report dashboard, PDF export,
scans list with filters and pagination, 404 handling. axe (serious/critical) is
clean on every page and there is zero horizontal overflow at 390/768/1440/1920.
