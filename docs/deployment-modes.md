# Deployment modes and network needs

What ONUS needs from the network when you build it, when you run it, and when
you turn on optional services. Checked on 2027-01-01 at commit `a916712`
(x86_64 Linux, Docker 29.10.2, Compose 5.8.1).

**Short version:** ONUS cannot be built offline. Once the images exist, a scan of
a local target completes with no outbound network, with fewer data sources and
with the limits below. It is not a drop-in scanner for a private (RFC 1918) LAN.

The labels in the tables mean:

- **Verified:** observed in the test described under [How this was checked](#how-this-was-checked).
- **From code:** read from the Dockerfiles or source, not exercised.
- **Not verified:** not tested. Do not rely on it.

## Before you start: the worker on this commit

The worker does not start from a fresh build of `a916712`, online or offline.
`celery==5.3.6` does not pin `kombu` tightly, so pip installs `kombu` 5.7.0,
which rejects the pinned `redis==5.0.4`:

```text
kombu.exceptions.VersionMismatch: Redis transport requires redis-py versions 6.1.0 or later. You have 5.0.4
```

Every runtime result below was obtained with `kombu` 5.6.2 installed on top of
the built backend and worker images (`pip install "kombu<5.7"`). That step needs
network access, so it belongs to the build.

## Matrix

| Mode | Outbound network | Status |
|---|---|---|
| Build images from source | Required | Verified that it fails without it |
| Run, self-hosted defaults, prebuilt images, local target | Not required for a scan to complete | Verified, with the limits below |
| Run, target on a private or loopback address | Not relevant: the scan is rejected | Verified (private address) |
| Scan a public internet target | Required, to reach the target | From code |
| AI prose from host Ollama | None beyond the host; installing and pulling the model needs network | Not verified. The fallback without Ollama is verified |
| `LLM_PROVIDER=github` | Required (GitHub Models; finding text leaves your network) | Offline fallback to rule-based text verified; online use not verified |
| `SCANNER_BACKEND=modal` | Required | Offline failure verified (module reports `failed`); online use not verified |
| Hosted features: OAuth, SMTP email | Required | Not verified |
| Google Analytics (`NEXT_PUBLIC_GA_ID`) | Required from the browser | Not verified. Unset by default |

## Build time

With `--network=none` and no build cache, the backend build stops at the first
`apt-get` step and the frontend build fails because `npm ci` cannot fetch
packages. With dependencies already installed, `next build` still fails without
network because `next/font/google` downloads three fonts from
`fonts.googleapis.com`. All three observations are verified.

The full set of sources the build uses (from code):

- `public.ecr.aws` for the Python and Node base images.
- Docker Hub for `postgres:16-alpine`, `redis:7-alpine` and `zaproxy/zap-stable`.
- Debian repositories, including `bookworm-backports`.
- PyPI, the npm registry and RubyGems.
- The Playwright browser download.
- GitHub: testssl.sh, Nikto, WhatWeb, release binaries, SecLists wordlists and
  Nuclei templates.
- Google Fonts.

The Nuclei template step ends in `|| true`, so a build that cannot fetch
templates can still succeed (from code). Check the image before taking it to an
offline host.

## Runtime without outbound network

Verified with all six default services on a Docker network marked
`internal: true`, scanning a local nginx fixture over HTTP and HTTPS:

- All six services ran (with the `kombu` change above).
- All eight modules reported `complete`, and the PDF report was generated.
- Without Ollama, descriptions came from the rule-based fallback.
- The frontend served `/`, `/scan/new` and the `/api` proxy. Fonts are inside the
  built image.

**A `complete` module does not mean every tool in it had its data.** These lose
their external sources and the module still reports success:

| Tool | Offline behaviour observed |
|---|---|
| WHOIS | Cannot resolve the WHOIS server. No WHOIS findings |
| subfinder | Exits 0 with 0 subdomains |
| amass | Passive enumeration with corrected flags fails: `unable to build the pool of untrusted resolvers` |
| ZAP | Logs an error because the add-on update check cannot reach `cfu.zaproxy.org`, then runs |
| Nikto | Reports that the update check failed, then scans (run by hand against the HTTP fixture) |

Separately from networking, the `amass` in this image rejects the `-json` flag
that `backend/tasks/recon.py` passes, so that step yields nothing even online.

Nuclei templates, the CVE knowledge in them, and the other bundled tools are as
old as the image. Updating them means rebuilding with network access.

### Private addresses

ONUS refuses targets that are, or resolve to, private, loopback, link-local or
other reserved addresses. In the test, a hostname resolving to a Docker
`172.x` address made all eight modules fail with `SsrfBlocked` and the scan
paused for an operator decision. No setting turns this off.

So an isolated network using ordinary private addressing cannot be scanned. The
successful run above used an internal Docker network numbered from a public
range (`11.25.25.0/24`) purely so that the local fixture passed the guard. That
is a test device, not a recommendation.

## How this was checked

Save this as `offline.yml`. The subnet must not overlap anything your host needs
to reach:

```yaml
networks:
  default:
    name: onus-offline
    internal: true
    ipam:
      config:
        - subnet: 11.25.25.0/24
services:
  zap:
    mem_limit: 2g   # lowered from 4g for the test machine
```

Build the images first with network access, then:

```bash
docker compose -f docker-compose.yml -f offline.yml up -d --no-build --pull never
```

From the worker, confirm that `curl https://example.com` and `curl http://1.1.1.1`
fail. Attach a target you own to `onus-offline` with a dotted network alias
(the test used a small nginx container with a self-signed certificate).

An internal network publishes no host ports, so the browser cannot reach the UI
in this setup. The scan was started and read through the API from inside the
backend container:

```bash
docker compose -f docker-compose.yml -f offline.yml exec backend \
  curl -X POST http://localhost:8000/api/scan \
  -H 'Content-Type: application/json' \
  -d '{"domain":"<your-target-alias>","authorized":true}'
```

## Not covered

- A physically disconnected host, including moving images to it with
  `docker save` and `docker load`.
- Browser use of the UI during an offline run.
- A working host Ollama, the XSS browser verifier, authenticated scans, the
  practice-target profile and `docker-compose.prod.yml`.
- IPv6, arm64 and other operating systems.
