# Deployment modes and network needs

What ONUS needs from the network when you build it, when you run it, and when
you turn on optional services. Checked on 2027-01-01 at commit `a916712`
(x86_64 Linux, Docker 29.10.2, Compose 5.8.1).

**Short version:** ONUS cannot be built offline. Once the images exist, the scan
pipeline can complete with no outbound network, with fewer data sources and with
the limits below. It does not scan targets on a private (RFC 1918) LAN.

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
| Run, self-hosted defaults, prebuilt images, local test fixture | Not required for a scan to complete | Verified in a test-only setup; see [Private addresses](#private-addresses) |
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
When Amass exits non-zero, is missing, times out, or raises, `scan_recon()`
keeps findings from all other sources, emits an informational
`coverage_unavailable` finding for Amass, and returns `status: "partial"` with
an `error` summary instead of reporting full success.

Nuclei templates, the CVE knowledge in them, and the other bundled tools are as
old as the image. Updating them means rebuilding with network access.

### Private addresses

ONUS refuses targets that are, or resolve to, private, loopback, link-local or
other reserved addresses. In the test, a hostname resolving to a Docker
`172.x` address made all eight modules fail with `SsrfBlocked` and the scan
paused for an operator decision. No setting turns this off.

So an isolated network using ordinary private addressing cannot be scanned. The
successful run above used a test-only arrangement to get a local fixture past
this guard. It is not a supported setup, so it is not described here.

## How this was checked

The run used the six default services on a Docker network marked
`internal: true`, with `zap` limited to 2 GB instead of 4 GB for the test
machine. The scan was started and read through the API from inside the backend
container.

To start the stack with no outbound network, build the images first with network
access, then save this as `offline.yml`:

```yaml
networks:
  default:
    internal: true
services:
  backend:
    ports: !reset []
  frontend:
    ports: !reset []
```

**Prerequisites for the command below:**

- The images are already built or pulled, with the
  [worker dependency issue](#before-you-start-the-worker-on-this-commit)
  addressed in them. The command assumes this and neither builds nor pulls.
- The Subfinder config file exists. Create it with the `cp` step for
  `provider-config.yaml` in the
  [README quick start](../README.md#quick-start).

```bash
docker compose -f docker-compose.yml -f offline.yml up -d --no-build --pull never
```

From the worker, confirm that `curl https://example.com` and `curl http://1.1.1.1`
fail.

Without the `!reset` lines, the `3000:3000` and `8000:8000` mappings are inherited
from `docker-compose.yml`. Docker 29.10.2 did not open those host ports on an
internal network, but do not rely on that on other versions. Neither setting cuts
the host off: it can still connect to a container's IP address on that network.

## Not covered

- A physically disconnected host, including moving images to it with
  `docker save` and `docker load`.
- Browser use of the UI during an offline run.
- A working host Ollama, the XSS browser verifier, authenticated scans, the
  practice-target profile and `docker-compose.prod.yml`.
- IPv6, arm64 and other operating systems.
