# Quick Reference — VAPT Tool

Fast lookup for an already-oriented contributor. For deeper reasoning on
scanner timing/flags, AI tuning, and the Docker setup, see the other files
in this `docs/` folder.

---

## Architecture (one line)

```
domain → [recon | webscan | ssl_tls | headers | owasp | tech_fingerprint | nuclei | enumeration] (parallel, Celery)
       → any module failed/timed out? → pause at awaiting_user_decision (operator retry/continue/cancel, ARCHITECTURE.md §4.3b)
       → aggregator (dedup + OWASP-map + sort)
       → confidence verification (passive re-observation, §4.4b)
       → deterministic CVSS scoring (§4.5)
       → Ollama (Qwen 2.5 7B) AI analysis
       → WeasyPrint PDF + PostgreSQL
       → dashboard / PDF download
```

8 scanning modules run **in parallel** via a Celery `group`, gated by a
`chord` callback (`aggregate_and_analyse`) that fires once all 8 complete.

---

## Run commands

### Docker (full stack)
```bash
cp .env.example .env
cp backend/subfinder-config/provider-config.yaml.example backend/subfinder-config/provider-config.yaml
docker compose up -d
docker compose ps                  # check health
docker compose logs -f backend worker
```

### Native dev — prerequisites & env
No paid services are required. Start or install locally:
- **PostgreSQL 16** reachable at `DATABASE_URL` (default `postgresql://vapt:vapt_secure_2025@localhost:5432/vapt`)
- **Redis 7** reachable at `REDIS_URL` (default `redis://localhost:6379/0`; check with `redis-cli ping` → `PONG`)
- **Python 3.11+** (matching CI) and **Node.js 22.22.2+** (matching CI)
- **Ollama** (optional — without it, `ollama_client.py` falls back to rule-based templates)

If you use `.env.example`, change `OLLAMA_URL` from `http://host.docker.internal:11434` to `http://localhost:11434` for native runs (and if you change `POSTGRES_PASSWORD`, also set `DATABASE_URL` to match). The default `docker-compose.yml` does not publish PostgreSQL or Redis ports to the host; use `docker-compose.native.yml` to bind them on `127.0.0.1`:

```bash
cp .env.example .env
docker compose -f docker-compose.yml -f docker-compose.native.yml up -d postgres redis
```

`backend/config.py` reads `.env` from the current working directory, so export root `.env` (`set -a && source .env && set +a`) before running `alembic`, `uvicorn`, or `celery` so all three read the same values. Leave `ZAP_URL` unset natively to use a local ZAP daemon per scan (Docker sets `ZAP_URL=http://zap:8090`).

### Native dev — backend
```bash
pip install -r backend/requirements-dev.txt   # includes -r requirements.txt
set -a && source .env && set +a               # run from repo root
cd backend
uvicorn main:app --reload --port 8000         # http://localhost:8000/api/health
```

### Native dev — Celery worker
```bash
set -a && source .env && set +a               # run from repo root
cd backend
celery -A tasks.celery_app worker --loglevel=info -c 5
```

> **Worker dependency note:** `celery==5.3.6` can resolve `kombu==5.7.0`, which fails against the pinned `redis==5.0.4` with a `VersionMismatch` error. The native smoke test required a compatible Kombu version (`kombu<5.5`, specifically `kombu==5.4.2`) in the scratch venv to start the worker; see the [deployment guide's worker dependency note](deployment-modes.md#before-you-start-the-worker-on-this-commit) for details.

### Native dev — frontend
```bash
cd frontend
npm ci
npm run dev          # http://localhost:3002 (next dev -p 3002; Docker uses :3000)
```

`frontend/next.config.mjs` proxies `/api/*` server-side to `NEXT_INTERNAL_API_URL` (default `http://localhost:8000` natively; `http://backend:8000` in Docker). Run checks with `npm run typecheck`, `npm test`, and `npm run build` in `frontend/`.

### Ollama (optional)
```bash
ollama serve                       # if not already running as a service
ollama pull qwen2.5:7b
ollama list                        # confirm model is present
curl http://localhost:11434/api/tags
```

### Database migrations
```bash
cd /path/to/ONUS                   # repo root — alembic.ini lives here
set -a && source .env && set +a
alembic upgrade head
alembic revision --autogenerate -m "description"
```

### Native troubleshooting

| Symptom | Cause & fix |
|---|---|
| `redis-cli ping` fails or Celery hangs on startup | Redis is not running, its port is unpublished, or `REDIS_URL` does not match. Start local Redis (or `docker compose -f docker-compose.yml -f docker-compose.native.yml up -d redis`) and confirm `REDIS_URL=redis://localhost:6379/0`. |
| `alembic upgrade head` cannot connect or tables are missing | PostgreSQL is not running, its port is unpublished, `DATABASE_URL` does not match, or Alembic was run outside the repo root. Start Postgres with `docker-compose.native.yml` (if using Compose), export root `.env`, and run `alembic upgrade head` from the repo root where `alembic.ini` and `migrations/` live. |
| Backend ignores values in root `.env` | `backend/config.py` loads `env_file=".env"` relative to CWD. Run `set -a && source .env && set +a` from the repo root before entering `backend/` for `uvicorn` or `celery`. |
| Ollama connection error (`host.docker.internal` unresolved) | `.env.example` sets `OLLAMA_URL=http://host.docker.internal:11434` for Docker. Set `OLLAMA_URL=http://localhost:11434` natively. If Ollama is stopped, prose falls back to built-in templates. |
| Frontend opens on `:3002` instead of `:3000` / CORS errors | Native `npm run dev` runs on `http://localhost:3002` (`frontend/package.json`); Docker publishes `http://localhost:3000`. Keep browser requests on `/api/*` via the Next.js rewrite proxy, or add `http://localhost:3002` to `CORS_ORIGINS` (default `http://localhost:3000,http://127.0.0.1:3000`). |
| Scanner tool fails silently or hangs | Confirm optional binaries (`nmap`, `subfinder`, `whois`, `testssl.sh`, `sslscan`, `nikto`, etc.) are on `PATH`. See [`docs/troubleshooting.md`](troubleshooting.md) for per-module checks. |

---

## Folder responsibilities

| Folder | Responsibility |
|---|---|
| `backend/tasks/` | The 8 Celery scanning modules (`recon.py`, `webscan.py`, `ssl_tls.py`, `headers.py`, `owasp.py`, `tech_fingerprint.py`, `nuclei_scan.py`, `enumeration.py`) + `scan_orchestrator.py` (dispatch, plus the pause/retry/continue/cancel decision flow — ARCHITECTURE.md §4.3b) + `base_task.py` (shared `normalize_finding`/`update_module_status`/`SCAN_MODULES`) |
| `backend/analysis/` | `aggregator.py` (merge/dedup/collapse/sort findings) + `verifier.py` (passive re-observation, confidence tiers, incl. Playwright-based `verify_reflected_xss`) + `cvss_scorer.py` (deterministic severity/CVSS/priority/risk_score, confidence-shifted) + `ollama_client.py` (AI description/remediation prose + fallback) |
| `backend/reports/` | `generator.py` (WeasyPrint PDF) + `templates/report.html` (Jinja2, autoescaped) |
| `backend/routers/` | FastAPI HTTP endpoints (`scan.py`, `report.py`, `auth.py`, `verify.py`) — validation + DB only, no scanning logic |
| `backend/models.py` / `schemas.py` | SQLAlchemy ORM (`Scan`, `Report`) / Pydantic request-response schemas |
| `migrations/` | Alembic migrations — lives at **repo root**, sibling of `backend/` (not inside it) |
| `frontend/` | Next.js 16 App Router ("Printed Field Manual" UI) — `components/` has the page components, `lib/api.ts` has typed fetch helpers |

---

## The one contract that must never break

Every scanning module returns findings via `normalize_finding()` from
`base_task.py`, which guarantees this exact schema:

```json
{"module": "...", "tool": "...", "type": "...", "title": "...",
 "evidence": "...", "severity": "...", "cvss": 0.0, "target": "...",
 "found_by": ["module_name"]}
```

The aggregator's dedup logic depends on `found_by` being present on every
finding. Missing it breaks dedup silently.

---

## Cheat sheet — where do I make a change?

| I want to... | Edit this file |
|---|---|
| Add a new check to an existing scanner | `backend/tasks/{module}.py` — then add a matching rule in `backend/analysis/cvss_scorer.py`, or the new type falls back to a generic band vector |
| Change how findings are deduplicated/collapsed | `backend/analysis/aggregator.py` |
| Change severity/CVSS/priority/risk_score logic | `backend/analysis/cvss_scorer.py` — deterministic only, per ARCHITECTURE.md §4.5. Never let Ollama produce these |
| Add/change a confidence verifier | `backend/analysis/verifier.py` — passive re-observation only (ARCHITECTURE.md §4.4b); on failure, demote to `confidence='unverified'` with a note, never drop the finding |
| Change the AI prompt or model config | `backend/analysis/ollama_client.py` — prompt is byte-for-byte per ARCHITECTURE.md §4.6, don't reword it; it must never ask for numbers |
| Change PDF layout/styling | `backend/reports/templates/report.html` (all CSS inline — WeasyPrint can't load external resources) |
| Add an API endpoint | `backend/routers/scan.py` or `report.py` |
| Change the retry/continue/cancel decision flow or its retry limit | `backend/tasks/scan_orchestrator.py` (`MAX_RETRIES_PER_MODULE`, `_pause_for_decision`, `retry_failed_modules`, `continue_after_decision`) — ARCHITECTURE.md §4.3b |
| Change the stuck-scan (hard-SIGKILL) reaper deadline | `backend/routers/scan.py`'s `STUCK_SCAN_DEADLINE` |
| Add a DB column | `backend/models.py` + new Alembic migration |
| Change frontend page behavior | `frontend/components/*.tsx` |
| Change Docker service config | `docker-compose.yml` (root) |
