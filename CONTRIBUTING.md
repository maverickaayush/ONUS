# Contributing

Thanks for considering a contribution to the ONUS.

## Dev setup

Full stack (Docker):
```bash
cp .env.example .env
cp backend/subfinder-config/provider-config.yaml.example backend/subfinder-config/provider-config.yaml
docker compose up -d
```

Or run pieces natively (no paid services required). You need Python 3.11+ (matching CI), Node.js 22.22.2+ for the frontend, PostgreSQL 16 (`DATABASE_URL`, default `postgresql://vapt:vapt_secure_2025@localhost:5432/vapt`), and Redis 7 (`REDIS_URL`, default `redis://localhost:6379/0`). Ollama is optional — without it, prose falls back to built-in templates.

```bash
# 1. Environment (for native dev, set OLLAMA_URL=http://localhost:11434;
#    if you change POSTGRES_PASSWORD, also set DATABASE_URL to match)
cp .env.example .env

# 2. Start backing services with loopback ports published (default
#    docker-compose.yml keeps postgres and redis unpublished)
docker compose -f docker-compose.yml -f docker-compose.native.yml up -d postgres redis
pg_isready -h localhost -p 5432    # expect: accepting connections
docker compose -f docker-compose.yml -f docker-compose.native.yml exec redis redis-cli ping
# expect: PONG (or run `redis-cli ping` if installed locally)

# 3. Backend deps + database migrations (export root .env so every command
#    reads the same values)
pip install -r backend/requirements-dev.txt
set -a && source .env && set +a
alembic upgrade head

# 4. Run API, worker, and frontend in separate terminals
#    (export root .env in each backend terminal before changing into backend/)
set -a && source .env && set +a && cd backend && uvicorn main:app --reload --port 8000
set -a && source .env && set +a && cd backend && celery -A tasks.celery_app worker --loglevel=info -c 5
cd frontend && npm ci && npm run dev   # http://localhost:3002 (Docker uses :3000)
```

> **`.env` path note:** `backend/config.py` reads `.env` from the current working directory. Exporting root `.env` (`set -a && source .env && set +a`) before `alembic`, `uvicorn`, and `celery` keeps migrations, the API, and the worker on the same configuration instead of reading `backend/.env` when run from `backend/`.

> **Worker dependency note:** `celery==5.3.6` can resolve `kombu==5.7.0`, which fails against the pinned `redis==5.0.4` with a `VersionMismatch` error. The native smoke test required a compatible Kombu version (`kombu<5.5`, specifically `kombu==5.4.2`) in the scratch venv to start the worker; see the [deployment guide's worker dependency note](docs/deployment-modes.md#before-you-start-the-worker-on-this-commit) for details.

See [`docs/QUICK_REF.md`](docs/QUICK_REF.md) for the full run commands and native troubleshooting notes.

## Tests

```bash
pip install -r backend/requirements-dev.txt   # includes -r requirements.txt
cd backend && python -m pytest tests
```

`backend/requirements-dev.txt` installs `backend/requirements.txt` plus test dependencies (`pytest`, `pdfplumber`, `fakeredis`). Unit tests for auth/OAuth/rate-limiting use `fakeredis`, while CI also runs a live Redis 7 service container at `REDIS_URL=redis://localhost:6379/0`. Verify a local Redis instance with `redis-cli ping` (expect `PONG`) before testing the Celery worker or full pipeline.

## Good first issues

New here? These are real, self-contained, pre-scoped tasks — small enough for a
first PR, useful enough to be worth merging. Issues carrying the
[`good first issue`](https://github.com/maverickaayush/ONUS/labels/good%20first%20issue)
label track the current live set; the list below seeds it:

- Add a `LLM_PROVIDER` value/table entry to the README's env-var docs so all
  three (`ollama`, `github`) are documented in one place.
- Add a `docker compose config` smoke assertion for `docker-compose.prod.yml`
  (CI only validates the dev compose today).
- Add a small unit test for `config.validate_startup_security()` covering the
  warn-vs-raise branches (dev default vs `ONUS_ENV=production`).
- Add a `HEALTHCHECK` to `backend/Dockerfile` hitting `/api/health`.
- Frontend: surface a friendly toast/message on an API `429` (rate-limited)
  instead of a generic failure.

Comment on an issue to claim it before starting, so two people don't duplicate
work.

## Frontend tests

The frontend includes a Vitest + React Testing Library suite (`cd frontend && npm test`), alongside `npm run typecheck` and `npm run build` — all run in CI on Node.js 22.

## Before you touch a scanning module

Read [`ARCHITECTURE.md`](ARCHITECTURE.md) first - it's the architectural
contract for this project, not background reading. In particular:
- Every scanning module must emit the exact finding schema (see "Scanning
  Engine" in `ARCHITECTURE.md`), including `found_by` - the aggregator's
  dedup depends on it.
- The safety guardrails ("Security & Ethical Guardrails" in
  `ARCHITECTURE.md`) - authorization checks, private-IP rejection,
  non-destructive-only payloads - are non-negotiable. Ask before relaxing
  anything, even for convenience during testing.

## Contributor workflow

Read [onboarding](docs/ONBOARDING.md) and [code review guidelines](docs/CODE_REVIEW.md). Choose a scoped issue, work on a branch, and open a focused PR using the template. Never include real target data or secrets. For frontend edits run `cd frontend && npm ci && npm run typecheck && npm test`; for Compose edits run `docker compose config`. Backend tests need installed app and dev requirements and local Redis; CI supplies Redis.

## Opening a PR

- Keep the finding schema and safety guardrails intact.
- Run the test suite (`cd backend && python -m pytest tests`) before opening a PR.
- Describe what changed and why in the PR description.

For frontend tests, use Node.js 22.22.2 or newer in the Node 22 series, matching CI.
