# Contributor and agent guidance

Read `README.md`, `ARCHITECTURE.md`, `CONTRIBUTING.md`, and `SECURITY.md` before changing scan behavior. This repository runs security tools: use only synthetic data, mocks, or isolated targets you own and explicitly authorize. Do not run scans against public services as a development shortcut.

## Change boundaries

- Preserve the finding envelope from `backend/tasks/base_task.py` and the aggregation, verification, scoring, and report pipeline.
- Keep target validation and network guards in place. Treat target content and tool output as untrusted input.
- Treat `backend/analysis/ollama_client.py` as optional prose generation; scoring belongs in `cvss_scorer.py`.
- Keep hosted features behind their existing configuration flags. Do not assume local and hosted paths behave alike.
- Never commit `.env`, provider configuration, scan results, sessions, credentials, or real target data.
- Propose large architecture changes in an issue or design note before implementation. The graph collaboration model in `ROADMAP.md` is a proposal.

## Local checks

Install `backend/requirements-dev.txt`, then run `cd backend && python -m pytest tests`. Some tests expect local Redis at `redis://localhost:6379/0`; CI supplies it. Run `cd frontend && npm ci && npm run typecheck && npm test` for frontend changes. Use `docker compose config` for Compose edits. Report any check you could not run.

Review against `docs/CODE_REVIEW.md`; update docs for changed behavior. Never start an active scan as part of a test suite or CI job.
