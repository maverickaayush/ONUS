# Repository readiness audit for SWoC 2027

This is a source inspection, not a claim that a deployment or live scan was validated. See the final maintainer handoff for checks run during preparation.

## Implementation map

- `frontend/`: Next.js 16, React 19, TypeScript dashboard; native script listens on 3002, Compose publishes 3000.
- `backend/`: FastAPI routes, Pydantic configuration, SQLAlchemy models, PostgreSQL migrations, Redis and Celery orchestration.
- `backend/tasks/`: eight scanner modules and dispatch. Default scanner backend is local; optional Modal dispatch is configured in `backend/config.py`.
- `backend/analysis/`: aggregation and deduplication, confidence verification, deterministic CVSS scoring, optional Ollama or GitHub Models prose.
- `backend/reports/`: HTML template and WeasyPrint PDF generation.
- `modal_app/`: optional remote scanner and LLM functions.
- `backend/tests/`: backend unit and integration style tests. CI runs them with Redis. A Vitest component test now runs in CI alongside TypeScript checks.
- `docker-compose.yml`: local stack and opt-in intentionally vulnerable practice targets; their published ports now bind to host loopback. `docker-compose.prod.yml`: separate remote scanner posture.

## Findings and risks

1. The aggregator previously deduplicated by finding type and the first 100 evidence characters. This preparation changed the key to type, target, and complete evidence, with collision regression tests. A canonical cross-module identity remains a design topic. Response-shape collapse was also scoped to one target, and synthetic aggregation and verification baselines were added.
2. Confidence checks and rule based scoring exist, but there is no explicit human review state or fixture based accuracy benchmark. Treat `confirmed` as a signal to inspect evidence, not proof of exploitability.
3. The README and architecture prose historically described all operation as air gapped. Optional GitHub Models, Modal, OAuth, analytics, scanner feeds, and build downloads need mode specific documentation.
4. Backend tests exist; frontend component coverage remains minimal and a lint/format command is absent. CI typechecks and runs initial component and error handling tests.
5. The original CI dependency audit used `|| true`; the revised workflow blocks on npm findings and new Python findings, with one documented Pillow exception. Docker downloads several tools or clones moving upstream branches. The original npm lockfile had eight production dependency advisories. A local dependency update moved Next.js to 16.5.3; subsequent npm audit reports zero advisories. Python audit has one remaining Pillow advisory with no available fix on the package index. See `docs/DEPENDENCY_TRIAGE.md`.
6. Existing authorization confirmation is an operator declaration. Local mode defaults to no account or domain verification. Shared deployments must review their flags and network exposure.
7. No credentials were printed or committed in this preparation. `.env.example` contains recognizable local placeholder secrets. Rotate any credential if a real one was previously committed or exposed; inspect history separately before inviting contributors.

8. Several webscan tests performed network resolution while presented as local tests; this preparation adds mocks for target resolution and dispatch guard in those cases.

## Suggested maintainer gates

Approve SWoC issue priorities and reviewer assignment; decide which CI security checks should block merges; verify deployment guidance and practice target isolation; confirm the now-enabled private vulnerability reporting channel remains available; review backlog design issues before implementation.

## GitHub reporting setting

On 2027-01-01, the GitHub repository API reported private vulnerability reporting as disabled. It was enabled during this preparation and a follow-up API read returned `true`. Repository settings are remote state and are not represented by local Git files.
