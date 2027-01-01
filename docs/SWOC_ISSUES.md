# SWoC 2027 contributor issues

The [published GitHub backlog](https://github.com/maverickaayush/ONUS/issues?q=label%3A%22swoc%202027%22) follows the [SWoC roadmap](../ROADMAP.md). The numbers in the headings are planning IDs. Each entry links to its live GitHub issue. Where a task changes assessment or review behavior, use recorded synthetic data and test without external targets or paid API keys.

## Contributor setup and deployment

### 1. Document all LLM provider settings

[GitHub #23](https://github.com/maverickaayush/ONUS/issues/23)

**Difficulty:** Beginner

**Problem:** Configuration docs omit the implemented GitHub Models provider.

**Expected outcome:** README lists provider choices, token handling, and local fallback.

**Relevant files:** README.md; backend/config.py; backend/analysis/ollama_client.py

**Acceptance criteria:** Document `LLM_PROVIDER`, `GITHUB_MODELS_TOKEN`, and external data implications; check against code.

**Suggested labels:** `documentation`, `good first issue`

**Dependencies:** None

### 10. Review native development instructions

[GitHub #24](https://github.com/maverickaayush/ONUS/issues/24)

**Difficulty:** Intermediate

**Problem:** Current setup mostly centers Docker and Redis details vary.

**Expected outcome:** A tested native setup path and troubleshooting notes.

**Relevant files:** CONTRIBUTING.md; docs/QUICK_REF.md

**Acceptance criteria:** Commands match scripts and service dependencies; no paid service required.

**Suggested labels:** `documentation`, `help wanted`

**Dependencies:** None

### 15. Evaluate offline deployment claim

[GitHub #25](https://github.com/maverickaayush/ONUS/issues/25)

**Difficulty:** Advanced

**Problem:** Optional cloud providers and external scanner feeds complicate offline claims.

**Expected outcome:** Verified deployment mode matrix with explicit network needs.

**Relevant files:** backend/config.py; backend/Dockerfile; docs/docker.md; README.md

**Acceptance criteria:** Distinguish build, runtime, and optional services; verify using controlled environment.

**Suggested labels:** `documentation`, `security`

**Dependencies:** None

## Month 1 · Measure coverage and accuracy

### 4. Improve report fixture documentation

[GitHub #26](https://github.com/maverickaayush/ONUS/issues/26)

**Difficulty:** Beginner

**Problem:** Report tests use implicit synthetic examples.

**Expected outcome:** A short fixture authoring guide.

**Relevant files:** backend/tests/test_report.py; docs/

**Acceptance criteria:** Document safe data, expected assertions, and local command.

**Suggested labels:** `documentation`, `testing`

**Dependencies:** None

### 5. Add missing scan status copy tests

[GitHub #27](https://github.com/maverickaayush/ONUS/issues/27)

**Difficulty:** Beginner

**Problem:** The scan status page lacks component coverage for failed and paused states.

**Expected outcome:** One representative test for failed and paused states.

**Relevant files:** frontend/components/scan-status.tsx; frontend/package.json

**Acceptance criteria:** Mock API data; assert accessible status and action text.

**Suggested labels:** `testing`, `good first issue`

**Dependencies:** Existing Vitest component test setup

### 6. Build synthetic evidence quality fixtures

[GitHub #28](https://github.com/maverickaayush/ONUS/issues/28)

**Difficulty:** Intermediate

**Problem:** Finding quality is difficult to compare systematically.

**Expected outcome:** Versioned positive, negative, and ambiguous examples.

**Relevant files:** backend/tests/; backend/analysis/verifier.py

**Acceptance criteria:** Fixture provenance and expected review outcome documented; no real target data.

**Suggested labels:** `testing`, `enhancement`

**Dependencies:** Maintainer agreement on expected outcomes

### 7. Audit confidence verification states

[GitHub #29](https://github.com/maverickaayush/ONUS/issues/29)

**Difficulty:** Intermediate

**Problem:** Verifier can label findings confirmed, probable, or unverified.

**Expected outcome:** Documented state transitions and fixture coverage.

**Relevant files:** backend/analysis/verifier.py; backend/tests/test_verifier.py

**Acceptance criteria:** Positive and negative cases for each state; no live requests.

**Suggested labels:** `testing`, `enhancement`

**Dependencies:** Issue 6.

### 9. Add controlled report pipeline regression

[GitHub #30](https://github.com/maverickaayush/ONUS/issues/30)

**Difficulty:** Intermediate

**Problem:** Aggregation through PDF needs stable synthetic coverage.

**Expected outcome:** End to end local fixture from findings to rendered report.

**Relevant files:** backend/analysis/; backend/reports/; backend/tests/

**Acceptance criteria:** Assert source, confidence, score, and escaping; no network or API keys.

**Suggested labels:** `testing`, `enhancement`

**Dependencies:** Issue 6.

### 16. Add a coverage summary to the report dashboard and PDF

[GitHub #31](https://github.com/maverickaayush/ONUS/issues/31)

**Difficulty:** Intermediate

**Problem:** A count of zero findings does not convey which planned modules finished or whether the report is partial.

**Expected outcome:** A versioned coverage summary shared by the dashboard and PDF.

**Relevant files:** `backend/tasks/scan_orchestrator.py`, `backend/schemas.py`, `backend/reports/`, `frontend/components/report-dashboard.tsx`.

**Acceptance criteria:** Fixtures distinguish completed-with-no-findings, failed, skipped, and missing module records. Existing saved reports can display unknown coverage. Both views agree.

**Suggested labels:** `enhancement`, `testing`, `help wanted`.

**Dependencies:** Agree on coverage fields and access scope.

### 17. Publish a reproducible finding accuracy baseline

[GitHub #32](https://github.com/maverickaayush/ONUS/issues/32)

**Difficulty:** Intermediate

**Problem:** Existing fixtures check behavior but do not provide a repeatable evaluation summary.

**Expected outcome:** A documented offline comparison with versioned case IDs, labels, counts, and denominators.

**Relevant files:** `backend/tests/fixtures/`, `docs/FALSE_POSITIVE_BASELINE.md`.

**Acceptance criteria:** Report precision and recall with support counts where defined. Track ambiguous cases separately. Repeated runs on the same dataset agree.

**Suggested labels:** `testing`, `documentation`.

**Dependencies:** Issues 6 and 7, and maintainer review of labels.

### 2. Document and verify the local coverage demo

[GitHub #33](https://github.com/maverickaayush/ONUS/issues/33)

**Difficulty:** Beginner

**Problem:** The native and Compose ports are documented, but a new contributor still needs a repeatable way to see complete and partial reports.

**Expected outcome:** An onboarding walkthrough using synthetic records.

**Relevant files:** `docs/ONBOARDING.md`, `docs/QUICK_REF.md`, `frontend/components/report-dashboard.tsx`.

**Acceptance criteria:** A fresh contributor can open both examples using the documented ports and identify unknown or failed coverage. No external target or API credential is needed.

**Suggested labels:** `documentation`, `good first issue`.

**Dependencies:** Issue 16.

## Month 2 · Reduce false positives and improve reliability

### 11. Add versioned finding identity for an agreed finding subset

[GitHub #34](https://github.com/maverickaayush/ONUS/issues/34)

**Difficulty:** Advanced

**Problem:** Exact deduplication uses type, target, and complete evidence. Distinct evidence can still describe the same affected resource.

**Expected outcome:** A versioned comparison key for agreed finding types, with preserved source evidence and conservative fallback for incomplete inputs.

**Relevant files:** `backend/analysis/aggregator.py`, `backend/tasks/base_task.py`, `docs/FINDING_REVIEW_DESIGN.md`.

**Acceptance criteria:** Test real duplicates, distinct targets and resources, missing fields, older findings, and input reordering. Compare against the frozen baseline and show zero new false negatives on its agreed positive cases.

**Suggested labels:** `enhancement`, `testing`, `needs design`.

**Dependencies:** Issues 6 and 17, plus maintainer review of the identity contract.

### 12. Prototype human disposition for uncertain findings

[GitHub #35](https://github.com/maverickaayush/ONUS/issues/35)

**Difficulty:** Advanced

**Problem:** Machine confidence cannot express a reviewer decision or explain its history.

**Expected outcome:** An authorized prototype records decisions separately from machine confidence and preserves original observations.

**Relevant files:** `backend/models.py`, `backend/schemas.py`, `frontend/components/report-dashboard.tsx`, `docs/FINDING_REVIEW_DESIGN.md`.

**Acceptance criteria:** Record reviewer, reason, timestamp, and evidence reference. Keep uncertain findings visible. Test unauthorized actions and backwards compatibility with reports without review data.

**Suggested labels:** `enhancement`, `needs design`.

**Dependencies:** Issues 7 and 11, plus approval of state transitions and permissions.

### 18. Make optional report prose failures visible

[GitHub #36](https://github.com/maverickaayush/ONUS/issues/36)

**Difficulty:** Intermediate

**Problem:** A fallback can keep the report usable while obscuring why the optional provider did not respond.

**Expected outcome:** Safe status metadata distinguishes fallback reasons without exposing provider payloads.

**Relevant files:** `backend/analysis/ollama_client.py`, `backend/reports/`, `frontend/components/report-dashboard.tsx`.

**Acceptance criteria:** Stub timeout, throttle, authentication failure, and exhausted quota. Retry handling is bounded. Existing deterministic findings and template prose remain available.

**Suggested labels:** `enhancement`, `testing`.

**Dependencies:** Confirm the fallback metadata contract.

### 19. Verify that report finalization is safe to retry

[GitHub #37](https://github.com/maverickaayush/ONUS/issues/37)

**Difficulty:** Intermediate

**Problem:** Interrupted and overlapping finalization need an explicit regression contract.

**Expected outcome:** A stable readable report after retries, with clear failure status when new rendering fails.

**Relevant files:** `backend/tasks/scan_orchestrator.py`, `backend/reports/generator.py`, `backend/models.py`.

**Acceptance criteria:** A transaction or equivalent boundary protects persisted results. A failure preserves the last complete report. Duplicate completion does not create competing final reports.

**Suggested labels:** `testing`. Add `bug` if fixtures expose a defect.

**Dependencies:** Synthetic report fixture from issue 9.

### 3. Add a component regression for scan rate limit feedback

[GitHub #38](https://github.com/maverickaayush/ONUS/issues/38)

**Difficulty:** Beginner

**Problem:** The HTTP 429 message has a unit test, but the scan form interaction lacks component coverage.

**Expected outcome:** A scan form component test verifies that a mocked 429 presents the accessible wait message.

**Relevant files:** frontend/lib/api.ts; frontend/components/new-scan.tsx

**Acceptance criteria:** Mock submit and assert the alert is visible; verify no automatic resubmission.

**Suggested labels:** `testing`, `good first issue`.

**Dependencies:** Existing Vitest component test setup

### 8. Improve scanner tool provenance

[GitHub #39](https://github.com/maverickaayush/ONUS/issues/39)

**Difficulty:** Intermediate

**Problem:** Dockerfile downloads tool releases and shallow clones.

**Expected outcome:** Pinned versions and auditable source references.

**Relevant files:** backend/Dockerfile; docs/docker.md

**Acceptance criteria:** Build reproducibility documented; checksum or commit verification for new downloads.

**Suggested labels:** `security`, `enhancement`

**Dependencies:** Maintainer choice of supported versions

### 14. Harden target resolution boundaries

[GitHub #40](https://github.com/maverickaayush/ONUS/issues/40)

**Difficulty:** Advanced

**Problem:** Network guard and redirects are safety critical across modules.

**Expected outcome:** Cross module review and local regression matrix.

**Relevant files:** backend/net_guard.py; backend/tasks/base_task.py; backend/tests/test_net_guard.py

**Acceptance criteria:** Cover DNS changes, redirects, private addresses, and failure modes with mocks.

**Suggested labels:** `security`, `testing`

**Dependencies:** Maintainer review of scope

## Month 3 · Evaluate graph-based evidence review

### 20. Build offline review graph fixtures and failure cases

[GitHub #41](https://github.com/maverickaayush/ONUS/issues/41)

**Difficulty:** Advanced

**Problem:** The design needs agreed inputs and expected outputs for review agreement, uncertainty, and failure.

**Expected outcome:** A fixture contract with stable evidence versions and expected reviewer and human decisions.

**Relevant files:** `docs/GRAPH_REVIEW_PROPOSAL.md`, `docs/FINDING_REVIEW_DESIGN.md`, `backend/tests/fixtures/`.

**Acceptance criteria:** Cover agreement, disagreement, timeout, invalid references, and interrupted replay. Verify fixture expectations preserve original observations and route uncertainty to a human. Reviewer inputs contain recorded synthetic evidence only.

**Suggested labels:** `testing`, `needs design`.

**Dependencies:** Issues 11, 12, and 17.

### 13. Compare one and two independent evidence reviewers

[GitHub #42](https://github.com/maverickaayush/ONUS/issues/42)

**Difficulty:** Advanced

**Problem:** ONUS needs evidence that a review graph improves decisions enough to justify its cost.

**Expected outcome:** A recorded comparison of deterministic output, one reviewer, and two independent reviewers with a human decision point.

**Relevant files:** `docs/GRAPH_REVIEW_PROPOSAL.md`, `backend/tests/fixtures/`, `docs/FALSE_POSITIVE_BASELINE.md`.

**Acceptance criteria:** Use the same frozen evidence in every arm. Report precision, recall, disagreement, reviewer workload, latency, and usage where available. Keep review offline and record a go/no-go decision.

**Suggested labels:** `testing`, `needs design`, `help wanted`.

**Dependencies:** Issues 12, 17, and 20.
