# Strix patterns for ONUS · SWoC 2027

Reviewed the public Strix source at [0477eb6](https://github.com/usestrix/strix/tree/0477eb6ddb73f99919953f5784063da18a910fef). This is a source review. It evaluates design fit for ONUS using the open-source implementation, its tests, and its documentation. No Strix runtime or assessment was executed. Cloud and Enterprise features described in the README are outside this review.

## What the source shows

- **Coverage is its own artifact.** Strix's coverage builder combines recorded outcomes, inferred gaps such as silent reviewers, and completion caveats. It separates runtime observations from agent assertions. ONUS already has module execution envelopes. They are a practical starting point for showing what finished, failed, was skipped, or was inconclusive. [Coverage builder](https://github.com/usestrix/strix/blob/0477eb6ddb73f99919953f5784063da18a910fef/strix/report/coverage.py)
- **Deduplication has two paths.** Strix checks structured dependency identity first, including differences between manifest paths. For other reports it can request a model comparison with a reason, confidence, and an existing report reference. It checks that reference and returns a non-duplicate fallback on failure. ONUS can use deterministic, type-specific identity where fields exist and surface uncertain matches for review. [Deduplication source](https://github.com/usestrix/strix/blob/0477eb6ddb73f99919953f5784063da18a910fef/strix/report/dedupe.py)
- **A coordinator owns graph state.** Strix's coordinator maintains status, parent links, mailboxes, pause reasons, and snapshots. Its graph serves broader execution. For ONUS, the transferable pattern is explicit ownership and inspectable state for review of a frozen evidence snapshot. Independent blind review and mandatory human disposition are ONUS design decisions. [Coordinator](https://github.com/usestrix/strix/blob/0477eb6ddb73f99919953f5784063da18a910fef/strix/core/agents.py)
- **Results are durable and visible.** Strix uses atomic file replacement and renders finding revision history. Its local viewer distinguishes live and saved runs. ONUS can use PostgreSQL transactions and its existing dashboard to meet the same needs. [Report writer](https://github.com/usestrix/strix/blob/0477eb6ddb73f99919953f5784063da18a910fef/strix/report/writer.py) · [Viewer guide](https://github.com/usestrix/strix/blob/0477eb6ddb73f99919953f5784063da18a910fef/docs/usage/viewer.mdx)
- **Provider failures and budgets are explicit.** Strix distinguishes ordinary throttling from depleted account quota and keeps a usage ledger. ONUS already has deterministic fallback prose. Preserve that behavior and add visibility into why optional work stopped. [Provider errors](https://github.com/usestrix/strix/blob/0477eb6ddb73f99919953f5784063da18a910fef/strix/llm/provider_errors.py) · [Usage ledger](https://github.com/usestrix/strix/blob/0477eb6ddb73f99919953f5784063da18a910fef/strix/report/usage.py)
- **Benchmarks and build checks are separately reproducible.** Strix publishes benchmark context and uses frozen builds, dedicated checks per component, CI timeouts, and cancellation of stale jobs. Its benchmark success rate measures a different task and supplies no ONUS precision or recall benchmark. [Benchmarks](https://github.com/usestrix/strix/blob/0477eb6ddb73f99919953f5784063da18a910fef/benchmarks/README.md) · [CI workflow](https://github.com/usestrix/strix/blob/0477eb6ddb73f99919953f5784063da18a910fef/.github/workflows/ci.yml)

## Adaptation inventory

**First** means a core SWoC deliverable. **Pilot** means a bounded experiment after the baseline. **Later** means a candidate if bandwidth permits.

| # | Pattern to adapt | Priority | ONUS entry point and acceptance signal |
| --- | --- | --- | --- |
| 1 | Versioned evaluation dataset | First | Backend fixtures record supported, unsupported, and ambiguous cases. A repeat run yields the same counts. |
| 2 | Publish the evaluation protocol | First | Report precision, recall, support counts, and ambiguous cases per finding type. Freeze fixture versions and treat ambiguous cases separately. |
| 3 | Structured finding identity | First | `analysis/aggregator.py` keeps different targets and resources separate and preserves merged provenance. Missing identity fields fall back conservatively. |
| 4 | Stable finding fingerprints | First | Separate a versioned comparison key from report display IDs. Reordering fixture input leaves comparison keys unchanged. |
| 5 | Separate duplicate suggestions from merges | Pilot | Send uncertain matches to review with reasons and references. An unknown reference or failed comparison preserves both findings. |
| 6 | Versioned coverage ledger | First | Derive planned, completed, failed, skipped, and unknown coverage from module envelopes. An absent result stays unknown. |
| 7 | Coverage in UI and PDF | First | `report-dashboard.tsx` and the PDF share the same completeness status and caveats. Zero findings and incomplete coverage are visually distinguishable. |
| 8 | Evidence provenance and revision history | First | A reviewer can trace a finding to its observations and see previous decisions. Raw data remains access controlled. |
| 9 | Human review state and decision history | First | Keep reviewer state separate from machine confidence. Decisions record actor, time, and reason. Only an authorized reviewer can change disposition. |
| 10 | Explicit review graph | Pilot | A fixture-only graph stores run, node, parent, input version, outcome, and evidence references. All inputs are recorded evidence. |
| 11 | Independent evidence review | Pilot | Two reviewers receive the same evidence independently. Neither sees the other's draft. Disagreement or malformed output creates a review item. |
| 12 | Single owner for state transitions | Pilot | Use one state transition boundary and test concurrent deliveries. Replay yields one accepted result for each node attempt. |
| 13 | Checkpoint and interruption recovery | Pilot | Resume a synthetic review run after interruption. Completed review results survive and stale events cannot replace newer state. |
| 14 | Inspectable timeline and graph | Pilot | Extend the existing status and report pages with review status and evidence links. A saved fixture run renders without an active worker. |
| 15 | Distinct queue, provider, and operator states | First | Existing status UX distinguishes capacity wait, expired operations, and incomplete results. A provider recovery cannot undo an operator hold in any future review pilot. |
| 16 | Retry classifier and deterministic fallback | First | Simulated throttling, invalid credentials, quota exhaustion, and timeouts have bounded handling in optional prose. Findings remain available. |
| 17 | Per-run usage and budget accounting | Pilot | Store optional review calls, elapsed time, and measured usage. Unknown cost stays unknown. A budget stop preserves findings. |
| 18 | Bounded evidence and local diagnostics | Pilot | Reviewer input has a size limit and a redacted export. Seeded secrets and session data stay out of telemetry and exports. |
| 19 | Durable report versions | First | A retried or interrupted render preserves the previous complete report. Compare simultaneous finalization attempts with a database test. |
| 20 | Versioned JSON export | Later | Export redacted findings with confidence, provenance, coverage, and schema version. Old readers can ignore optional fields. |
| 21 | Evaluate SARIF fit | Later | Export real locations when available. For target-only findings, verify consumer compatibility before committing to SARIF. Keep PDF and JSON useful on their own. |
| 22 | CSV export hardening if added | Later | Spreadsheet formula-like input stays inert. Tests use synthetic report rows. |
| 23 | Local record inspection | Later | A retained report opens offline through the existing viewer or an access-controlled bundle. No telemetry dependency. |
| 24 | Configuration preflight | First | Contributor diagnostics flag missing dependencies and invalid config without running a scan, printing credentials, or requiring paid API access. |
| 25 | Reproducible CI and supply chain | First | Pin action revisions, cap jobs, cancel stale builds, and document locked dependencies and scanner artifact verification. |
| 26 | Operator controls over privacy | First | Clearly document what leaves the machine in each deployment mode. Default fixture and review runs have no outbound dependency. |

SARIF, CSV, and configuration ideas were checked against [SARIF export](https://github.com/usestrix/strix/blob/0477eb6ddb73f99919953f5784063da18a910fef/strix/report/sarif.py), [report writer](https://github.com/usestrix/strix/blob/0477eb6ddb73f99919953f5784063da18a910fef/strix/report/writer.py), [configuration guide](https://github.com/usestrix/strix/blob/0477eb6ddb73f99919953f5784063da18a910fef/docs/advanced/configuration.mdx), and [telemetry documentation](https://github.com/usestrix/strix/blob/0477eb6ddb73f99919953f5784063da18a910fef/strix/telemetry/README.md).

## Three-month targets

1. **Month 1 · Know what we measured.** Freeze the baseline and ground-truth labels, ship the coverage contract, and make incomplete outcomes visible. The baseline runs without API keys and reports counts and denominators. Existing CI stays green.
2. **Month 2 · Reduce false positives and preserve evidence.** Implement versioned finding identity for an agreed subset, guard report persistence, and prototype human review in the existing dashboard. Compare against the frozen baseline. Require zero new false negatives on the agreed positive regression suite and publish before/after counts. Establish broader recall targets after measuring the baseline.
3. **Month 3 · Evaluate the graph.** Compare the existing deterministic pipeline, a single evidence reviewer, and two independent evidence reviewers with a human gate. Measure precision, recall, disagreement, human review workload, latency, and usage on the same frozen inputs. Every decision traces to an input version. Timeouts and invalid outputs retain findings. Record an explicit go/no-go decision for further engineering.

The review pilot operates on recorded synthetic evidence. Reviewers have no network, browser, shell, target access, or authority to alter scan execution or approve suppression. Autonomous offensive workflows are outside this proposal.

Use independently implemented patterns with ONUS's existing stack. Strix's repository is Apache-2.0 and ONUS is MIT. Any direct source reuse is a separate license and notice review, especially if third-party assets are involved. [Strix license](https://github.com/usestrix/strix/blob/0477eb6ddb73f99919953f5784063da18a910fef/LICENSE)
