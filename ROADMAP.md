# SWoC 2027 roadmap

ONUS will focus on reducing false positives, evaluating graph-based evidence review, and improving reliability, architecture, and user experience. These milestones define the programme targets. The [Strix source review](docs/STRIX_SWOC_REVIEW.md) explains the design choices, and the [issue priorities](docs/SWOC_PRIORITIES.md) map the targets to contributor work.

## Month 1 · Measure coverage and accuracy

- Extend the [synthetic baseline](docs/FALSE_POSITIVE_BASELINE.md) with labeled positive, negative, and ambiguous cases. Record fixture versions, counts, and denominators so contributors can repeat the comparison without credentials.
- Define a shared coverage summary and show it in the dashboard and PDF. Distinguish completed checks with no findings from failed, skipped, and unknown coverage.
- Keep the contributor setup and CI reproducible so participants can run the baseline and verify changes locally.

Deliverable check — Repeated runs over the same fixture set agree, and a partial report clearly shows which checks were incomplete.

## Month 2 · Reduce false positives and improve report reliability

- Implement versioned finding identity for an agreed subset. Keep distinct resources separate, preserve provenance across legitimate merges, and send uncertain matches for review.
- Review the [human decision contract](docs/FINDING_REVIEW_DESIGN.md) and prototype its states in the existing dashboard. Preserve machine confidence and record the reviewer, reason, and evidence for each decision.
- Make optional provider fallback visible and verify report finalization can safely retry. An interrupted render preserves the previous complete report.

Deliverable check — Publish before-and-after results against the frozen baseline. Require zero new false negatives on the agreed positive regression cases and record changes to precision and recall with their denominators.

## Month 3 · Evaluate graph-based evidence review

- Use the [graph proposal](docs/GRAPH_REVIEW_PROPOSAL.md) to compare the deterministic baseline, one reviewer, and two independent reviewers with a human decision point.
- Use the same recorded synthetic evidence for each approach. Each decision links to its evidence version. Disagreement, timeouts, and invalid output go to human review and preserve findings. Reviewers work without scan execution tools or target access.
- Compare precision, recall, disagreement, reviewer workload, latency, and usage. Record the decision on whether the graph warrants further engineering.

Deliverable check — The comparison is reproducible, review decisions are traceable, and failure fixtures show that findings survive interrupted or invalid review.

The [proposed issue backlog](docs/SWOC_ISSUES.md) includes additional contributor work. The [historical roadmap](docs/roadmap.md) records ONUS's earlier implementation.
