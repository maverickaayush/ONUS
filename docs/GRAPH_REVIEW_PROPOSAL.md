# Proposed graph based review workflow for SWoC 2027

Status: design for discussion, inspired by Strix's Graph of Agents concept. No agent execution or live scanning is added by this document.

## Current boundary

The existing orchestrator dispatches scanner modules, aggregates findings, verifies selected observations, scores them deterministically, optionally generates prose, and renders a report. The graph proposal begins **after** scanners have produced their results. Scanner authorization, target guards, module execution and deterministic scoring remain governed by the current code.

## Proposed nodes and edges

```mermaid
flowchart LR
  S[Immutable scanner envelopes] --> N[Normalize evidence and provenance]
  N --> A[Independent reviewer A]
  N --> B[Independent reviewer B]
  A --> C[Consistency comparison]
  B --> C
  C --> H[Human review queue]
  H --> R[Approved report view]
```

Each node receives a versioned input reference and emits an immutable output with a schema version, timestamp, source references, and status. Edges carry IDs, not copied secrets or mutable shared context. Reviewers A and B evaluate the same normalized finding independently, without seeing each other's preliminary conclusion. A reviewer can recommend `supported`, `uncertain`, or `unsupported` with cited evidence spans and an explanation. It cannot alter severity, delete raw observations, or send network requests. The consistency node records agreements and disagreements; it does not choose a winner silently. Human review records the final disposition and reason before any suppression or publication.

## Failure and safety behavior

Timeout, malformed output, missing provenance, or reviewer disagreement routes to `needs_review`; it never silently removes a finding. Preserve the original module envelope and raw evidence for audit. Restrict model input to redacted, bounded evidence. Do not expose session tokens, authentication material, or complete private reports to remote providers. Keep the graph disabled by default until the Project Admin approves data handling and evaluation results.

## Evaluation on controlled fixtures

Use the versioned synthetic fixtures described in `docs/FALSE_POSITIVE_BASELINE.md`. Add known positives, known negatives, ambiguous cases, cross-module duplicates, and conflicting observations. Compare the existing pipeline and the proposed graph on precision, recall, disagreement rate, unsupported claim rate, human review workload, latency, and cost. Publish only aggregate fixture results and document every expected label. Do not claim real target accuracy from synthetic fixtures. Require a maintainer design review before a prototype, and a separate human approval before any live-target pilot.

## Decisions needed

Approve the finding identity version, evidence redaction rules, reviewer output schema, report suppression rules, reviewer independence mechanism, audit retention, and acceptance thresholds. `docs/FINDING_REVIEW_DESIGN.md` defines the related human state proposal.
