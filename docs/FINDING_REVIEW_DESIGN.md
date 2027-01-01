# Finding identity and review contract — proposal for maintainer approval

This document is a design proposal. The current finding schema and scan flow remain unchanged.

## Identity

The original aggregator key was `(type, evidence[:100])`; the local fix now uses `(type, target, complete evidence)`. A future identity should use normalized finding type, canonical target origin and path, affected parameter or resource, and a stable rule identifier where present. Evidence text must remain evidence, not the sole identity. Keep raw values and module provenance. A versioned identity algorithm should permit replay of old reports and explain collisions. Never merge two observations merely because response lengths or the first 100 characters match. Merge independent observations only when their affected resource and issue type agree; preserve conflicting severity and evidence for review.

## Review states

Proposed states: `unreviewed`, `needs_review`, `accepted`, `rejected`, and `reopened`. These are human decisions separate from machine confidence (`confirmed`, `probable`, `unverified`). Every transition records the actor, timestamp, reason, previous state, and finding identity version. Rejection hides a finding from an approved export only after explicit human action; the raw observation stays available. A rescanned finding can reopen a decision, subject to an agreed identity match. Hosted deployments require per-user authorization checks; local mode still needs an attributable operator decision if this feature is built.

## Acceptance gates before implementation

Approve a schema and migration plan, UI and API permissions, exact export behavior, and fixtures for duplicate, collision, disagreement, and rescan cases. Compare expected false positive and false negative outcomes on controlled local data. Do not use an LLM decision as a substitute for operator approval.
