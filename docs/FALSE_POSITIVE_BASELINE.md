# Controlled false positive baseline

The initial datasets are `backend/tests/fixtures/finding_cases.json` and `backend/tests/fixtures/verification_cases.json`, both schema version 1. They contain only synthetic observations. Aggregation cases exercise exact duplicates, distinct resources with long shared evidence prefixes, distinct targets, and catch-all response floods. Verification cases include reproduced and unreproduced redirects, a sensitive-file signature, and a custom 200 error page. Run it with:

```bash
# Install backend/requirements-dev.txt first, then:
cd backend
python3 -m tests.run_offline_fixtures
```

This command runs the finding and verification fixture tests plus the aggregator
regressions. The dedicated Python process installs an audit hook before test
collection to block outbound socket operations, DNS and subprocess launches.
Its self-check probes a loopback connection, numeric resolution and a harmless
no-op child process without contacting an external host. Any blocked operation during
the suite fails the run, even if a fixture catches the exception. No scanner,
Redis instance, target or API credentials are required.

CI uses the same runner in a fresh Linux network namespace, with tests run as
the ordinary user. To reproduce the kernel-level isolation on a Linux machine
with `unshare`, `runuser` and sudo available, run from `backend` after
installing dependencies:

```bash
sudo unshare --net -- runuser -u "$(id -un)" -- \
  "$(command -v python3)" -m tests.run_offline_fixtures
```

The portable Python command guards Python networking and process launches;
it is not an OS sandbox for native code. The CI namespace adds network
isolation at the kernel level. The full backend suite runs separately with
its usual Redis configuration.

All cases must pass before an aggregation change. The assertions measure **expected finding counts, provenance, and confidence labels on these fixtures only**. They do not establish precision or recall for real targets. The test suite does not send network requests or need an API key.

For each new fixture, record a stable ID, target and evidence using reserved example domains, expected finding identity or confidence state, why the observation is positive, negative, or ambiguous, and the module that produced it. Include a counterexample whenever a new deduplication or suppression rule is proposed: one case that should merge and one that must remain separate. A maintainer reviews expected labels before a contributor uses the fixture as evidence for an accuracy claim. Never copy real scan evidence, credentials, or target data into this dataset.

Next evaluation steps: expand verifier confidence transitions and add report evidence preservation cases; track true positive, false positive, false negative, and reviewer disagreement counts only after a documented ground-truth label exists. Review the resulting confusion matrix per module and per finding type. Human review should remain available for every uncertain case.
