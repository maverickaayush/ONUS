# Dependency triage for contributor readiness

The frontend uses a locked npm tree. On 2027-01-01, `npm audit --omit=dev --audit-level=high` reported eight advisories: two moderate, five high, one critical. The affected package names were `baseline-browser-mapping`, `es-toolkit`, `nanoid`, `next`, `postcss`, `semver`, `sharp`, and `source-map-js`. npm indicated a compatible `next@16.5.3` fix for Next.js and its nested PostCSS and Sharp packages. Applicability depends on deployment and code paths; an advisory count alone does not establish exploitability.

CI now blocks npm findings and Python findings other than the documented Pillow exception. Dependabot and CodeQL remain separate signals.

The scanner image also fetches upstream archives, templates, and shallow clones at build time. Pinning and checksum or commit verification need their own review. No runtime scan is needed for dependency triage.

After upgrading Next.js to 16.5.3 and applying compatible npm fixes, `npm audit --omit=dev --audit-level=high` reported zero advisories. Frontend type checking and the component test passed; production build validation is recorded in the final handoff.

Python audit after updating `urllib3` to 2.8.0 and `dnspython` to 2.9.2 reports one remaining advisory: `pillow==13.0.0`, CVE-2026-137940. The available package index lists 13.0.0 as latest on this date, and pip-audit lists no fix version. The advisory concerns the ImageMath divide/modulo path with crafted image input; source inspection found no direct `PIL` or `ImageMath` use in `backend/` or `modal_app/`. This does not prove the transitive dependency is unreachable. CI ignores only this advisory ID and blocks new Python findings. Revisit the exception when a fixed Pillow release appears, or by 2027-02-01. See the [upstream advisory](https://github.com/python-pillow/Pillow/security/advisories/GHSA-rr9w-vmjp-9cg9).
