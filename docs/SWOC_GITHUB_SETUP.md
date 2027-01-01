# GitHub setup for SWoC 2027

## Live repository settings

- Issues and Discussions are enabled on the public repository.
- The active `main` ruleset requires a pull request, resolved review conversations, and linear history. It blocks branch deletion and force pushes. It currently requires zero approvals and has no required status checks.
- GitHub Actions defaults to read access. Workflows cannot approve pull requests under the repository default.
- Private vulnerability reporting, secret scanning, and secret push protection are enabled. Dependabot alerts are enabled. Automated Dependabot security update PRs are currently disabled.
- The contributor labels in the backlog are available on GitHub. The published SWoC issues are linked from the [backlog](SWOC_ISSUES.md).

## Merge and review setup

After the first PR runs the updated workflow, check the actual names and results for backend tests, frontend checks, repository hygiene, and dependency audit. Use the observed stable checks when configuring required checks on the `main` ruleset. Agree on maintainer coverage before requiring a human approval, so the project owner has a second reviewer for their own PRs. Review Dependabot alerts and decide whether to enable automated security update PRs.

## Review tooling

Use GitHub Actions, CodeQL, Dependabot, secret scanning, and maintainer review as the core process. CodeRabbit is an optional review aid. It is most useful if contributors wait for a maintainer or if recurring review comments catch missing tests. The project can start without it. If volume warrants a trial, install it only for ONUS and request reviews manually on a small set of public PRs. Compare actionable findings and review time against noise. Keep approvals with maintainers and exclude advisory materials and private evidence from the trial. Review GitHub App permissions before installation.

See [CodeRabbit for open source](https://www.coderabbit.ai/oss), [CodeRabbit repository setup](https://coderabbit.mintlify.app/guide/repository), and the [GitHub Dependabot quickstart](https://docs.github.com/en/code-security/tutorials/secure-your-dependencies/dependabot-quickstart).
