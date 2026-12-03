# Keeping security checks enforced on pull requests

The `CI required` job in `.github/workflows/ci.yaml` aggregates every applicable
job. It runs even when upstream jobs fail, refuses missing results and rejects
failed, cancelled or unexpectedly skipped jobs. The release workflow calls the
same CI workflow before publishing an image. The CI concurrency group includes
the calling workflow and event so release verification does not cancel normal CI.

A `changes` job lists the files in a pull request, or in a merge-queue run the files
between the base and the queued commit. A merge-queue run skips the same heavy jobs and
the CodeQL scan, because the pull request already passed them and every push to `main`
runs them again; it keeps lint, unit tests, the structural guards, the secret scan and
the documentation build. When every changed file is
Markdown, `docs/images/`, `llms.txt`, `mkdocs.yml` or `requirements-docs.txt`, the
jobs that cannot see such a change are skipped: race, govulncheck, frontend,
integration, release stack, Helm, and the Docker and performance runs. Lint, unit
tests (several read documentation), generated-file checks, structural guards, the
secret scan and the documentation build still run. Any other file, or a failure to
list the files, runs the full gate. `CI required` accepts a skip for those jobs
only when `changes` reported documentation-only, and still fails any of them that
failed or was cancelled. `scripts/ci_policy_test.py` exercises this.

Performance pipeline checks are required on pull requests to `main`. They are
intentionally skipped on pushes to `main`, merge-group runs and release verification;
the aggregate gate accepts that skip only outside pull requests. Regular correctness,
security and release checks still run. The pipeline and repeated performance-trend
workflows can also be dispatched manually; performance trends have no automatic schedule.
The weekly benchmark-source watch for posture checks checks upstream control definitions, not performance.

Repository settings are separate from these files. After this workflow has run
on a pull request, configure the public `vulngraph/vulngraph` repository's main
branch rule to:

- Require a pull request and the `CI required` status check before merging.
- Require the branch to be current, or use the supported merge-group workflow.
- Apply the rule to administrators and keep the bypass list empty unless an
  explicit emergency process needs it.
- Disallow force pushes and branch deletion; require resolved conversations.
- For security-sensitive changes, obtain independent review when a reviewer is
  available. A sole maintainer cannot supply independent review of their own patch.

See GitHub's [protected branch documentation](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches).
Adding the YAML does not enable branch protection. Verify the live rule in
Settings and on a test pull request before treating merge enforcement as active.

## Dependency checks

Four checks cover third-party code, each for a part the others cannot see:

| Check | Covers | Fails on |
| --- | --- | --- |
| `govulncheck` | Go modules compiled into the binary | A known vulnerability in code the binary contains, unless listed with a reason in `.github/govulncheck-allow.txt` |
| `bun audit` (frontend job) | Every package in `frontend/bun.lock` | A high or critical advisory |
| `dependency review` | Dependencies a pull request adds or changes: Go modules, `package.json`, workflow actions | A high or critical advisory on the new version |
| Image scan (Docker smoke test, and weekly on the published `edge` image) | Debian packages in the runtime image | A high or critical finding that Debian has a fix for |

`dependency review` runs only on pull requests, because it compares two commits.
The image scan does not fail on findings Debian has not fixed: those cannot be
resolved by a rebuild. The weekly run lists them in its summary. A finding with a
fix means the image needs a rebuild; the runtime stage runs `apt-get upgrade`, so
a new build picks the fix up.

GitHub's dependency graph reads `package.json` but not the full `bun.lock` tree,
so Dependabot alerts do not cover transitive frontend packages. `bun audit` does.

Security fixes belong with regression tests. Authentication and executor packages
also run under the race detector. Goose parser tests and real-database integration
tests cover fresh installation, upgrade, reruns and rollback behavior; the migration
numbering job rejects changes to already-published migrations. The mutation suite
checks that structural guards fail when their protected behavior is deliberately
broken. These checks reduce regressions; they do not prove that a change contains
no security flaw. Workflow, permission and test changes require review too.
