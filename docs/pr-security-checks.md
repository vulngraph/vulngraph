# Keeping security checks enforced on pull requests

The `CI required` job in `.github/workflows/ci.yaml` aggregates every applicable
job, and is the one required CI status in every event. It runs even when upstream
jobs fail, refuses missing results and rejects failed, cancelled or unexpectedly
skipped jobs. The release workflow does not re-run CI: it requires a green `CI`
run from a push to `main` on the commit it publishes.

CI runs in two lanes:

- **Pull request (fast lane).** Lint, unit tests, generated-file checks, the race
  detector on the race-tested packages the change touches, frontend, Helm, the
  structural-guard rows the change can affect, the secret scan, the documentation
  build, migration numbering and dependency review. A change that selects every
  guard row (go.mod, a repository-root file, the harness, `ci.yaml`) leaves that
  sweep to the merge queue.
- **Merge queue and every push to `main` (everything).** The fast-lane jobs (bar
  migration numbering and dependency review, which compare against a pull
  request's base), the race detector on every listed package, every guard row,
  govulncheck, integration and the OpenAPI contract, the least-privilege release
  stack, the Docker smoke test and image scan, and the performance soak on AMD64
  and ARM64.

`CI required` treats a skip as passing only on a pull request, and only for the
job the event or the plan says to skip: the merge-queue lane, a documentation-only
change's skips, or a guard audit the plan selected no rows for or deferred. In the
merge queue and on `main` every job but the two pull-request comparisons must
succeed, so every heavy job still gates the merge.

A `changes` job lists the files in a pull request. When every changed file is
Markdown, `docs/images/`, `llms.txt`, `mkdocs.yml` or `requirements-docs.txt`, the
fast-lane jobs that cannot see such a change are skipped: lint, race, frontend and
Helm. Unit tests (several read documentation), generated-file checks, structural
guards, the secret scan and the documentation build still run. Any other file, or a
failure to list the files, runs the whole fast lane. The merge queue never skips
for documentation. `scripts/ci_policy_test.py` exercises all of this.

The CodeQL scan runs on pull requests and on `main`; a merge-queue run reports the
CodeQL checks without scanning, because the pull request already passed the scan.
The pipeline and repeated performance-trend workflows can also be dispatched
manually; performance trends have no automatic schedule.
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
