# Labels

Labels describe a contribution's purpose and scope. A PR should have a change
type and the relevant component labels; connector changes also get a provider.
For example, a Kubernetes empty-list fix gets `bug`, `area/connectors`, and
`provider/kubernetes`.

## Automatic PR labels

The [PR labels workflow](workflows/pr-labels.yaml) adds component and provider
labels from [changed paths](labeler.yml), and a change type from the title or
branch prefix. It handles fork PRs without checking out or executing their code.
PR text is read as data, never interpolated into a script.

GitHub runs the label workflow from `main` when CI is requested for a pull
request. The labeler queries the base repository for an open PR targeting
`main` whose current head repository, branch and commit match the CI request.
This also works for forks. The job reads PR metadata through the API and
executes only the pinned actions in the default-branch workflow.

Title-only edits and ready-for-review transitions can go through the scheduled
sweep. It also picks up PRs without a matching CI request. GitHub may delay
the 15-minute schedule. To label immediately, run **Actions → PR labels → Run
workflow** on `main`, entering a PR number (or 0 for all open PRs).

| Title or branch prefix | Change type | Meaning |
| ---------------------- | ----------- | ------- |
| `fix`, `fixes`, `bugfix`, `hotfix` | `bug` | Corrects broken behavior |
| `feat`, `feature` | `enhancement` | Adds a capability |
| `docs`, `documentation` | `documentation` | Documentation change |
| `perf`, `performance` | `performance` | Improves runtime or resource use |
| `deps`, `dependabot`, `build(deps)` | `dependencies` | Dependency update |
| `chore`, `refactor`, `test`, `ci`, `build` | `maintenance` | Maintenance or engineering tooling |

Use a title such as `fix(kubernetes): accept empty inventory lists`. The existing
title `Fix Kubernetes inventory sync for empty lists` also matches. An
unrecognized title/branch is left for triage; the workflow does not guess.

Automation only adds labels. It preserves existing change types and never
removes a maintainer's labels. After changing the purpose or scope of a PR,
correct any outdated labels during triage. A documentation file in a code fix
adds `area/docs`, not a second change type.

| Component | Meaning |
| --------- | ------- |
| `area/api` | HTTP API / OpenAPI contract |
| `area/frontend` | React UI |
| `area/connectors` | Inventory collectors, connector configuration, sync jobs |
| `area/graph-engine` | Native graph engine, Cypher dialect, graph schema, traversal, correlation |
| `area/storage` | Postgres / ClickHouse adapters and migrations |
| `area/scanning` | Scanners and posture checks |
| `area/deploy` | Helm chart, Dockerfile, docker compose, deployment policies |
| `area/ci` | GitHub Actions, release pipeline, engineering scripts |
| `area/docs` | Documentation |

Provider labels are `provider/aws`, `provider/azure`, `provider/gcp`,
`provider/kubernetes`, `provider/github`, `provider/google-workspace`, and
`provider/okta`. They describe the integration being changed, not where
Vulngraph itself runs. Changes to the Helm chart alone do not imply a change
to the Kubernetes collector.

## Maintainer triage

Open PRs receive `needs-triage` on the first run that has not seen that label in
their history. Check the change type, component, and provider labels, then remove
`needs-triage`. Later sweeps inspect label history and do not re-add it.
These labels are not a review approval and never bypass CI or branch protection.
GitHub's contributor badges identify authors; the label taxonomy describes work.

New and reopened issues receive `needs-triage` from the
[issue labels workflow](workflows/issue-labels.yaml), once per issue. The bug
and feature issue forms apply `bug` and `enhancement`; an issue opened without a
form has no change type. Component and provider labels on issues are manual:
add them during triage, then remove `needs-triage`.

| Label | Meaning |
| ----- | ------- |
| `needs-triage` | Not yet triaged by a maintainer |
| `needs-spec` | Requires a spec (`docs/specs/`) before implementation |
| `good first issue` | Small, well-scoped, mentor-friendly task |
| `help wanted` | Maintainers would welcome a contribution |
| `question` | More information is needed |
| `duplicate` | Already tracked elsewhere |
| `invalid` | Does not describe a valid issue |
| `wontfix` | No change is planned |

Create a label in the repository settings before adding it to the workflow or
path rules. Existing labels, including Dependabot's `javascript`, remain usable.
