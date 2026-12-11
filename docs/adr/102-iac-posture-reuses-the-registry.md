# ADR 102 — IaC posture reuses the posture registry

**Status:** accepted

## Context

Terraform in a connected repository was judged by ten hand-written rules while the live posture
registry (`internal/checks`) held several hundred checks for the same resources. The two never
agreed on wording, severity or coverage, a fixed `.tf` file never closed its finding, and
anything written through a variable, a local or `jsonencode` was invisible to the rules.

## Decision

**A declaration is judged by the live check.** `internal/scanner/iac` evaluates Terraform with
each module's variable defaults, auto-loaded `.tfvars`, local module inputs, locals and the pure
built-in functions (never `for` expressions; inputs and outputs are size-capped). Per-type
translators (`translate_*.go`) project a resource onto the asset type the live collector writes,
with only the metadata keys the configuration settles, in exactly the collector's encoding.
`checks.Default()` then runs over those declared assets, and a finding carries the live check ID.
Kubernetes manifests go through the collector's own pod and RBAC mappings
(`collect/kubernetes/declared.go`), and a CI job can submit a `terraform show -json` plan to the
same translators (`PUT /api/iac/plan`). A bespoke rule stays only where no live check can fire on
a declaration (three Terraform rules, and the Dockerfile rules).

**Unknown stays unknown.** A key whose value is known only after apply, an effective value that
combines other resources or the account (S3 `bpa_all_enabled`, `public_access`), and runtime
facts are left out, so `checks.Check.Evaluable` reports the check unknown rather than clean. A
check that reads an absent structured key, a timestamp or an asset field a declaration cannot
know is counted unknown explicitly (`translator.opaque`, `neverClean`). The repository publishes
how many (resource, check) pairs were evaluated and how many were unknown
(`iac_checks_evaluated`, `iac_checks_unknown`).

**Declared findings never close live ones.** An IaC finding lives on the `github_repo` under an
`iac:` ID, never the live finding's deterministic ID. It is resolved only by its own
repository's scan, per source (Terraform, Kubernetes manifests, Dockerfiles: the finding's
`iac_source`), and only when that source's scan read and judged every file
(`collect.IaCFindingsFamily`); a truncated tree, a capped, unreadable or unparsable file, a Helm
template, a Kustomize directory or an unread Dockerfile claims nothing for its source. A check
that could not evaluate the declaration this sweep is undecided: its stored finding is neither
raised nor closed.

**Evaluation is bounded per scan.** Every expression's input and output are charged to one
budget for the whole repository scan, and the sync's context is checked between files and
resources; a spent budget or a cancelled context leaves the Terraform scan partial, never
complete. A finding from a retired rule closes as
`provider_closed`, not `fixed`. The two sides are linked for people through the Terraform state
ownership edge (finding detail `code_links`), never merged.

## Consequences

- A new live check on a translated type applies to declarations with no IaC change; a new
  collector key needs the translator updated to be evaluable.
- A translator that guesses a provider default the account can override produces a false clean.
  Defaults are written only where the provider fixes them, and each is commented.
- What a repository declares is judged alone: a setting applied from another repository or by
  hand (an S3 logging resource elsewhere) is invisible, so the IaC finding can be a false
  positive that the live finding does not share.
- A module directory no file in the repository calls is judged as a root module, on its
  variable defaults, so a reusable module published for other repositories is judged as if
  applied with its defaults.
- Terraform drift (`declared_not_live` for state resources) is not part of this decision: it
  needs the asset annotation overlay extended to `declared_tf_resource`.
