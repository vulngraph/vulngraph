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
how many (resource, check) pairs were evaluated and how many were unknown, per source
(`iac_terraform_checks_evaluated`, `iac_kubernetes_checks_unknown`, …) and in all
(`iac_checks_evaluated`, `iac_checks_unknown`). A source whose scan failed publishes no counts,
and the totals are then left out: unmeasured, not zero.

**Declared findings never close live ones.** An IaC finding lives on the `github_repo` under an
`iac:` ID, never the live finding's deterministic ID. It is resolved only by its own
repository's scan, per source (Terraform, Kubernetes manifests, Dockerfiles: the finding's
`iac_source`), and only when that source's scan read and judged every file
(`collect.IaCFindingsFamily`); a truncated tree, a capped, unreadable or unparsable file, a Helm
template, a Kustomize directory or an unread Dockerfile claims nothing for its source. A check
that could not evaluate the declaration this sweep is undecided: its stored finding is neither
raised nor closed.

**Terraform is parsed and evaluated in a sandboxed child process.** Metering each evaluation
path kept missing paths, and some failures cannot be metered at all: the HCL parser recurses once
per nesting level and overflows its stack on deep input, which is fatal to the process, not a
panic a goroutine can recover. So the collector re-executes its own binary (`/proc/self/exe iac-eval` on Linux,
`internal/scanner/iac/sandbox`) for each repository's scan, with an environment of nothing but
its limits (no credential of the worker's), passing the files on stdin and reading the result as
JSON. The child limits itself before it reads anything: CPU time (`RLIMIT_CPU`, which the child
turns into an exit on SIGXCPU), memory (a budget per child: `GOMEMLIMIT` at 70% of it, and
`RLIMIT_DATA` on Linux as the hard ceiling, a quarter above it and at least 256 MiB, for the
runtime's own mappings and a collection in flight), and goroutine stacks; the parent adds a deadline and caps the output it
reads. A child that crashes, is killed or exceeds a limit leaves the Terraform scan truncated, so
nothing closes, and raises the `iac-terraform-scan-incomplete` coverage finding saying why, and
the repository's Terraform counts are not published. A failed child also keeps the sync's
result out of the derivation cache, so the next sync scans the unchanged tree again (the failure
may be the worker's: memory, a deadline). Unless the sync is already cancelled, the scan is then
retried per module directory (at most eight, within three minutes) and the directories that pass
are scanned together, so one bad file leaves out only its own module. The retry reads every
variable as unknown, since a module scanned without its caller has none of the caller's inputs and
its defaults are not them, and its result is still partial. The parent never
parses HCL; before the child runs it caps the repository's Terraform at 4 MiB and leaves out any
file a lexical scan finds nested more than 256 levels deep — brackets, interpolations and
template directives outside strings and comments, and the operator, conditional and splat
chains the parser recurses into, each precedence class on its own and carried into the brackets
they enclose — with the same outcome.

The children's memory comes out of the worker's container. The worker sets aside 20% of its
cgroup limit (or `IAC_SANDBOX_MEMORY_MIB`, chart value `worker.iacSandboxMemoryMiB`), never more
than leaves its own Go budget at the 512 MiB floor: two children when each gets a budget of at
least 512 MiB (a hard ceiling of at most 1.5 GiB each), one when only one does, none below that.
It holds the children's hard ceilings back as a reserve of their own, beside the Ladybug buffer
pool, and derives its Go budget after both, so every child at its ceiling and the parent at its
budget still fit the limit a container OOM kill would enforce, and `GOMEMLIMIT` is always applied.
At the default 4Gi that is one child with a 563 MiB budget and an 819 MiB ceiling. Inside the
child the evaluator keeps its own bounds — the per-scan budget, element and size caps, depth caps,
a number exponent cap — so a well-formed but expensive repository ends as unknown values rather
than as a killed child. On macOS (development only) there is no `RLIMIT_DATA`, and `GOMEMLIMIT`
is soft — the runtime collects harder near it but keeps allocating — so only the deadline bounds
a child's memory there.

**What the evaluator does not model is unknown, never decided.** Variable `type` constraints are
applied (with `optional()` defaults); a constraint that cannot be read, or a value that does not
convert, is unknown. `override.tf` and `*_override.tf` merge into the configuration as Terraform
merges them, module inputs included, with a `dynamic "X"` block counted as an X block. `*.tfvars.json` and `*.auto.tfvars.json` are read, their strings literal as Terraform reads
them (without an evaluation context, so `${` is not a template there); `*.tf.json` is not evaluated and
leaves its repository's Terraform scan partial. A fraction where an integer is expected (`count =
0.5`) is unknown. A finding from a retired rule closes as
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
