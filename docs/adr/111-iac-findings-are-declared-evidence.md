# ADR 111 — IaC findings are declared evidence, never a live compliance failure

**Status:** accepted (amends [ADR 093](093-requirement-level-compliance-frameworks.md): the
*failing* rule and the scope rule)

## Context

The GitHub collector scans a repository's Terraform, Kubernetes manifests and Helm charts and
raises each misconfiguration as a finding with source `iac`, a live registry check ID
(`gcp-gce-public-ip`) and the repository as its resource. Compliance read every open finding
as evidence of failure, and an open finding also brought its cloud into scope. A production
estate with only AWS and GitHub connectors reported CIS-GCP-4.1, CIS-GCP-6.2, CIS-AZ-6.5 and
two Kubernetes controls as failing, and NIST SP 800-53 requirements behind the same checks,
on sample Terraform in a fork. Nothing in that estate runs on GCP or Azure.

An IaC finding is not a measurement of a deployed resource. The code may be a sample, a fork
or a reusable module never applied as written, and a setting applied elsewhere is invisible
to the scan ([known limitations](../known-limitations.md)).

## Decision

1. **Only live evidence fails a control or requirement.** `finding.OpenCheckIDs` splits the
   open check IDs into live (every source but `iac`) and declared (`iac`). Compute and the
   requirement rollup fail on live only.
2. **A declaration never brings a cloud into scope.** A control for a cloud with neither a
   configured connector nor inventory stays out of scope whatever code declares. A live
   finding still brings its cloud into scope (unchanged).
3. **On a connected cloud, live evidence decides too.** If the declared resource is deployed,
   the live check grades it and fails the control. If the live check passes, the declaration
   was not applied as written, or was changed after; failing the control on it would let code
   overrule the observation. If the live check could not evaluate (stale cloud, missing
   evidence), the state is not assessed or unknown, as it would be without the declaration.
4. **The declaration is shown apart.** Each control and requirement lists `declared_checks`,
   worded "declared in code; no live evidence" in the UI, and the auditor CSV carries it in a
   last column, `declared_in_code_checks`. The export's `failing_resources` counts live
   resources only.

## Consequences

- A misconfiguration only code declares no longer turns a control red. It shows as a separate
  signal, and the IaC finding itself is unchanged in Findings.
- A repository that deploys to a connected cloud gets no extra failures from its IaC; its live
  resources carry them.
- A new source that raises registry check IDs from code must be added to the declared side
  (`finding.SourceIaC`), or its findings fail controls as live evidence.
