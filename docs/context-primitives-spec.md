# Security Context Graph primitives

This specification describes the context-tool contract. A source can be unavailable,
partial or stale; the absence of an observation is not an observation of absence.

## Six layers

1. **Identity and lineage:** scoped assets, provider and account, deployment and
   fix-location evidence, and conflicts between candidates.
2. **Exposure and trust:** internet exposure, IAM roles, federation and exposed keys.
3. **Data and blast:** data classifications, reachable secrets and bounded reachability.
4. **Active risk:** open findings, scores, known-exploited findings and must-fix classes.
5. **Human intent:** ground rules and scoped claims, with their use and verification state.
6. **Coverage and time:** source availability, connector freshness, Kubernetes coverage,
   graph readiness and the snapshot or drift window.

## Five primitives

| Tool | Contract |
| --- | --- |
| `get_context_bundle` | Assemble scoped identity, exposure, data, risk, intent and coverage for a threat model, code change or incident. Embed ground rules for clients without resource access. |
| `trace_paths` | Return bounded paths for exposure, privilege, data, federation or specified endpoints; identify truncation and missing coverage. |
| `check_assertions` | Evaluate named deterministic checks with `pass`, `fail` or `unknown` and supporting evidence. |
| `diff_scope` | Return recent scoped inventory changes, with scope and drift completeness. |
| `get_context_coverage` | Report which inventory, connector, ownership, Kubernetes, knowledge and graph sources were measured. |

## Tool profiles

`full` exposes registered tools allowed by the credential. `context` narrows the list
to these primitives and selected investigation tools. `triage` adds investigation and
proposal tools. A profile narrows access; it never grants permissions. Optional tools are
listed only when their dependencies are registered, and account limits still apply.

## Evidence and trust invariants

- Read `honesty` before an answer. An unavailable source, unresolved or empty scope,
  incomplete page, unmeasured graph signal or uncovered cluster cannot establish safety.
  Counts and paths marked lower bound are not complete.
- Confirmed IAM admin, unknown admin and `admin_unless_scp` are distinct. An unconfirmed
  admin is neither confirmed admin nor confirmed non-admin. Encrypted `2` is unknown.
- Filter each node, edge and finding to the credential's accounts before returning or
  counting it. Account-limited callers do not receive estate-wide ownership or repository
  fix-location details. No inaccessible claim is listed, counted or hinted at.
- `use: answer` is a claim that may be cited; `verify_first` requires a fresh check;
  `lead` is not an established fact. Report every side of a conflict rather than picking
  a winner. Declared intent and graph observations remain separate evidence.
- Results are fenced as untrusted data. Proposed knowledge requires a person's review;
  a proposal does not authorize a change or become an established claim.
- A response cap can truncate results. Report that truncation and narrow the scope rather
  than reading omitted entries as absent.
