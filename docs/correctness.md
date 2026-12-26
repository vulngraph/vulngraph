# Correctness reports and truth cases

When Vulngraph's answer is wrong, say so where you found it. A person or an agent files a
**correctness report**: "this finding says the load balancer is unreachable, but DNS points at it".
An admin checks it, and once it is confirmed pins it as a **truth case**: a probe with the answer
Vulngraph should give. The worker re-runs every truth case after each deploy and every 30 minutes,
so a bug that was fixed cannot come back unnoticed. The design is [ADR 114](adr/114-correctness-reports-and-truth-cases.md).

A report is not a verdict. Nothing here changes a score, a finding, a suppression or a belief, and
nothing runs a cloud action. A truth case only reads.

## Reports stay in this instance

A report names real account ids, hostnames and resource names. It is stored only in this
instance's Postgres, with its evidence and every observation its truth case makes. Vulngraph does
not send it to a model provider, a telemetry endpoint or a tracker. Links are stored as text and
never fetched, and the re-check's log line carries counts and case ids only. Before you copy a
report anywhere public, remove what identifies your estate.

## Filing a report

From an MCP client, ask the agent to check an answer live and, when it is wrong, to call
`report_incorrect`. Over REST it is `POST /api/correctness/reports`:

```json
{
  "subject_kind": "asset",
  "subject_id": "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/web/abc",
  "claim": "exposure tier none: nothing reaches it from the internet",
  "expected": "internet: a public Route 53 record points at it",
  "evidence": "dig web.example.com returns the balancer's DNS name",
  "links": ["https://console.aws.amazon.com/route53/"]
}
```

The subject is a finding, an asset, or an edge written as `<src_id>|<edge_type>|<dst_id>`. Any
signed-in role can file a report. It is rate-limited per user (6 a minute, bursting 10), and a
reporter can have at most 50 open reports (5,000 in all).

## The lifecycle

| Status | Means | Next, by hand (admin) |
| --- | --- | --- |
| `reported` | Filed, not looked at yet. | `verifying`, `confirmed`, `refuted` |
| `verifying` | Someone is checking it live. | `confirmed`, `refuted` |
| `confirmed` | The answer is wrong. Pin it as a truth case. | `fix_proposed`, `fixed_pending_deploy`, `refuted` |
| `refuted` | The answer was right. | `verifying` |
| `fix_proposed` | A `code_fix` proposal fixes it ([code fixes](agent-access.md#code-fixes-through-pull-requests)); it still needs a person's yes. | `fixed_pending_deploy`, `confirmed` |
| `fixed_pending_deploy` | The fix is merged, waiting for a deploy. | `confirmed` |
| `passing` | Its truth case read the expected answer. | none: only a run moves it |

Nobody sets `passing`. A truth case's observed pass moves a `confirmed`, `fix_proposed` or
`fixed_pending_deploy` report to it. When a passing case fails, the case is marked `regressed`
and its report goes back to `confirmed`, with `regressions` counting how often that happened.

Moves are `update_correctness_report` and `POST /api/correctness/reports/{id}/status`, admin only.

The claim, the expected truth, the evidence and a move's note refuse invisible formatting
characters (bidi overrides, zero-width marks): they change how the text reads to the person who
verifies it.

## Truth cases

`pin_truth_case` (or `POST /api/correctness/reports/{id}/truth-case`, admin only) turns a
confirmed report into one truth case: a probe, a field, a predicate and the expected value. A
report has at most one truth case, and there are at most 1,000. `unpin_truth_case` (or
`DELETE /api/correctness/truth-cases/{id}`, admin only) deletes one; its report keeps its status.

Pinning reads the probe once. A field the read does not carry (a typo, a renamed key, a value the
response leaves out when it is zero) is refused, and so is a pin whose read fails, since the path
cannot be checked.

### Probes

A probe is a named read from a fixed allowlist, answered by the same services the finding and
asset pages read. A probe never runs SQL or Cypher you supply.

| Probe | Subject | Fields | Reads |
| --- | --- | --- | --- |
| `finding_context` | finding | any dotted path, for example `exposure.internet_facing` | the finding context, in the shape of `GET /api/findings/{id}` |
| `finding_dependents` | finding | `dependents`, `dependents_known`, `dependents_lower_bound` | what depends on the finding's resource |
| `asset_exposure_tier` | asset | `exposure_tier` | the asset's internet exposure tier |
| `asset_blast_radius` | asset | `blast_radius`, `blast_radius_known`, `blast_radius_lower_bound`, `blast_radius_truncated` | the blast radius at the asset's own depth |
| `belief_claim` | finding | `present`, `claim`, `severity`, `status`, `confidence`, `provenance` | the finding's belief; `present` is false when it has none |
| `asset_present` | asset | `present` | whether the asset is in the live inventory (false once deleted) |
| `edge_present` | edge | `present` | whether a fresh edge of that type joins the two assets |

An edge's type must be one the graph schema registers. `edge_present` reads `false` only when the
absence was observed. Both assets must be in the inventory, and each must map to exactly one
enabled connector whose latest sync completed in full (status ok, not partial, no attempt after it)
within the 48-hour edge freshness window. A full correlation sweep must also be current. An asset's
last-seen time is not enough: a collector stamps it even when that sweep's edge read failed.
Today only an AWS asset maps to a connector (by its account). For an asset of any other provider,
an account no connector or two connectors read, a partial, failed or stale sync, or an asset that
is gone, the read is `unknown`. So for those, `edge_present` proves presence only.

Re-check runs between a deploy's boot and its first correlation sweep record what the previous
code wrote. Only the first run after the sweep counts as the after-deploy check.

### Predicates and unknown

`equals`, `not_equals`, `at_least` (a number), `contains` (a substring, or an element of a list)
and `is_unknown`.

Unknown is never a pass:

- A probe that cannot read (a failed query, a subject that is not there, a timeout) is `unknown`,
  whatever the predicate.
- A field absent from what the probe read is no observation, and is `unknown` for every
  predicate, `is_unknown` included.
- A field Vulngraph itself reports as not measured (a sibling `<field>_known: false`, an enclosing
  `known: false`, a `null` the probe emits, or the exposure tier `unknown`) passes `is_unknown`, and
  every other predicate is `unknown`. So `not_equals 0` on a blast radius that was not measured is
  `unknown`, never a pass.
- `equals` and `not_equals` judge only a scalar of the expected JSON type: on an object, a list or
  a value of another type they are `unknown`. On a count that is a lower bound (a sibling
  `<field>_lower_bound` or `<field>_truncated` is true) they are `unknown` too; `at_least` passes
  when the floor already reaches the minimum, and is `unknown` when it does not.
- An `unknown` run moves no state: it neither passes a pending case nor regresses a passing one.
  A passing case whose last 3 runs were all `unknown` reads `stale: true`, with `last_pass_at`: it
  passed once, and nothing has observed the answer since.

## Re-checks

The `truth_case_recheck` job runs on its own `truths` lane (one worker, one attempt) every 30
minutes, and after a deploy: when the worker starts with a binary version no run has recorded, it
enqueues a run that waits until a full correlation sweep has completed since the worker started.
Only a complete run after that sweep records the version, so a run before the boot correlate never
counts as the after-deploy check.

A run starts probes for at most 20 minutes, four at a time, each within 30 seconds, and records
each result as it completes, with the last 20 runs as history. Cases the budget leaves are skipped,
keep their last result, and are counted. Each subject is read once per run, however many cases
read it. The run sets `graph_truth_cases{result="pass|fail|unknown"}` and logs one summary line
with the counts and at most 10 regressed case ids. A rise in `fail` after a deploy is a regression;
a rise in `unknown` is a read path that stopped working.

`recheck_truth_cases` (or `POST /api/correctness/truth-cases/recheck`) runs probes now and returns
pass, fail or unknown for each, for any signed-in role. It records nothing and moves no state. Each
case costs one token of a per-user budget (2 a minute, bursting 4), at most 10 cases a call, and all
requests on one server share four probe slots.

## MCP tools and routes

| MCP tool | REST | Who |
| --- | --- | --- |
| `report_incorrect` | `POST /api/correctness/reports` | any signed-in role, rate-limited |
| `list_correctness_reports` | `GET /api/correctness/reports` | any signed-in role |
| `get_correctness_report` | `GET /api/correctness/reports/{id}` | any signed-in role |
| `update_correctness_report` | `POST /api/correctness/reports/{id}/status` | admin |
| `pin_truth_case` | `POST /api/correctness/reports/{id}/truth-case` | admin |
| `unpin_truth_case` | `DELETE /api/correctness/truth-cases/{id}` | admin |
| `recheck_truth_cases` | `POST /api/correctness/truth-cases/recheck` | any signed-in role, rate-limited per case |
| `list_truth_cases` | `GET /api/correctness/truth-cases` | any signed-in role |

None of the tools is open to a credential limited to some accounts, and the service refuses such a
credential itself: a report names resources in any account.
