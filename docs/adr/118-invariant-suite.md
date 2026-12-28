# ADR 118 — The invariant suite: every read surface says what it measured

**Status:** accepted (2026-12-28) · builds on the degraded-input rule in CLAUDE.md, ADR 114
(correctness reports and truth cases) and ADR 087 (no autonomous remediation; the suite only
reads)

## Context

Nine production audits found the same shape of bug again and again: a read surface receives
degraded input and returns a value that looks like a good one. A blast radius of 0 when the walk
failed, an empty workload list on an EKS cluster nobody collects inside, a queue whose scan cap
silently dropped the oldest must-fix decision, a Home card and a Drift filter that count
"newly exposed" differently, an MCP tool that disagrees with the REST route its own description
says it mirrors. Each fix landed with a unit test for its own case. Nothing checked the next
surface.

The surfaces are many (55 read MCP tools and 90 documented `GET` routes at the time of writing)
and they change every week. A check has to find them itself, and has to fail when a new number
arrives without saying how it reads when its input is missing.

## Decision

1. **The denominator is discovered, not listed.** `internal/invariants.Discover` reads every
   `tool{...}` literal in `internal/app/mcp` and keeps the `annRead` ones (an `annLiveRead` tool
   calls a cloud API and is out of scope), and every `GET` in `openapi/`. It cross-checks both
   against `perfassurance.Discover`, so a surface one discovery sees and the other does not fails
   instead of leaving the scope.

2. **Every value is classified (K4, static).** `internal/invariants/knownness.yaml` maps each
   (surface, JSON path with `[*]`) to `exact`, `flagged` (a companion path, a mode `known`,
   `lower_bound`, `complete` or `unknown_reason`, and the dimension it depends on) or `exempt`
   with a reason. A static test in `go test ./...` requires a class for every numeric or array
   property of every 2xx `GET` schema, and for every key path the read tools returned in the
   last recorded run (`testdata/mcp_keypaths.json`). It also fails on a class whose path no
   longer exists. A heuristic proposes classes (`-update`), marked `proposed: true` until a
   reviewer confirms them. A proposed class is checked like a confirmed one.

3. **The integration suite runs production code against a scripted estate.**
   `TestInvariantSuite` (`cmd/graph`) starts the production `worker()` and `serve()` in one
   process, on a Postgres and a ClickHouse database created for the run. Only the external
   boundaries are swapped, through the seams in `cmd/graph/seams.go`: the collectors (replaced
   after the worker wires the production ones), the AWS Organizations discoverer, the OSV client
   and the image source. Every default is the production wiring, which
   `TestSeamsDefaultToProduction` pins, and only the suite's files may assign a seam. The feeds
   that reach the internet (KEV, EPSS, the malicious-packages feed, Amazon and Oracle Linux
   advisories, the domain monitor, the takeover probe) are off through their production
   switches, there is no LLM, and the per-user budgets of the costly tools (alert context,
   Cypher, LLM) are off, as an operator may set them: the suite checks answers, not limiters. Nothing leaves loopback, so the suite needs no account, token
   or secret, and any contributor can run it with the repository's compose stack.

4. **The estate is a manifest of awkward cases, each with a clean twin.**
   `internal/invariants/estate` returns real `collect.Result` shapes for a fictional `acme`
   estate: an org connector whose discovery finds two accounts (`111111111111`,
   `222222222222`), two EKS clusters with no Kubernetes connector, a Debian image whose base
   layer could not be read and which has no os-release, Debian 12 and Debian 11 images sharing a
   package version, a kernel host with 10,050 synthetic advisories (past the 10,000 at which the
   OSV walk used to stop), an asset type the graph does not load and a role the graph names but
   the inventory does not hold, repositories with 2,000 and 2,001 packages, 1,001 pending
   decisions of which the oldest is on the critical finding, accountless GitHub drift, an
   instance with open findings that is gone at sweep 2, a public RDS whose only security group
   admits itself, an ECS service whose execution role is not collected, and an all-ports-open
   group with no members. `manifest.yaml` names each subject's degraded dimensions, the fields
   that must not read as measured, its twin and its named facts. Pending decisions are seeded
   through the reasoning cache's write API, never raw SQL. The kernel's advisory records are
   synthetic and labelled so (`DEBIAN-CVE-2099-*`); every other package version the estate runs
   (the Debian 12 and 11 images, a RHEL 9 host) is answered from the recorded OSV corpus
   (`internal/invariants/corpus`, real Debian and Red Hat advisories), and a version neither
   holds is answered as having none and counted.

5. **Sweeps are real and quiescence is a condition.** Connectors are created and synced through
   `POST /api/connectors` and `POST /api/connectors/{id}/sync`, with `SYNC_INTERVAL` far out.
   The suite waits until River has nothing available, running or retryable, no follow-up is
   still scheduled, and the graph
   generation is stable. The advisory match, image and VM-vulnerability sweeps and the boot
   correlation are scheduled minutes to hours out in production; once nothing else is pending
   the suite moves each one's scheduled time to now, once, as if that time had passed. It never
   inserts a job. Sweep 1 waits for the boot's full correlation; sweep 2 is followed only by
   the partial correlation a sync causes, as in production, where the next full one is up to
   30 minutes away.

6. **The checks.** Every read tool is called with every enum value, the manifest's ids, integers
   omitted, 1 and the maximum, and pairs of the varied arguments, at most 20 calls per surface,
   as the UI session, an unlimited API key over `/api/mcp` and a key limited to one account.
   Every `GET` is read the same way, its `{id}` filled from the manifest.
   - **K1**: a 0 or `[]` on a degraded subject must have a companion that does not read as
     measured. **K2**: a count on a subject whose count is a floor must say lower bound.
     **K3**: on clean twins the other subject's named unknown fields and lower-bound
     dimensions must say measured. Other inputs can still be unknown; the account-limited
     key is also told that what spans accounts is not shown to it.
   - **P** (`parity.yaml`): pairs that must agree, under each caller, flags included. A row is
     generated for every tool whose description says "as GET /api/X" and deep-compares the two
     documents, ignoring paging (`response_truncated`, `next_cursor`, `listed`) and prose a tool
     adds for its reader (`*_note`, `*_hint`). An MCP envelope around a REST list is unwrapped,
     and both sides get the same page size. Hand rows pair other surfaces (Home's newly exposed
     and Drift's exposure filter, the queue and the decisions summary) and relational rows
     compare a surface with a fact (every queue entry points at an open finding, an asset's
     propagated risk is at least its worst finding, every `limit` and `max_*` bounds its list).
     A static guard requires a row or an exemption for every "as GET" tool and lists the route's
     query parameters the tool does not take, so a filter added to one side shows up.
   - **C1, C2** (`caps.yaml`): the pending-decision scan cap, the 2,000-package repository read,
     the kernel's advisory pages and `max_blast_radius` are seeded one over and exactly at their
     value. Over, every surface sets its flag and the count reads as a floor, never as "could not
     be read"; at it, every flag is clear. The static check reads each value back from its source.
   - **D4**: every open finding's resource page opens, or the finding says the resource is gone
     or unknown.
   - **Oracle facts**: no internet edge through the self-referencing group; an image's findings
     equal its standalone scan, whatever other images exist and in whatever order they arrive.
   - Every check reads `GET /api/graph/status` before and after, and is retried once if the
     graph was rebuilt in between. A second rebuild fails it.

7. **Exemptions expire and expected failures must keep failing.** `exempt.yaml` entries carry a
   reason and an `expires_at`; an expired one fails the static check. An `expected_fail` names
   the fix the check waits for. The check still runs, and if it passes the suite reports
   `unexpected_pass` and fails, so the entry is removed with the fix.

8. **CI.** A job `invariants`, in the merge queue and on `main` (`if: github.event_name !=
   'pull_request'`), on its own compose project, runs the suite with a 25-minute budget and
   uploads INVARIANT_REPORT and the recorded REST and MCP responses. It is in `CI required`. A
   pull request, a fork's included, gets the static half in `unit`.

9. **Deletion and sweep stability (D1, D2, D3, D5).** After the phase 1 checks the suite runs
   sweeps 3 to 9 with faults in the scripted AWS collector's Result (`estate.Script`: a
   refusal, a throttle, a deadline, a 5xx, a cut page, a payload lost after its claims) and HTTP
   faults in the fixture the production GitHub collector reads a second installation from, which
   is large enough to split into an installation unit and two batches. **D1**: a sweep that
   faults in scope S retires nothing in S (no asset deleted or hash pruned, no finding resolved,
   no fresh edge lost), and whatever it retires is absent from a listing it claimed complete for
   that account, region and type, or is proved gone (Superseded, OCI terminal). **D2**, the twin
   that keeps D1 from passing by retiring nothing: a resource really gone is retired by a later
   full sweep, and one deleted in a listing read in full is retired in the faulted sweep itself.
   **D3**: a budget-only throttle or deadline with progress reads `in_progress` with cause `budget`, a refusal `partial`
   with a note naming the permission, a 5xx, a cut page or a dropped repository `partial`, and
   `GET /api/connectors` and MCP `list_connectors` agree. **D5**: two identical full sweeps change
   no finding's state, churn no asset hash, emit no drift, count no delivery mismatch, and leave
   every sync fingerprint, reasoning-cache fingerprint and decision record as it was.

10. **The provider conformance kit (CK, C0, Q), static.** `internal/invariants/conformance` is a
    fault DSL over httptest protocol fixtures (AWS in every wire protocol, with EC2, GuardDuty,
    RDS and IAM scripted; a GitHub App installation) and the collector contract: a partial read
    is unknown, never deleted; asset-retirement claims are per type and per account and met by what was
    delivered; a throttle or a deadline is BudgetOnly and a refusal names its permission; a
    failed unit leaves only its own scopes unread, the run's note sums its units', a retried unit
    counts once. Each provider runs it against its production collector in its own package on
    every pull request, and a provider whose package runs no kit needs an exemption. **C0** finds every bound by its shape and requires it
    seeded in `caps.yaml` or exempt with a reason in `caps_exempt.yaml`. **Q** reads every
    queryable label with each Cypher comparison on a type the graph holds none of, and requires
    the coverage caveat.

## Consequences

- A new number on a read surface cannot ship unclassified, and its class is then checked against
  degraded subjects on every merge.
- A new awkward case is a manifest entry and a few lines of scripted collector, not a new test
  harness.
- The suite runs the whole worker, so it is slower than a unit test and runs only in the merge
  queue and on `main`. The kernel host's advisory count is the main cost; it may be lowered,
  never below the 10,000 it guards.
- The heuristic's proposals start as `proposed: true`. Until a reviewer confirms them, a wrong
  `exact` proposal on a degraded value is caught only where a manifest subject names that field
  in `unknown_fields`.
- The suite does not yet cover a Kubernetes connector; both EKS clusters are the degraded case.
  Recorded real advisories and image layouts are replayed offline.
- The conformance kit covers AWS and GitHub. GCP, Azure, Kubernetes, OCI and the identity
  providers predate it and are exempt until each has a fixture; GCP is next.
- Most of C0's catalogue is the heuristic's, `proposed: true`: every bound is listed,
  but until a reviewer sorts them, an unseeded bound that cuts an answer is caught only as a
  proposal awaiting review.
