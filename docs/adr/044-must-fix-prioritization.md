# ADR 044 — Evidence-backed "must fix" prioritization

**Status:** accepted (implemented 2026-07-07; amended 2026-07-10, 2026-07-15, 2026-07-30) · amended 2026-10-23 (storage superseded by ADR 075; containment moved to the critical tier) · amended 2026-12-24 (contained needs exposure evidence; active compromise is must_fix; a KEV package is never blank)

> **Amendment (2026-10-23) — storage superseded by ADR 075.** These outputs live in
> `finding_enrichment` (ClickHouse), written by enrichment writers (enrich and the
> KEV refresh) and LEFT JOINed on read; `findings` has no enrichment columns.

> **Amendment (2026-10-23) — containment moved to the critical tier.** `runs_package`,
> `runs_image` and `runs_container` are in the uncapped critical tier, enforced by
> `graphschema.TestReachAndInheritTypesAreCritical`, because the bulk tier's shared row cap
> starved alphabetically-late types to zero and silently disabled the "contained" demotion.
> The "Deliberate divergence" section below is superseded: the 150k per-type cap and the
> "failed bulk pass reports reach incomplete" consequence no longer apply to containment. The
> bulk per-type cap is now 500k (`asset/repo.go` `syncBulkPerTypeLimit`).

## Context

The contextual score answers "how bad is this in the abstract", but operators need
"which of these many findings must I fix *now*, and which is longstanding hygiene I can
leave?". A hypothetical example of the failure: an IAM privilege-escalation finding,
open for years on a role that can only be assumed through an identity provider with MFA,
scores high — yet it is not urgent, because an external attacker cannot reach it and the
assumption path is gated by a real control. Three signals that decide real urgency were **present in the graph / the
collected data but never scored**: (1) whether an attacker can actually *reach* the
resource from the internet, (2) how *long* the finding has existed, and (3)
*compensating controls* (MFA-required / IdP-federated assumption) that neutralize
the path. So a high score was conflated with "must fix", and controlled/unreachable/
longstanding findings drowned out the few that matter.

## Decision

Two orthogonal, fail-open mechanisms, both mirroring the existing additive-scorer
(ADR 014/024) and the ADR-043 `safety_class` pattern:

1. **New enrich `Source`s adjust the score** with the missing evidence:
   - `InternetReach` — promotes transitively internet-reachable resources (+points
     by hop distance) and **strongly demotes definitively-unreachable** ones
     (negative points, *not* suppression — "strong demote, not silence": internal/
     lateral risk stays visible, just far lower).
   - `IdentityHygiene` — reads real IAM metadata (MFA, federation, key age,
     activity). **Demotes to monitor** (`Suppress`) a privesc path gated by a
     compensating control (MFA-required or SSO/SAML/OIDC federation); **elevates**
     genuinely weak identities (no-MFA console user, wildcard trust, un-MFA'd human
     who can federate in).
   - `FindingAge` — demotion-only nudge for findings present > 90d / > 1y.
2. **A persisted `must_fix_class` tier** (CH columns, like `safety_class`), computed
   at enrich by a pure classifier: **`must_fix` = internet-reachable AND exploitable
   (KEV or active privesc) AND real blast radius AND present AND uncontrolled**;
   `contained` (unreachable), `controlled` (compensating control), `elevated`
   (high-signal but not all conditions). For an assume-chain privesc
   (aws-privesc-15/-16), "active" means proven: a principal it reaches is known
   to be admin and its trust admits the holder without a condition. A path whose
   target's privilege cannot be decided is unknown and is held at `elevated`,
   never promoted to `must_fix` and never demoted to `routine` for being unknown. A leaked secret (`ghas_secrets`) is graded
   on its own axis instead, since a working key works from anywhere once read. The
   only evidence that a key works is GitHub's validity check (the alert's
   `validity`: `active`, `inactive` or `unknown`, absent where validity checks are
   off); Vulngraph runs no check of its own. A non-test-mode credential in a
   public repository is `must_fix` when validity is `active` or unknown (unknown
   is never treated as safe, but its reason says "validity unknown" rather than
   that the key works); in a private or `internal` repository it is `elevated`;
   a test-mode credential or one GitHub reports `inactive` is `contained`
   (`assessGHASSecretsMustFix`). A `must_fix_reason` string carries the
   evidence ("internet-reachable (2 hops) · KEV · blast 42"), surfaced on the list
   and a "Must fix" Findings view (the default landing).

**Reachability is computed once per graph rebuild as a Ladybug node signal**
(`internet_hops`, a bounded attacker-movement BFS from internet-exposed seeds —
`graphstore/reach.go`), read per-finding for free via the cached `TryNodeSignals`
(exactly how `exposed`/`privesc_count` already work). NO per-finding reverse BFS —
that is the cost ADR 024 exists to avoid. The BFS deliberately traverses only
attacker-movement edges (`executes_as`/`has_role`/`can_assume`/`can_escalate_to`/
`accesses_secret`) and **excludes `federated_access`** — an SSO-only admin role is
reachable via the federated identity (Okta + MFA), NOT from the raw internet, so it
correctly lands `contained`+`controlled`. Adding the column bumped the Ladybug
`SchemaVersion`.

### Guardrails (the design's load-bearing invariant)

**Absence of evidence never demotes.** Unknown reachability, missing identity
metadata, a nil provider, or a graph read error contribute *nothing* — a demotion
requires *positive* evidence of a control or of unreachability, and a must-fix
promotion requires positive reachable+present evidence. **KEV is never demoted** by
any source (central `score.go` Page floor + a per-source self-check). This is what
prevents the noise-reduction from ever hiding real risk.

The enrich fingerprint version is bumped (one-time global re-enrich so the new scoring
takes effect) and gains a `ReachBucket` input so a topology change that makes a
resource reachable re-scores it. `enrich` does not import `graphstore`/`respond`
(ADR 010) — small classifier helpers and the reachability sentinels are duplicated
with tests, as ADR 043 did.

## Consequences

- The "Must fix" view is a small, defensible, evidence-backed set from day one; the
  years-old-privesc-behind-SSO class is demoted out of it with the reason shown.
- Advisory only — `must_fix_class` does not gate the OPA policy (ADR 030); it labels
  and filters. Demotions cap/reduce the score; the reasoned `respond` verdict remains
  authoritative.
- Orthogonal to `safety_class` (ADR 043): "must I fix it?" vs "will fixing it break
  something?" — a must-fix finding is often `risky` to fix; together they are the
  full triage matrix.
- One-time re-enrich sweep on deploy and a full Ladybug rebuild — both normal,
  expected, and self-healing.
- The compensating-control demotion depends on trust-policy metadata from the
  collector; where that metadata is absent the demotion simply does not fire (fail-open).

Cites ADR 043 (the safety_class pattern it mirrors), 024 (change-driven enrich +
fingerprint), 025/026 (the graph + node signals), 014 (the additive scorer), 030/005
(the reasoner it complements), 031 (human-identity federation), 010 (layering).

## Amendment (2026-07-10) — reach edges are uncapped and truncation fails open

Two gaps in the original implementation undercut the "absence of evidence
never demotes" invariant:

1. `has_role` — listed here as a reachability edge — actually sat in the CAPPED
   bulk sync tier (combined 500k-row limit) with no `ORDER BY`, so on a large graph
   truncation was nondeterministic per rebuild. Reach paths through instance profiles
   could silently vanish.
2. A node present in Ladybug but missing its reach edges read `ReachNone`
   ("definitively unreachable"), which classified its findings `contained` —
   demoted with the missing edges as the only evidence. A transient bulk-pass
   failure did the same to the whole graph generation.

Changes (with a `SchemaVersion` bump): every `Reach` edge type must be in the critical
(uncapped) tier — enforced by `TestRegistryConsistency` in `internal/graphschema`;
the bulk fetch is per-type capped (`LIMIT n BY edge_type`) and deterministic
(`ORDER BY` before the caps); and the sync carries truncation accounting
(`asset.EdgeSyncResult`) so an incomplete reach fetch degrades not-reached nodes
to `ReachUnknown` — must-fix runs fail-open instead of demoting. The
`graph_ladybug_reach_complete` and `graph_ladybug_edge_cap_hit` gauges alert on it.

## Amendment (2026-07-15) — supply-chain + image reachability lineage

The must-fix reachability traversal now also walks the container-image supply-chain
lineage `package ← runs_package ← container_image ← runs_image ← k8s_pod → internet`
(alongside the existing repo lineage), so an image-vuln finding on an internet-exposed
pod reaches `must_fix`/`elevated`. See ADR 057 for the image→package→CVE scanner and
the `runs_package` edge that lineage rides on. The enrich gate that decides *when* the
reachability BFS runs was also widened to network-addressable resource types — see
ADR 060.

## Amendment (2026-07-30) — containment inheritance; the 2026-07-15 lineage was never implemented

The 2026-07-15 amendment described the image lineage as working, but no code walked
it and no end-to-end test covered it. Once image scanning (ADR 057) produced findings,
image package findings — including critical and high severity ones — carried an
**empty** `must_fix_class` and fell to the `monitor` band. Two independent gaps, either
one sufficient:

1. **The BFS could not walk containment.** `runs_image` and `runs_package` were never
   `Reach` edge types, and `internetHops` traverses only `ReachEdgeTypes()`. Even had
   they been, `maxReachDepth = 3` is one hop short of a package:
   internet→ingress(0)→service(1)→pod(2)→image(3)→**package(4)**.
2. **The classifier never asked.** `assessSupplyChainMustFix` consulted only
   `PackageDeployExposure` (the repo/`deploys_to` lineage) and returned blank on
   `!anyDeployed`. An OS package inside a base image has no dependent repo and no SBOM
   entry, so that path can *never* resolve for the apk/deb findings image scanning
   exists to produce.

### Decision: containment is inherited, not traversed

Containment (`runs_container`, `runs_image`, `runs_package`) is declared `Inherit` in
`internal/graphschema`, and `internetHops` runs a post-BFS closure that copies a
reached node's hop count to everything inside it **without incrementing depth**.

A package inside an image on a pod is not three hops further from the internet than
that pod — it *is* that pod's attack surface. Modelling it as inheritance is both more
truthful and cheaper than the alternative of raising `maxReachDepth` to 5, which would
have loosened every identity chain (`can_assume` → `can_escalate_to` → …) at the same
time and inflated reachability corpus-wide. Containment therefore stays out of
`ReachEdgeTypes()`, which remains strictly attacker *movement*.

`assessSupplyChainMustFix` now weighs both lineages independently: exposure found by
either earns `elevated`; `contained` requires that at least one positively resolved and
neither found exposure; neither resolving still leaves the class blank (fail-open).

### Deliberate divergence from "every reach type is critical-tier" (superseded — see the 2026-10-23 amendment)

The 2026-07-10 fix above put every `Reach` type in the uncapped critical tier so a row
cap can never hide a path. The `Inherit` types are **bulk** tier and stay there: the
three are high-cardinality, and moving them into an uncapped fetch would remove the
runaway guard that bounds worker memory.

Truncation safety comes from `EdgeSyncResult.ReachComplete()` instead, which now covers
`Inherit` types as well as `Reach` types — a truncated `runs_image` degrades reach to
`ReachUnknown` (fail-open), never `ReachNone`. One consequence is intentional: because
containment lives in the bulk tier, a *failed bulk pass* now reports reach incomplete
where it previously did not. Losing demotions during a bulk outage is the safe
direction; silently marking image CVEs "contained" is not.

The per-type bulk cap (150k) applies to `runs_container`, `runs_image`, and
`runs_package`; exceeding it degrades reach to `ReachUnknown` as above. A `LogicVersion` bump forces
the one-time full re-enrichment that makes this apply to the standing corpus (ADR 069).

## Amendment (2026-12-24) — contained needs exposure evidence; active compromise; KEV never blank

A production audit found three gaps against this ADR's invariants.

**1. "Contained" rested on missing exposure evidence.** Sixteen public-IP EC2 instances in
public subnets were `contained`, with every CVE finding on them, while their asset exposure
tier read `unknown`. The reach walk seeds from `exposed_to_internet` edges and wrote `ReachNone`
for every loaded node it did not reach, gated only on edge truncation. The exposure tier
(`asset.Service.ExposureTier`) says `none` only after a full exposure sweep completed within the
edge freshness window. Without a sweep, the sweep's own edges have aged out of every fresh read,
so a missing seed is no measurement, yet the walk treated it as one.

Decision: the reach signal and the exposure evidence are decided by the same predicates, at the
edge fetch that feeds the walk. `asset.SweepFresh` is shared by the exposure tier and
`asset.Service.AllEdges`, which sets `EdgeSyncResult.ExposureUnswept` when no fresh sweep is on
record or its marker cannot be read. `ReachComplete()` is then false, so every node the walk did
not reach is `ReachUnknown` (the existing fail-open path, with its gauge). Per node, an asset whose
own metadata claims an exposure that no edge draws (`asset.ExposureClaimed`, the same predicate
that makes its tier unknown) is `ReachUnknown` too. A drawn seed stays positive evidence either
way. The graph schema load revision was bumped, so stale snapshots rebuild.

One case still differs: the exposure tier is also unknown for an asset row written after the
latest sweep's inventory view, and the walk does not read row write times. Reading them would
make the load digest's topology half change with every re-collection, which turns the
rebuild gate off. This is recorded in known limitations.

**2. An observed active compromise is must_fix on the threat itself.** A GuardDuty credential
exfiltration finding (score 81) was only `elevated`: `must_fix` needed an internet path and a
blast radius of 5+, which the identity a stolen credential belongs to never has. A page-floored
threat detection (`activeThreat`: credential exfiltration, malware, crypto mining, a critical
GuardDuty verdict) is evidence the attacker is already in, so reach and blast say nothing about
urgency. `classifyMustFix` now returns `must_fix` for it, after the controlled and contained
gates (which never apply to it anyway). The reason says it rests on the threat and lists the
reach and blast evidence that was also read. A source that marks such a finding expected cannot
demote it: the threat floor is a page floor, which overrides suppression in the score and in the
consistency gate (INV-2, `suppressionApplied`), so an active threat stays `must_fix` whatever a
suppressing source says. Presence is weighed by threat kind. Stolen credentials stay usable after
the resource they came from is gone, so credential exfiltration is `must_fix` whether or not the
resource is still seen. A host-bound threat (crypto mining, malware) on a resource with positive
evidence it is gone (seen, but not within the 7-day freshness window) is `elevated`, with a reason
saying the host is gone; a resource never seen is unknown, not gone, and stays `must_fix`.

**3. A KEV package is never blank.** A known-exploited package whose deployment neither lineage
resolved (no repository dependency, no image or host running it) had a blank class, which drops
it out of every must-fix view. It is now `elevated`, with a reason that says where it runs is
unknown. It is never `must_fix` without reach evidence. This keeps both invariants: absence of
evidence does not demote it (blank was a silent demotion in practice), and KEV is never demoted.

The enrichment logic version moved to v15, so findings whose class moves re-enrich once.

## Amendment (2026-12-24) — blast radius needs a current correlation sweep

Staged correlation failed every run for about a day in production. A failed sweep publishes
nothing and writes no marker, and the edges it last wrote age out of every reader 48 hours after
their last stamp. Reach already degraded on the stale exposure marker; blast radius did not. Once
the IAM edges aged out a role "touched nothing", which reads as safe, and before that an asset
added after the last good sweep had no role and no assume paths, a measured 0.

Decision: a blast walk is trusted only when a full correlation sweep stands behind it
(`asset.SweepCovers`). The sweep must have completed within the edge freshness window, and the
seed must have been first seen before the sweep's inventory view, less `FirstSeenInsertMargin`
(the 30-minute sync job timeout plus clock skew; first-seen is stamped when collection starts and
the row lands within the job). The marker is the exposure rule's, which is written only after
every rule's edges, annotations and withdrawals of a full sweep; an unreadable marker is stale.
Otherwise the walk returns `asset.ErrBlastStale` with its reason. The check sits at each place
graph edges are walked for blast: `asset.Service.walkBlastRadius` (the ClickHouse walk and its
account summary), the engine's retained-adjacency walk (`engineBlastProvider`), and the engine
count in enrichment (`enrich.BlastRadius.Sweep`, without which the engine count is not asked).
Enrichment reports the source unmeasured as not ready, so the finding is enriched again once a
sweep covers it. Must-fix holds a privilege-escalation path whose blast was so unmeasured at
`elevated` rather than `routine`. The graph reach walk reads a node first seen after the sweep's
view as `ReachUnknown`, never `ReachNone` (`EdgeSyncResult.ExposureView`, carried in the
snapshot). First-seen does not change on re-collection, so the load digest's topology half stays
stable. The enrichment logic version moved to v16 and the graph schema load revision to 7.

Costs and side effects. The check takes the seed's first-seen time from the row enrichment already
fetched (`asset.WithFirstSeen`), or reads it once per finding; the marker read is reused for a
minute. A resource with no asset row is `ErrNotFound`, answered as before, never stale. A finding
unmeasured only for want of any current sweep (`Score.AwaitingSweep`) is retried every 2 hours,
not 30 minutes, so an outage does not re-enrich the estate every half hour. During an outage a
decision reuses its cached plan only when its fingerprint without the blast walk's parts
(`reasoncache.ContextFingerprint`, stored as `context_fingerprint`) is unchanged; it is then not
recorded, notified, counted as a repeat or cached (`respond.freshnessOnly`). Any other change (band,
KEV, check, exposure) reasons as usual. A resource the newest sweep has not reached is no outage. The class an
outage can raise, `elevated`, does not alert.

## Amendment (2026-12-24) — reach, supply-chain lineage and identity blast honesty

A live MCP accuracy audit found three more ways a must-fix input read as a measurement when it
was not one.

**1. A served "not reached" outlived the sweep behind it.** The reach walk's `ReachNone` was
gated on the exposure sweep being fresh when the graph was built, but the graph is rebuilt only
when a sync is requested, and a failed full correlation sweep requested none. While correlation
kept failing, the last good build kept serving `ReachNone`, and its findings stayed `contained`.

Decision: the reach claim carries its own expiry. `asset.EdgeSyncResult.ExposureSweptAt` (also in
the snapshot) is when the sweep behind the seeds completed; the graph serves a `ReachNone` only
while that sweep is fresh (`asset.SweepFresh`), at the one chokepoint every node-signal read
passes (`graphstore.Service.servedReach`). Past it the node is `ReachUnknown`, so the contained
gate does not fire and the reachability factor contributes nothing. A failed full sweep also
requests the graph sync, so the rebuilt graph's own rows (explore and Cypher read them) degrade
too; an unchanged load set costs only the read. A node first seen after the sweep's view stays
`ReachUnknown` as before (`asset.FirstSeenAfterView`, the predicate `asset.SweepCovers` applies to
the blast walk). The graph schema load revision moved to 8.

**2. A supply-chain package was contained without its repository lineage.** A libcrypto3 CVE on
an ECS Fargate service with no public IP was `contained` ("package is deployed but not
internet-reachable") because its image lineage resolved and found no path, while the finding
context said `repository_lineage.repo_read` unknown and `exposure_known` false. The repository
walk returns nothing when no `depends_on` edge names the package, which cannot tell "no
repository ships it" from "the repository SBOMs were not read", and a repository that declares
a package may deploy it to a workload the runtime lineage never sees.

Decision: `contained` needs every place the package runs, and every deploy path it could take,
to have been read.
- The package is deployed and its walk found every place it runs (`asset.RuntimeProven`): the
  deploy state is `deployed`, no fan-out cap cut the walk, and when it ships in a container
  image every container runtime has a workload inventory (`WorkloadInventory.Complete`). The
  package node's graph reach is `ReachNone` whenever the walk did not reach it, whether or not
  anything runs it, so that alone proves nothing: an image no workload runs is unknown, not
  "deployed but not internet-reachable", and a package running on an inventoried ECS service
  while an EKS cluster has no workload inventory may run there too. `ClassifyDeploy` still calls
  such a package `deployed` for scoring (the score makes no containment claim, so it keeps the
  one deploy state); only the proof is withheld. A failed inventory read withholds the proof
  and leaves a running package deployed.
- The runtime lineage (images and hosts, `runs_package`) found no internet path, as before,
  and the repository SBOM lineage was read in full (`asset.RepoSBOMCoverage.FullyRead`:
  every readable repository SBOM read). Then the `depends_on` edges name every repository that
  declares it, and the verdict is the ordinary `contained`.
- A distro package (`asset.RuntimeOnlyPackage`: purl type `apk`, `deb`, `rpm`, `alpm`) has no
  repository path: a package manager installs it into an image or onto a host, and the
  repository dependency graph Vulngraph reads is built from manifests. Its runtime lineage is
  its only deploy path, so it may be `contained` on that lineage alone with the SBOMs unread,
  and the reason says so: it rests on the runtime lineage (the images and VMs that run it), the
  repository SBOM lineage is unread. This is the audit case. A repository that submits a distro
  package to the dependency graph by hand is not read as a separate deploy path; where its
  `depends_on` edge exists, the repository lineage still reports any exposed deployment.
- Any other package with the SBOMs not all read is blank (unknown), not `contained`, whichever
  lineage resolved. A known-exploited one stays `elevated` (the KEV rule runs first).

The finding context decides `exposure_known` by the same rule (`respond` `rollUpExposure`): a
measured exposure needs the package absent from every inventoried runtime or deployed with the
runtime proof, and an unread SBOM lineage is no gap for a distro package. The lineage summary
says its exposure rests on the runtime lineage, and names the inventory gap of a deployed
package ("Other workloads may run it too: …").
The coverage read is estate-wide and cached for a minute. The enrichment logic version moved
to v17.

**3. An identity's blast radius was a known count of what the graph models.** The only edges
out of an AWS IAM role or user are secret access, `can_assume` (onto inventoried roles only)
and `can_escalate_to`; identity-policy data-plane grants (`s3:*` on a bucket) and assume grants
on roles outside the inventory are not drawn. Such a role reported `blast_radius 1, known: true`,
which reads as "touches little".

Decision: a walk that holds such an identity (`graphschema.BlastLowerBoundReason`), as the seed
or as a role a workload executes as, counts a floor, flagged `lower_bound` with the reason on
every surface (REST, finding and alert context, investigate, MCP, narrative, decide prompt, UI),
rather than making every role unmeasured. The must-fix blast axis reads a floor of at least
`mustFixBlastThreshold` as real blast, like any measured count of that size. A floor below the
threshold is not a measurement of a small blast; it is unknown, as a stale walk is: a
privilege-escalation path on it is `elevated`, not `routine`, and its reason says "blast radius
unmeasured beyond a floor of N" (a floor of 0 bounds nothing, so it reads "blast radius
unmeasured: <why>"). A floor never promotes past what its own count earns. The
score's blast factor scores the floor's count with no same-account discount, since the missing
grants may be in any account. Azure identities stay unmeasured (`blastSinkTypes`).

The flag outlives the walk wherever a count is kept: a decision stores it
(`respond.Decision.BlastRadiusLowerBound`, the audit details, and
`reasoning_cache.blast_radius_lower_bound`), so the adjudicator and refine prompts, the decision
webhook and alert, and the governance queue and approval notifications all say "at least N". A
cluster's max is a floor when any of its findings is (OR, where known-ness is an AND). A
destructive plan on a floor under the CoVe circuit breaker's threshold is held for a person,
since the breaker cannot clear what the walk did not model.
