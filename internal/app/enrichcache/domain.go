// Package enrichcache stores, per finding, an input fingerprint and the time it
// was last enriched. EnrichWorker skips re-enriching — and therefore
// re-deciding — a finding whose inputs are unchanged and which was enriched
// recently, so the periodic sweep stops re-walking the blast radius for every
// finding every cycle (the dominant ClickHouse load). Kept dependency-free (its
// own FingerprintInput, not finding.Finding) so it imports no other domain,
// mirroring reasoncache.
package enrichcache

import (
	"errors"
	"strings"
	"time"
)

// SweepProgress is durable enumeration state, not evidence of fresh scoring.
// A zero Before starts a new pass; the cursor uses millisecond enrichment time.
type SweepProgress struct {
	Cursor   string
	Before   time.Time
	Revision int64
}

var ErrSweepProgressConflict = errors.New("enrichcache: sweep progress changed")

// LogicVersion is the global enrichment logic version, frozen at v38: the
// baseline of the per-field logic versions (fields.go, ADR 116). Never bump
// it. A logic change appends a Bump to the field whose computation changed,
// scoped to the findings it can move, so a fix re-scores those findings
// rather than every one; a new stored field is filled by a backfill. Version
// 1 of every field is v38, so a row stored before per-field versions keeps
// its fingerprint and needs no re-score.
//
// It still does the two jobs it always did, through the per-field versions:
//
//  1. It prefixes every input fingerprint, followed by the re-scored fields
//     moved past version 1 for the finding's key (VerdictVersion), so a bump
//     makes the change-gate recompute only the findings in its scope.
//  2. Signature, which extends it the same way over every field, is compared
//     against the watermark a completed pass recorded (LastFullPassVersion).
//     A mismatch starts the pass that re-scores and backfills the findings
//     a bump reached, because (1) alone is not enough: invalidating the cache
//     for a finding that is never enqueued changes nothing.
//
// The history below is what the baseline holds.
// v4 requires evidence of a public endpoint or grant for exposure scoring.
// v5 refreshes stored explanations for weighted and inherited internet reach.
// v6 re-scores roles whose trust_entry changed: OIDC trust with no subject pin is
// public, and service-only entry is no longer capped. trust_entry is not in the
// fingerprint, so only a full pass reaches roles whose findings did not change.
// v7: an exposure edge of any tier but none is never fix-safe, and reach past
// the walk's scale from a possible-tier seed is unknown. The fingerprint hashes
// confirmed exposure only, so cached findings on possible-tier assets need a pass.
// v8: an IAM role is fix-safe only with idle evidence, and an Identity Center role
// carries no safety class, so roles stored as safe re-enrich once.
// v9: a package nothing was found running is deploy-unknown, not undeployed, unless
// every container runtime has a workload inventory. Unknown earns a pipeline-sized
// factor, and the KEV floor drops from page to high only for a proven-absent
// package, so supply-chain findings re-enrich once.
// v10: GuardDuty ResourceCredentialExfiltration pages like its Instance sibling,
// and a threat detection is never must-fix routine (elevated when floored, else
// blank), so threat findings stored as routine re-enrich once. In the same
// version, a package finding whose CVE is DISPUTED or rated
// unimportant/negligible by its distribution is never elevated and its
// exposure earns no pipeline floor.
// v11: a privilege-escalation path is SSO-gated (demoted) only on a role whose
// trust admits SAML alone, on the path AWS reserves for Identity Center, so
// roles demoted on a mixed SAML and OIDC trust or an AWSReservedSSO_* name
// re-enrich once.
// v12: must-fix weighs the CIEM escalation verdict: an assume-chain path
// (sts:AssumeRole, a trust-policy rewrite) whose target is not known to be
// more privileged is exploitable but held at elevated, so every privesc
// finding re-enriches once. The blast walk also follows
// can_assume/can_escalate_to forward only and no longer reaches policy
// documents, which moves blast counts on identities without moving any input.
// v13: the routine reason for a finding with no exploitability evidence says
// that ("no exploitability evidence"), not "not exploitable"; and a public
// repository (github-public-repo) is source disclosure, not exposure, so it no
// longer exempts its repository's findings from age decay or makes a toxic
// combination with a privesc path. Findings on public repositories re-score;
// for the rest only the stored reason text changes, and the version-only pass
// skips decide and alert where the band does not move.
// v14: the blast-radius walk follows only the attacker steps the graph engine
// loads (no owns, defined_in, containment or peering), sizes a pod at 3 hops,
// and reports a seed no walk can leave, or one reaching only sentinels, as
// unmeasured rather than 0, so findings whose blast factor or must-fix blast
// axis changed re-enrich once.
// v15: must-fix demotes to contained only on a measured reach (the graph reads
// a node unknown when no fresh exposure sweep stands behind its seeds, or its
// own metadata claims an exposure no edge draws); an observed active
// compromise (a page-floored threat detection) is must_fix on the threat
// itself; and a KEV package whose deployment no lineage resolved is elevated
// rather than blank. Findings whose class moves re-enrich once.
// v16: a blast walk no current correlation sweep stands behind (none within
// the edge freshness window, or the resource first seen after the newest
// sweep's view) is unmeasured rather than counted, and a privilege-escalation
// path whose blast was so unmeasured is elevated rather than routine.
// v17: a supply-chain package is contained only when it runs on a workload,
// its walk found every place it runs (untruncated, every container runtime
// inventoried for an image: asset.RuntimeProven), and every deploy path was
// read: the repository SBOM lineage in full, or, for a distro package, the
// runtime lineage alone; otherwise it is blank (unknown). An AWS IAM role or
// user blast radius is a floor (the graph does not model data-plane or
// out-of-inventory assume grants): a blast floor below the must-fix threshold
// is unknown, never a small blast, and the blast factor scores the floor's
// own count with no same-account discount.
// v18: "safe to fix" needs positive evidence: a non-production environment and
// a reach walk that measured no internet path. An exposure check or an identity
// never qualifies, and an IAM role is risky only on observed recent use. A
// routine finding whose own check observed public access says so in its reason,
// and a directly exposed one's reach factor says observed rather than modeled.
// v19: a must-fix or elevated belief whose reason names evidence that was not
// measured (a KEV package's deployment, an escalation target, or a walkable
// resource's blast) is proposed rather than confirmed unless a page floor
// confirms it, and a page floor is always cited; a blast walk cut at its
// 500-asset budget is a floor ("at least 500"); the signal floor's factor no
// longer says the resource has no graph edges.
// v20: a blank must-fix class always carries a reason saying what is unknown
// (an unresolved deployment, an incomplete runtime lineage, unread repository
// SBOMs, a truncated walk), so findings stored blank with no reason re-enrich
// once.
// v21: a known-exploited CVE the distribution rates unimportant or negligible
// is held in the high band (below page) and is elevated, not must_fix, with a
// reason naming the distribution and the package it rated.
// v22: an owner is stored in one canonical form (asset.NormalizeOwner): an
// email is its local part, so the same person tagged by handle and by email
// is one owner; findings whose stored owner was an email re-enrich once.
// v23: a blast floor of 0 bounds nothing, so the must-fix reason says "blast
// radius unmeasured: <why>" instead of "unmeasured beyond a floor of 0".
// v25: a package or container image finding's environment is where its
// runners run (an image nothing runs is unknown unless it is prod), and a
// connector's declared environment classifies its assets, so package and
// image findings re-enrich once to be re-placed.
// v26: an assume-chain privilege-escalation path whose escalation is unknown
// is classed unproven (below elevated) instead of elevated or routine, and an
// account root user with console access and no MFA is at least elevated, so
// every privilege-escalation and root finding re-enriches once. In the same
// version a package shipped in container images no workload is known to run
// says so ("shipped in N images, none known to run") instead of claiming no
// image lineage reaches it. And a workload that runs a container image
// (runs_image, runs_container) counts as its dependent, which moves the stored
// safety class of the images and containers workloads run.
// v27: a resource type no dependent edge models (a bucket, an IAM user), or
// only partly models (a security group, an instance, a container image), is
// never graded safe on its zero dependents; a security group's members count
// as its dependents; a file that merely mentions an identity names no owner
// and is no fix location (the hint is unknown); and a workload controller's
// blast factor is its pods' reach, retried while it has no pod. Findings
// re-enrich once to drop a mention-borne owner, a safe grade built on an
// unmeasured zero and an unmeasured workload blast.
// v30: a leaked secret that is the identifier half of a credential pair (an
// OAuth client ID, an access key ID) is contained and floored into reasoning,
// not must_fix: it authenticates nothing, and its paired secret is graded on
// its own finding. In the same version an IaC or code-scanning finding scores
// no blast radius: its github_repo's CI graph is not what the declared
// resource or the vulnerable code reaches, so it is scored by severity and its
// signal floor, as the score breakdown says.
// v31: v27 and v30 were cut on separate branches; v31 holds both, so a
// finding enriched under either re-enriches once.
// v32: a contained belief cites its must-fix reason rather than a static "no
// internet path", and a page floor a root-cause cap overrode no longer
// confirms the belief at critical. One rule (asset.PublicAccessOf) says
// whether public access is observed or possible: a check that saw a public
// endpoint on a resource the exposure rules grade possible no longer stores
// "public access observed" in its routine reason or exposure factor, and a
// routine finding on a possible-tier resource names that in its reason. A
// leaked secret scores no blast radius either: what the credential unlocks
// is not modelled, and its repository's CI graph is not it. An EKS or ECS
// cluster, an RDS or DocumentDB cluster, a CloudFront distribution and an
// API gateway, whose onward relationships are not recorded, read their blast
// radius unmeasured, never a measured 0. An IAM group's radius is a lower
// bound, as a user's is. So beliefs, stored reasons and scores re-enrich once.
// v33: an informational package advisory (a data notice such as a tzdata
// update, or severity info) is routine, never elevated on exposure; a package
// advisory limited to one operating system (an RCE "on windows-hosted
// servers") has a blank must-fix class saying the platform of what runs it
// is unknown, and its critical or high severity scores as medium; a threat
// detection with no alerting floor says its routine verdict was withdrawn,
// not that evidence was missing. So stored classes, reasons and scores
// re-enrich once.
// v34: an instance behind an internet-reached load balancer's IP target group
// is reached through the pod addresses on its interfaces, and reads reach
// unknown, never measured unreachable, while an address in the group resolves
// to no instance; an image tag led by a full commit SHA
// ("<sha>-<suffix>") is checked as a commit tag. Findings re-enrich once.
// v35: the takeover HTTP probe no longer refutes a DNS takeover finding whose
// target the inventory found gone (takeover_target "missing"): a 200 from a
// released address may be the claimant's. Takeover findings re-enrich once.
// v36: an exclusion ("on non-Windows hosts", "Windows systems are not
// affected") no longer limits a package advisory to Windows, so it keeps its
// severity and class; a contained or controlled belief names the high score
// only on a high or page band. Stored classes, scores and beliefs re-enrich
// once.
// v37: a resource the reach walk reads as unreachable takes the -25 penalty
// and the contained class only when its own exposure read agrees (a known
// none, or a type the exposure rules do not evaluate), so a row rewritten
// after the last sweep reads reach unknown on every finding on it; a GitHub
// workflow's own reusable-workflow call declarations no longer count as its
// blast radius. Stored scores and classes re-enrich once.
// v38: a threat source's coverage finding (a GuardDuty, SCC or Defender
// listing that failed, or a cluster missing from inventory) is not a threat
// detection: it earns no threat floor, and its blank must-fix class says it
// records a read that failed. Every finding also stores what its dependents
// count measured (dependents_read), so a list row's dependents_known agrees
// with the finding context; a row enriched before reads it unknown. Every
// finding re-enriches once.
const LogicVersion = "v38"

// LogicVersionHotScope names the findings the newest scoped bump of each
// re-scored field reaches (fields.go): the re-enrichment pass walks them
// right after the known-exploited ones. It only orders the pass, by sources
// and check ids; the stale walks still re-score every finding a bump reached.
func LogicVersionHotScope() HotScope {
	var h HotScope
	for _, l := range Fields {
		b := l.Bumps[len(l.Bumps)-1]
		if l.Backfill != nil || b.Version == 1 || b.Scope.All {
			continue
		}
		h.Sources = append(h.Sources, b.Scope.Sources...)
		h.CheckIDs = append(h.CheckIDs, b.Scope.CheckIDs...)
	}
	h.Sources = dedupeHotValues(h.Sources)
	h.CheckIDs = dedupeHotValues(h.CheckIDs)
	return h
}

func dedupeHotValues(values []string) []string {
	seen := make(map[string]bool, len(values))
	var out []string
	for _, value := range values {
		if !seen[value] {
			seen[value] = true
			out = append(out, value)
		}
	}
	return out
}

// HotScope is a set of finding sources and check ids; a finding is in it when
// either matches.
type HotScope struct {
	Sources  []string
	CheckIDs []string
}

// Empty reports a scope that names nothing.
func (h HotScope) Empty() bool { return len(h.Sources) == 0 && len(h.CheckIDs) == 0 }

// ScoreLogic is which enrichment logic a finding's stored verdict was
// computed under. Scored false means no verdict is stored (never enriched);
// Stale means a re-scored field's stored version is not the one the finding
// is computed under now, so a logic re-score pass has not reached it yet. A
// field only a backfill fills (dependents_read) does not make the score,
// band or must-fix class stale.
type ScoreLogic struct {
	Version string
	Scored  bool
	Stale   bool
}

// scoreLogicOf is the ScoreLogic of a stored verdict; a global version of ""
// predates versions being recorded and is stale like any other old version.
func scoreLogicOf(s Stored, k Key) ScoreLogic {
	v := s.Versions
	if len(v) == 0 {
		v = baselineVersions()
	}
	return ScoreLogic{Version: storedVersion(s.Legacy, v), Scored: true, Stale: len(PlanFor(s, k).Rescore) > 0}
}

// storedVersion is the stored logic in Encode's form, under the row's own
// global version.
func storedVersion(legacy string, v Versions) string {
	enc := Encode(v, nil)
	return legacy + enc[len(LogicVersion):]
}

// Entry is one finding's last enrichment fingerprint and timestamp.
//
// InputFP is the FULL fingerprint (LogicVersion + context) — an exact match
// against a freshly-computed Fingerprint is what lets EnrichWorker skip
// re-enriching entirely. ContextFP and ScoreBand are the version-INDEPENDENT
// half, stored so a cache miss caused only by a LogicVersion bump (context
// unchanged) can be told apart from one caused by a real input change: see
// jobs.EnrichWorker.Work (the version-only re-score skip). ScoreBand is the band the finding carried
// at that enrichment, used to decide whether the version-only re-score
// actually moved anything.
//
// Graph is the graph context InputFP was built from, kept raw so a failed
// graph read on the next visit can carry the last measurement forward rather
// than hash a zero value that reads as a topology change (CarryForward).
//
// Key is the finding's scope key: storing an entry records every field at
// the version Key is computed under now (VersionsFor).
type Entry struct {
	FindingID  string
	InputFP    string
	ContextFP  string
	ScoreBand  string
	EnrichedAt time.Time
	Graph      GraphContext
	Key        Key
}

// GraphContext is the measured graph half of a FingerprintInput. Each field's
// zero value means "not measured": Exposed is "true"/"false" once read, the two
// buckets are "" until read.
type GraphContext struct {
	Exposed       string
	PrivescBucket string
	ReachBucket   string
}

// AlertState is the urgency a finding last alerted at (see AlertTransition).
type AlertState struct {
	FindingID    string
	ScoreBand    string
	MustFixClass string
	AlertedAt    time.Time
}

var ErrNotFound = errors.New("enrichcache: not found")

// ExpectedEntry binds an unfinished batch marker to the cache observation used
// for preparation. Missing rows are compared too: a concurrent insert is a change.
type ExpectedEntry struct {
	FindingID string
	Entry     Entry
	Exists    bool
}

var ErrBatchChanged = errors.New("enrichcache: cache changed before batch admission")

const PendingBatchPrefix = "pending-batch:"

func IsPendingBatch(fp string) bool { return strings.HasPrefix(fp, PendingBatchPrefix) }
