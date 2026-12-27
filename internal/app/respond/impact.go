package respond

import (
	"fmt"
	"slices"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// SafetyBand rates how likely applying the proposed action is to break something.
// It is the inverse of the attack blast radius: not "what can this reach if
// popped" but "what depends on this that a fix could disrupt", combined with
// whether the resource is even used. Advisory only for now — surfaced to humans
// to sort quick wins; a future change may feed it into the policy gate.
const (
	SafetySafe    = "safe"    // nothing depends on it / it looks unused / observe-only
	SafetyCaution = "caution" // active resource or unknown dependents — verify first
	SafetyRisky   = "risky"   // destructive action on a depended-on, prod, or exposed asset
)

// FixLocationKind is where a remediation should be applied.
const (
	FixSourceRepo   = "source_repo"   // change the config in the deploying repo and redeploy
	FixCloudConsole = "cloud_console" // no IaC owner — apply directly in the cloud account
	FixUnknown      = "unknown"       // no seed asset / nothing to point at
)

// dependentEdgeTypes are the inbound edges that mean "something relies on this
// asset". DECLARED ONCE in graphschema and shared with enrich, which asks the
// same question for safety_class. Do not re-localize this list; add types to
// graphschema.DependentEdgeTypes so both sides move together.
var dependentEdgeTypes = graphschema.DependentEdgeTypes

// ImpactAssessment is the action-independent "safe to fix" context for a finding:
// what depends on the resource (would break if it changed), whether it looks
// unused, and where a fix should be applied. Structural — it does not know the
// chosen action class, so it is computed while the context pack is assembled and
// fed to the reasoner. The SafetyBand (which folds in the action) is computed
// after the plan by safetyBand().
type ImpactAssessment struct {
	Dependents int // count of distinct assets that depend on this one (inbound edges)
	// DependentsKnown is false when the dependents read failed or could not run
	// (no lineage seam, no resource), the collector could not read the
	// resource's inbound edges (asset.DependentsUnread), or no dependent edge
	// models the resource's type (graphschema.DependentsModelled). Dependents is then NOT a
	// measurement: nothing may read it as "nothing relies on this". A type
	// whose dependents are only partly modelled (graphschema.DependentsFloor)
	// is known only with a positive count.
	DependentsKnown bool
	// DependentsLowerBound is set on a known count that is a floor: the type's
	// dependents are only partly modelled, or the read was cut at
	// graphschema.MaxDependentEdges. It reads "at least N".
	DependentsLowerBound bool
	// DependentsUnknownReason, beside DependentsKnown false, says why when it
	// is the blast walk's own reason (the resource is not in the inventory or
	// graph, so there is nothing to read who relies on it from) or a public
	// address's uninventoried dependents (graphschema.DependentGap).
	DependentsUnknownReason string
	Unused                  bool
	// Signals are human-readable evidence lines — the "what to look for before you
	// action this" shown in the UI and injected into the reasoner prompt.
	Signals     []string
	FixLocation FixLocation
}

// FixLocation is where the remediation lands: the deploying repo (change + redeploy)
// or, absent an IaC owner, the cloud account/region to apply it directly.
type FixLocation struct {
	Kind       string // source_repo | cloud_console | unknown
	Repo       string // org/repo, when Kind == source_repo
	Confidence string // deploys_to edge confidence, when Kind == source_repo
	Account    string // when Kind == cloud_console
	Region     string // when Kind == cloud_console
	Hint       string // one-line human instruction
}

// assessImpact builds the structural impact context from data already in the
// pack plus the inbound dependent edges. Pure — no I/O, exhaustively table-tested.
// seed is the depth-0 blast asset (zero value when the resource was not found),
// carrying the metadata (last_seen, IAM inactivity) the liveness heuristic reads.
// dependentsKnown is whether dependents was actually read (see dependentsOf);
// a seed whose collector could not read its inbound edges is unknown either way.
func assessImpact(pack ContextPack, seed asset.Asset, dependents []asset.Edge, dependentsKnown bool) ImpactAssessment {
	imp := ImpactAssessment{FixLocation: fixLocationOf(pack.Provenance, pack.Finding.ResourceType)}

	// Dependents: distinct source assets across the inbound dependent edges,
	// under the rule the enrichment a list row serves applies too.
	m := asset.MeasureDependents(seed, dependents, dependentsKnown)
	imp.Dependents, imp.DependentsKnown, imp.DependentsLowerBound = m.Count, m.Known, m.LowerBound
	// An empty inbound-edge read of a resource the graph does not hold is no
	// measurement: nothing could have pointed at it. Its dependents are
	// unknown for the reason its blast radius is.
	if seed.ID == "" && pack.Finding.ResourceID != "" && pack.Blast.UnmeasuredReason == blastNotInGraph {
		imp.DependentsKnown, imp.DependentsLowerBound, imp.DependentsUnknownReason = false, false, blastNotInGraph
	}
	// A public address's dependents are mostly outside the inventory: name
	// what was not read rather than a bare "unknown".
	gap := graphschema.DependentGap(seed.Type)
	if !imp.DependentsKnown && imp.DependentsUnknownReason == "" && dependentsKnown && gap != "" {
		imp.DependentsUnknownReason = gap
	}

	// Liveness: stale (stopped appearing in syncs) or an inactive IAM principal
	// are the two "this isn't even used" signals we can read from existing data.
	if pack.Provenance.AgeBucket == "stale" {
		imp.Unused = true
		imp.Signals = append(imp.Signals, "not seen in recent syncs (stale) — may already be decommissioned")
	}
	if seed.Metadata["inactive"] == "true" {
		imp.Unused = true
		imp.Signals = append(imp.Signals, "IAM principal is inactive: no console access and no active access keys")
	}
	switch plu := seed.Metadata["password_last_used_days"]; plu {
	case "", "0":
		// unknown / just used — no signal.
	case "-1":
		imp.Signals = append(imp.Signals, "console password has never been used")
	default:
		imp.Signals = append(imp.Signals, fmt.Sprintf("console password last used %s day(s) ago", plu))
	}

	// Dependents evidence — the core "will this break anything" line.
	switch {
	case imp.DependentsUnknownReason != "":
		imp.Signals = append(imp.Signals, "dependents unknown — "+imp.DependentsUnknownReason+", so what relies on it cannot be read; verify before changing it")
	case !imp.DependentsKnown:
		imp.Signals = append(imp.Signals, "dependents unknown — what relies on this resource could not be read in full; verify before changing it")
	case imp.Dependents == 0:
		// Says what was measured, not what a fix would do: whether "removing it"
		// applies depends on the action, which this action-independent pass does
		// not know (enabling MFA or upgrading a package removes nothing).
		imp.Signals = append(imp.Signals, "nothing in the graph routes to or runs as this resource (0 dependents)")
		// A workload with no deploying repo is worth flagging, but a MISSING
		// deploys_to edge means "we didn't correlate a repo", not "nothing deploys
		// it" — the edge is best-effort (name/image match). So surface it as
		// evidence to check, but do NOT promote it to Unused (which would flip the
		// band to "safe" on the strength of a correlation gap).
		if isWorkload(seed.Type) && pack.Provenance.SourceRepo == "" && pack.Provenance.SourceCandidates == 0 {
			imp.Signals = append(imp.Signals, "no repo deploys to this workload — no IaC owner correlated (verify it is really unused)")
		}
	case imp.DependentsLowerBound && gap != "":
		imp.Signals = append(imp.Signals, fmt.Sprintf("at least %d asset(s) depend on this%s, and more may: %s — confirm before changing it", imp.Dependents, dependentReasons(dependents), gap))
	default:
		imp.Signals = append(imp.Signals, fmt.Sprintf("%s%d asset(s) depend on this%s — confirm before changing it", atLeast(imp.DependentsLowerBound), imp.Dependents, dependentReasons(dependents)))
	}
	if p := pack.Provenance; p.SourceCandidates > 1 {
		imp.Signals = append(imp.Signals, fmt.Sprintf(
			"deploying repo unknown — %d repos match this resource equally (%s); find which one deploys it before changing it, a console change may be reverted",
			p.SourceCandidates, weakLinkDetail(p)))
	}

	return imp
}

// dependentReason says how an inbound dependent edge relies on the resource,
// one phrase per graphschema.DependentEdgeTypes entry.
var dependentReason = map[string]string{
	"dns_points_to":    "a DNS record resolves to it",
	"executes_as":      "a workload runs as it",
	"federated_access": "an identity provider federates into it",
	"can_assume":       "a principal assumes it",
	"has_role":         "an instance profile grants it",
	"binds":            "a RoleBinding references it",
	"targets":          "a Service routes to it",
	"routes_to":        "a load balancer or ingress forwards to it",
	"accesses_secret":  "a workload reads it",
	"depends_on":       "a repository declares it as a dependency",
	"runs_package":     "an image ships it",
	"runs_image":       "a workload runs it",
	"runs_container":   "a workload runs it",
	"protected_by":     "an instance or load balancer sits behind it",
	"connected_via_sg": "a workload is a member of it",
}

// dependentReasons names, in DependentEdgeTypes order, how the dependents rely
// on the resource: " (an image ships it)". An edge type with no phrase adds
// nothing rather than a guess.
func dependentReasons(dependents []asset.Edge) string {
	present := map[string]bool{}
	for _, e := range dependents {
		present[e.EdgeType] = true
	}
	var parts []string
	for _, t := range dependentEdgeTypes {
		if r := dependentReason[t]; present[t] && r != "" && !slices.Contains(parts, r) {
			parts = append(parts, r)
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return " (" + strings.Join(parts, "; ") + ")"
}

// fixLocationOf resolves where a fix should be applied. A resolved source repo
// (from a deploys_to edge) means "change it there and redeploy" — with a
// caveat for any link below high confidence. Several equally linked repos
// resolve to unknown, never to the console: one of them may well deploy the
// resource, and a console change would then be reverted (assessImpact says so
// in a signal). Software (an image or a package) is rebuilt and redeployed,
// never changed in a console (softwareFixLocation). Otherwise, if we know the
// cloud account, point at the console; else unknown.
func fixLocationOf(p Provenance, resourceType string) FixLocation {
	software := asset.KindOf(resourceType) == asset.KindSoftware
	if p.SourceCandidates > 1 {
		return FixLocation{Kind: FixUnknown}
	}
	if p.SourceRepo != "" {
		hint := fmt.Sprintf("Change the configuration in %s and redeploy", p.SourceRepo)
		if software {
			hint = fmt.Sprintf("Rebuild it from %s and redeploy what runs it", p.SourceRepo)
		}
		if p.SourceConfidence != asset.OwnerConfidenceHigh {
			hint += " (link is " + weakLinkDetail(p) + " — verify it is the right repo)"
		}
		return FixLocation{Kind: FixSourceRepo, Repo: p.SourceRepo, Confidence: p.SourceConfidence, Hint: hint}
	}
	if software {
		return softwareFixLocation(p.Routed)
	}
	if p.AccountID != "" {
		hint := "No IaC owner found — apply directly"
		if p.Connector != "" {
			hint += " in the " + connectorConsoleName(p.Connector) + " console"
		}
		hint += fmt.Sprintf(" (account %s", p.AccountID)
		if p.Region != "" {
			hint += ", " + p.Region
		}
		hint += ")"
		return FixLocation{Kind: FixCloudConsole, Account: p.AccountID, Region: p.Region, Hint: hint}
	}
	return FixLocation{Kind: FixUnknown}
}

// softwareFixLocation is where software with no deploying repo is fixed. The
// repository its owner was routed to (the one that declares it) is where it
// is rebuilt, with a caveat below high confidence; with no such repository
// the location is unknown, never a console, which cannot change an image.
func softwareFixLocation(routed RoutedOwner) FixLocation {
	repo, ok := strings.CutPrefix(routed.Team, "repo:")
	if !ok || repo == "" || routed.Source != string(asset.OwnerSourceIaC) {
		return FixLocation{Kind: FixUnknown, Hint: "Rebuild it with a fixed version and redeploy what runs it; no source repository is linked to it"}
	}
	if routed.Confidence == asset.OwnerConfidenceHigh {
		return FixLocation{Kind: FixSourceRepo, Repo: repo, Confidence: routed.Confidence,
			Hint: "Rebuild it from " + repo + ", the repository that declares it, and redeploy what runs it"}
	}
	// Below high confidence the link does not establish the repository as the
	// one that declares the image, so the hint says what the finding's owner
	// line says (findingctx linkedRepoWords), never that it declares it.
	conf := routed.Confidence
	if conf == "" {
		conf = "unstated"
	}
	hint := "Rebuild it from " + repo + ", linked to it at " + conf +
		" confidence, not established as the repository that declares it (verify it is the right repo), and redeploy what runs it"
	return FixLocation{Kind: FixSourceRepo, Repo: repo, Confidence: routed.Confidence, Hint: hint}
}

// PromptLines renders the impact context for the reasoner prompt: dependents,
// liveness, and where a fix lands. Injected before the plan is chosen so the
// model can pick the least-invasive action with the impact in view.
func (imp ImpactAssessment) PromptLines() []string {
	lines := []string{"dependents=unknown (not read in full — treat it as possibly depended on)"}
	if imp.DependentsKnown {
		lines[0] = fmt.Sprintf("dependents=%s%d (assets that rely on this and could break if it changes)", atLeast(imp.DependentsLowerBound), imp.Dependents)
	}
	if imp.Unused {
		lines = append(lines, "usage=appears unused (stale / orphaned / inactive)")
	}
	for _, s := range imp.Signals {
		lines = append(lines, "note: "+s)
	}
	if imp.FixLocation.Hint != "" {
		lines = append(lines, "fix location: "+imp.FixLocation.Hint)
	}
	return lines
}

// safetyBand folds the chosen action class into the structural impact to rate how
// risky applying the fix is. Boring, explicit rules, on purpose:
//   - observe never changes anything → always safe.
//   - a destructive action (isolate/destroy) on something depended-on (or with
//     unknown dependents), in prod or an unknown environment, or with public
//     access evidence (confirmed or possible), or an incomplete peer-finding or
//     exposure-edge read → risky. A complete peer read measures finding
//     coverage, not provider-wide reachability.
//   - otherwise, an action on an unused resource MEASURED to have no
//     dependents → safe. Unknown dependents never reach safe.
//   - everything else → caution (verify before acting).
func safetyBand(action ActionClass, imp ImpactAssessment, exp ExposureFlags, prov Provenance) string {
	if action == ClassObserve {
		return SafetySafe
	}
	destructive := action == ClassIsolate || action == ClassDestroy
	if destructive && (!imp.DependentsKnown || imp.Dependents > 0 || prov.Env.Env.TreatAsProd() || exp.InternetFacing || exp.PossiblyExposed() || exp.ModeledReach() || !exp.Measured()) {
		return SafetyRisky
	}
	if imp.DependentsKnown && imp.Dependents == 0 && imp.Unused {
		return SafetySafe
	}
	return SafetyCaution
}

// SafetyBandFor computes the safety band live from a context pack and an action
// class. The read/detail path (findingctx) uses it so the band always reflects
// the same live impact the UI shows, rather than a band cached at the last Decide
// (which can lag a dependents/usage change until the next reasoning sweep).
func SafetyBandFor(action ActionClass, pack ContextPack) string {
	return safetyBand(action, pack.Impact, pack.Exposure, pack.Provenance)
}

// WorstSafetyBand returns the most cautious of two bands (risky > caution > safe),
// used by govern to fold a cluster of decisions into one queue card. An empty
// band is treated as unknown and does not override a known one.
func WorstSafetyBand(a, b string) string {
	if safetyRank(b) > safetyRank(a) {
		return b
	}
	return a
}

func safetyRank(band string) int {
	switch band {
	case SafetyRisky:
		return 3
	case SafetyCaution:
		return 2
	case SafetySafe:
		return 1
	default:
		return 0
	}
}

// weakLinkDetail words a below-high deploys_to link: its confidence and, when
// the edge carries one, the reason it was graded that way.
func weakLinkDetail(p Provenance) string {
	d := "of unstated confidence"
	if p.SourceConfidence != "" {
		d = p.SourceConfidence + "-confidence"
	}
	if p.SourceReason != "" {
		d += ": " + p.SourceReason
	}
	return d
}

// fixLocationJSON is the compact fix-location shape written to the audit trail so
// the Decisions list can render "fix in <repo>" without a per-row detail fetch.
func (fl FixLocation) fixLocationJSON() map[string]any {
	if fl.Kind == "" || fl.Kind == FixUnknown {
		return nil
	}
	m := map[string]any{"kind": fl.Kind}
	if fl.Repo != "" {
		m["repo"] = fl.Repo
	}
	if fl.Confidence != "" {
		m["confidence"] = fl.Confidence
	}
	if fl.Account != "" {
		m["account"] = fl.Account
	}
	if fl.Region != "" {
		m["region"] = fl.Region
	}
	if fl.Hint != "" {
		m["hint"] = fl.Hint
	}
	return m
}

// impactDepsFingerprint is the dependents part of the reason fingerprint.
// Unknown is its own value, never "deps=0".
func impactDepsFingerprint(imp ImpactAssessment) string {
	if !imp.DependentsKnown {
		return "impact:deps=unknown"
	}
	if imp.DependentsLowerBound {
		return fmt.Sprintf("impact:deps>=%d", imp.Dependents)
	}
	return fmt.Sprintf("impact:deps=%d", imp.Dependents)
}

// atLeast prefixes a count that is a floor.
func atLeast(lowerBound bool) string {
	if lowerBound {
		return "at least "
	}
	return ""
}

// connectorConsoleName is a connector type as its console is named: "aws"
// reads "AWS console", "github" "GitHub console".
func connectorConsoleName(connector string) string {
	switch connector {
	case "aws", "gcp":
		return strings.ToUpper(connector)
	case "azure":
		return "Azure"
	case "github":
		return "GitHub"
	case "gitlab":
		return "GitLab"
	case "kubernetes":
		return "Kubernetes"
	}
	return connector
}
