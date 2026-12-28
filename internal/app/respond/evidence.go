package respond

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"slices"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/reasoncache"
	"github.com/vulngraph/vulngraph/internal/graphschema"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// MemberFacts reads what a decision's evidence needs to know about the assets
// it names by id (the blast members, the workloads running a package) to
// count them by kind: their rows (environment, public access in metadata,
// public IP) and the exposure their fresh exposed_to_internet edges claim
// (S3 public by policy and the like, which is an edge property, not a
// column). asset.Service implements it. Optional: without it every member
// counts by id, so nothing dedupes across an id change.
type MemberFacts interface {
	ByIDs(ctx context.Context, ids []string) ([]asset.Asset, error)
	// ExposureClaimsFresh is ExposureClaims and whether the exposure sweep
	// behind them is fresh (asset.Service.ExposureClaimsFresh): without a
	// fresh sweep a missing claim is unknown, not "not public".
	ExposureClaimsFresh(ctx context.Context, ids []string) (map[string]string, bool, error)
}

// WithMemberFacts wires the member reads the evidence fingerprint counts by
// kind. Call before Decide.
func (s *Service) WithMemberFacts(m MemberFacts) *Service { s.memberFacts = m; return s }

// memberFacts are the member reads for one decision. A part not known is
// never read as "private, unknown environment": its members count by id.
type memberFacts struct {
	exposure       map[string]string
	exposureKnown  bool
	exposureFresh  bool
	workloads      map[string]asset.Asset
	workloadsKnown bool
}

// readMemberFacts reads the exposure claims of the blast members and the
// workloads, and the workloads' rows (the blast walk carries its members'
// rows already). Both reads are bounded: the walk stops at its node budget,
// and the workloads at maxWorkloads.
func (s *Service) readMemberFacts(ctx context.Context, br asset.BlastRadius, pack ContextPack) memberFacts {
	var facts memberFacts
	if s.memberFacts == nil {
		return facts
	}
	var workloadIDs []string
	if pack.SupplyChain != nil {
		for _, w := range pack.SupplyChain.Workloads {
			workloadIDs = append(workloadIDs, w.ID)
		}
	}
	ids := append(assetIDs(reachableAssets(br)), workloadIDs...)
	logger := log.FromContext(ctx)
	if len(ids) == 0 {
		facts.exposureKnown, facts.exposureFresh = true, true
	} else if claims, fresh, err := s.memberFacts.ExposureClaimsFresh(ctx, ids); err != nil {
		logger.Warn().Err(err).Str("finding_id", pack.Finding.ID).
			Msg("respond: member exposure unreadable — members count by id in the evidence")
	} else {
		facts.exposure, facts.exposureKnown, facts.exposureFresh = claims, true, fresh
	}
	if len(workloadIDs) == 0 {
		facts.workloadsKnown = true
		return facts
	}
	rows, err := s.memberFacts.ByIDs(ctx, workloadIDs)
	if err != nil {
		logger.Warn().Err(err).Str("finding_id", pack.Finding.ID).
			Msg("respond: workload rows unreadable — workloads count by id in the evidence")
		return facts
	}
	facts.workloads, facts.workloadsKnown = make(map[string]asset.Asset, len(rows)), true
	for _, r := range rows {
		facts.workloads[r.ID] = r
	}
	return facts
}

// fingerprintInput is everything Decide fingerprints for f: the reasoning
// fingerprint's facts, and the kinds of the members it names by id, for the
// evidence fingerprint (reasoncache.EvidenceFingerprint).
func fingerprintInput(f finding.Finding, br asset.BlastRadius, pack ContextPack, facts memberFacts) reasoncache.FingerprintInput {
	in := reasoncache.FingerprintInput{
		FindingID: f.ID, CheckID: f.CheckID, Type: f.Type,
		ScoreBand: f.ScoreBand, KnownExploited: f.KnownExploited,
		BlastAssetIDs: assetIDs(br.Assets), BlastTruncated: br.Truncated, SeedID: f.ResourceID,
		BlastKinds: blastKinds(br, facts),
	}
	in.Extra, in.SweepExtra = pack.fingerprintParts()
	in.Members, in.MemberKinds = pack.fingerprintMembers(), workloadKinds(pack, facts)
	if f.MustFixClass != "" {
		in.PlanInputs = append(in.PlanInputs, "mustfix:class="+f.MustFixClass)
	}
	in.MemberNames = memberNames(br)
	return stableIdentity(f, in)
}

// stableIdentity fingerprints a re-keyed finding (a package whose distro
// release joined its purl, ADR 057) under the identity it had before: its
// predecessor's id, and its predecessor's resource wherever the input names
// its own. The carried plan and verdict were fingerprinted under that
// identity, so the first decide after the carry reuses the plan and the
// verdict still binds, instead of every re-keyed finding being reasoned and
// asked about again. Every other finding's fingerprint is unchanged.
func stableIdentity(f finding.Finding, in reasoncache.FingerprintInput) reasoncache.FingerprintInput {
	oldID, oldResource, ok := finding.Predecessor(f)
	if !ok {
		return in
	}
	in.FindingID = oldID
	if oldResource == f.ResourceID {
		return in
	}
	if in.SeedID == f.ResourceID {
		in.SeedID = oldResource
	}
	ids := make([]string, len(in.BlastAssetIDs))
	for i, id := range in.BlastAssetIDs {
		if id == f.ResourceID {
			id = oldResource
		}
		ids[i] = id
	}
	in.BlastAssetIDs = ids
	// A member whose facts were unread counts by id (blastKinds).
	kinds := make([]string, len(in.BlastKinds))
	for i, k := range in.BlastKinds {
		if k == "id="+f.ResourceID {
			k = "id=" + oldResource
		}
		kinds[i] = k
	}
	in.BlastKinds = kinds
	return in
}

// memberNames are the names of every asset the walk reaches, but for pods
// and tasks, which a rollout replaces. A plan may name one ("payments-db"),
// and a swapped one of the same kind is the same evidence, so the plan is not
// reused across it (reasoncache.ReuseFingerprint); a rescheduled pod still
// is. Every member counts, not the ones the prompt ranks first: that ranking
// follows risk scores that drift every sweep. An asset with no name counts by
// id. A truncated walk's members are where it stopped, so they are left out,
// as their kinds are (EvidenceFingerprint). The supply-chain workloads carry
// ids alone, which citesAbsentMember holds a plan to.
func memberNames(br asset.BlastRadius) []string {
	if br.Truncated {
		return nil
	}
	set := map[string]bool{}
	for _, a := range reachableAssets(br) {
		if a.Type == "k8s_pod" || a.Type == "ecs_task" {
			continue
		}
		name := a.Name
		if name == "" {
			name = a.ID
		}
		set["name:"+a.Type+"="+name] = true
	}
	// A set: instances sharing a name (an autoscaling group's) are one
	// name however many run.
	names := slices.Collect(maps.Keys(set))
	slices.Sort(names)
	return names
}

// findingEvidenceParts are the finding's own observations the reasoner is
// shown and that change without its band, check, KEV or must-fix class
// moving. Each is added only where it carries information, so no other
// finding's fingerprint moves:
//   - a leaked secret's validity (finding.SecretValidityKey), only when GitHub
//     reported one: GitHub finding a key revoked is a new plan ("confirm
//     revoked, purge from history"), not a live credential's;
//   - a GuardDuty detection's description: GuardDuty rewrites a finding in
//     place when the activity recurs, with a new source IP in it, and a plan
//     naming the old IP is stale. Its update time is not evidence: a
//     recurrence that changes nothing else would re-record, re-notify and
//     void a person's verdict (Binding). The enrich change gate hashes it, so
//     a recurrence is evaluated again (jobs.threatEvidence). Defender and SCC
//     descriptions are fixed text and stay out.
func findingEvidenceParts(f finding.Finding) []string {
	var parts []string
	if v := f.Metadata[finding.SecretValidityKey]; f.Source == "ghas_secrets" && v != "" {
		parts = append(parts, "secret:validity="+v)
	}
	if f.Source == "aws_guardduty" && f.Type == "threat" {
		sum := sha256.Sum256([]byte(f.Description))
		parts = append(parts, "threat:description="+hex.EncodeToString(sum[:8]))
	}
	if f.Type == "threat" && f.Resolved() {
		// The detector archived or expired it while its card waits for a
		// verdict (govern.stillAsks): the prompt says so, and so does this.
		parts = append(parts, "threat:resolved_by_detector")
	}
	return parts
}

// blastKinds describes each reachable asset without its id: its type, its
// environment, and its public access (in its metadata, a public IP, or the
// exposure its edges claim). A pod replaced by a production database, or by a
// public load balancer, is then new evidence though the radius kept its size.
// When the walk could not read its members' rows
// (asset.BlastRadius.MemberFactsUnread), or their exposure could not be read,
// their kind is unknown, so each member is its own kind, by id: a replaced
// member is then new evidence, never assumed to be like the one before.
func blastKinds(br asset.BlastRadius, facts memberFacts) []string {
	assets := reachableAssets(br)
	kinds := newKindList(len(assets))
	for _, a := range assets {
		if br.MemberFactsUnread || !facts.exposureKnown {
			kinds.add("id="+a.ID, false)
			continue
		}
		kinds.add(memberKind(a, facts.exposure[a.ID], facts.exposureFresh))
	}
	return kinds.out
}

// kindList collects member kinds. A pod counts once per owning controller
// (memberKind): a surge or a rollout runs one, two or more pods of the same
// Deployment, StatefulSet, DaemonSet or Job, and that count is no evidence.
type kindList struct {
	out         []string
	controllers map[string]bool
}

func newKindList(n int) *kindList {
	return &kindList{out: make([]string, 0, n), controllers: map[string]bool{}}
}

func (k *kindList) add(kind string, byController bool) {
	if byController {
		if k.controllers[kind] {
			return
		}
		k.controllers[kind] = true
	}
	k.out = append(k.out, kind)
}

// workloadKinds describes each workload running the package as blastKinds
// does a blast member, from its row; a workload whose row or exposure could
// not be read counts by id. A workload with no row (not in the inventory) is
// its type alone, as the walk's stub for a missing row is.
func workloadKinds(pack ContextPack, facts memberFacts) []string {
	if pack.SupplyChain == nil {
		return nil
	}
	kinds := newKindList(len(pack.SupplyChain.Workloads))
	for _, w := range pack.SupplyChain.Workloads {
		if !facts.workloadsKnown || !facts.exposureKnown {
			kinds.add("id="+w.ID, false)
			continue
		}
		row, ok := facts.workloads[w.ID]
		if !ok {
			row = asset.Asset{ID: w.ID}
		}
		row.Type = w.Type
		kinds.add(memberKind(row, facts.exposure[w.ID], facts.exposureFresh))
	}
	return kinds.out
}

// memberKind is "<type> env=<environment>" and, when anything says the asset
// is public, " public=<every such signal>"; byController reports a pod named
// by its owning controller ("controller=Deployment:<cluster>/<ns>/<name>"),
// which counts once however many of its pods run. A member of a type the
// exposure sweep evaluates with no claim is not public only while that sweep
// is fresh (exposureFresh); otherwise its exposure is unknown, and it counts
// by id rather than as private.
func memberKind(a asset.Asset, claim string, exposureFresh bool) (kind string, byController bool) {
	if claim == "" && !exposureFresh && graphschema.IsExposureEvaluated(a.Type) {
		return "id=" + a.ID, false
	}
	kind = a.Type + " env=" + string(asset.ClassifyEnvironment(a).Env)
	var public []string
	if p := a.Metadata[asset.EdgePropPublicAccess]; p != "" {
		public = append(public, p)
	}
	if a.PublicIP != "" {
		public = append(public, "ip")
	}
	if claim != "" {
		public = append(public, "edge:"+claim)
	}
	if len(public) > 0 {
		slices.Sort(public)
		kind += " public=" + strings.Join(public, "+")
	}
	if owner := a.Metadata["owner_kind"]; a.Type == "k8s_pod" && owner != "" {
		return kind + " controller=" + owner + ":" + a.Region + "/" + a.Metadata["namespace"] + "/" + a.Metadata["owner_name"], true
	}
	return kind, false
}
