package compliance

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/ciem"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/checks"
	"github.com/vulngraph/vulngraph/pkg/concurrent"
)

// CheckIDs supplies the check_ids that have open findings, split into live
// and declared (IaC) evidence, and, for the failing ones, the distinct
// resources they fail on and how their findings were graded, under the same
// definition of open and alive.
// finding.Service implements it. Using distinct check_ids (not paginated
// findings) ensures compliance coverage is accurate regardless of how many
// findings exist.
type CheckIDs interface {
	OpenCheckIDs(ctx context.Context, source string) (finding.OpenChecks, error)
	OpenResourceCounts(ctx context.Context, pairs []finding.ControlCheck) (byControl, byCheck map[string]finding.ResourceCount, err error)
	OpenResourceSets(ctx context.Context, checkIDs []string) (map[string]finding.CheckResources, error)
	OpenGradeCounts(ctx context.Context, pairs []finding.ControlCheck, excluded []finding.ControlCheckResource) (map[finding.ControlCheck]finding.GradeCounts, error)
}

// Inventory supplies, among spec.Types, one representative live asset per
// distinct (provider, type, evidence), where evidence is the metadata
// projected onto spec.Keys and reduced as EvidenceSpec describes — every
// distinct evaluability shape in the estate. A sample's metadata holds only
// the projected keys, and a value evaluability does not read is "".
// Providers is every provider with live inventory, under the Assets page's
// definition (asset.InventoryReadCond): the one source of a cloud's
// has_inventory, whichever checks a view maps. CHInventory implements it.
// A row of a spec.Sweeps connector last seen before that connector's cutoff
// is not inventory: its latest successful sync did not see it.
type Inventory interface {
	Samples(ctx context.Context, spec EvidenceSpec) ([]Sample, error)
	Providers(ctx context.Context) ([]string, error)
}

// Sample is one distinct evaluability shape of the live inventory: its
// representative asset, how many live assets share the shape (Members), and
// up to maxSampleIDs of their IDs (MemberIDs).
type Sample struct {
	asset.Asset
	Members   int
	MemberIDs []string
	// Unread: the shape's rows sit in a region an admin excluded from their
	// connector, or in one their connector's latest sync left out and were
	// kept unseen (EvidenceSpec). They may name missing evidence but never
	// give a check evaluated credit: an excluded region's findings are left
	// out, and an unseen row was read by nothing current, so a check
	// evaluated on them would read passing on evidence that could not fail
	// it. An unread sample carries its rows' region (Asset.Region); a read
	// one carries none.
	Unread bool
}

// sampleAssets is the representative assets of the samples that may give a
// check evaluated credit: every one but the unread (Sample.Unread). A check
// whose only applicable assets are unread then has none, and stays unassessed.
func sampleAssets(samples []Sample) []asset.Asset {
	out := make([]asset.Asset, 0, len(samples))
	for _, sm := range samples {
		if !sm.Unread {
			out = append(out, sm.Asset)
		}
	}
	return out
}

// ciemEvidenceKeys are the metadata keys ciem.Graded reads.
var ciemEvidenceKeys = []string{ciem.MetaAWSOrganizationComplete, ciem.MetaGroupPoliciesComplete, ciem.MetaPrivilegeTier, "policies", "permissions", "role_grants", "roles_complete", "permissions_complete", "role_grants_complete"}

// Grading now reads these values, including the structured Azure grant shape
// and completeness. Permission strings separately collapse to empty/nonempty
// in the inventory projection; their full action payload is not needed here.
var ciemEvidenceValueKeys = []string{ciem.MetaAWSOrganizationComplete, ciem.MetaGroupPoliciesComplete, ciem.MetaPrivilegeTier, "role_grants", "roles_complete", "permissions_complete", "role_grants_complete"}

// ciemScope is what a CIEM privilege-escalation rule evaluates. CIEM rule IDs
// are stamped on findings but are not check-registry checks, so their scope is
// declared here: the engine reads the principals of these types.
type ciemScope struct {
	provider asset.Provider
	types    []string
}

var ciemScopes = map[string]ciemScope{
	"aws-privesc-": {provider: asset.ProviderAWS, types: []string{"iam_role", "iam_user"}},
	"gcp-privesc-": {provider: asset.ProviderGCP, types: []string{"gcp_service_account"}},
}

func ciemScopeFor(checkID string) (ciemScope, bool) {
	for prefix, sc := range ciemScopes {
		if strings.HasPrefix(checkID, prefix) {
			return sc, true
		}
	}
	return ciemScope{}, false
}

type Service struct {
	findings  CheckIDs
	inventory Inventory
	registry  *checks.Registry
	// catalog and open back the requirement-level rollup
	// (service_requirements.go); set by WithRequirements.
	catalog Catalog
	open    OpenResources
	conns   Connectors
	now     func() time.Time
	// optIn is the opt-in frameworks COMPLIANCE_FRAMEWORKS enables
	// (WithFrameworkOptIn); none by default.
	optIn []string
	// exceptions and audit back the intended exceptions
	// (service_exceptions.go); set by WithExceptions.
	exceptions ExceptionStore
	audit      Auditor
	// drillFindings and drillAssets back the per-resource drill-down
	// (service_drilldown.go); set by WithDrilldown.
	drillFindings FindingReader
	drillAssets   AssetReader
}

// WithFrameworkOptIn reports the opt-in frameworks fws (ParseFrameworkOptIn)
// besides CIS and SOC2.
func (s *Service) WithFrameworkOptIn(fws []string) *Service {
	s.optIn = fws
	return s
}

// reported is whether framework fw is reported: always for a framework that
// is not opt-in, otherwise only when enabled.
func (s *Service) reported(fw string) bool {
	for _, opt := range optInFrameworks {
		if fw == opt {
			return slices.Contains(s.optIn, fw)
		}
	}
	return true
}

// frameworks is the reported frameworks a control rolls up under.
func (s *Service) frameworks(controlID string) []string {
	var out []string
	for _, fw := range frameworksFor(controlID) {
		if s.reported(fw) {
			out = append(out, fw)
		}
	}
	return out
}

// NewService wires coverage. conns says which clouds are configured: a cloud
// with a connector is in scope whether or not it has produced inventory yet.
func NewService(findings CheckIDs, inventory Inventory, registry *checks.Registry, conns Connectors) *Service {
	return &Service{findings: findings, inventory: inventory, registry: registry, conns: conns, now: time.Now}
}

// Compute reports control coverage. A control fails when any of its check_ids
// has at least one open live finding; otherwise it passes only if every one of its
// in-scope checks evaluated every live asset it applies to on a cloud whose
// evidence is current, is partial when only some did, and is not assessed when
// none did. A check on a stale cloud (cloudEvidence, the gate the requirement
// rollup applies) evaluated nothing anyone can vouch for.
// An IaC finding never fails a control: it is what a repository declares, not
// what runs, and is reported apart in DeclaredChecks (ADR 111). A resource a
// person marked intended for the control (an unexpired Exception) does not
// fail it; a finding that names no resource always can.
// Uses a distinct-check_id query so accuracy is not bounded by the findings
// page size.
func (s *Service) Compute(ctx context.Context) (Coverage, error) {
	// The inventory assessment is independent of the findings side, which
	// reads the open checks and the exceptions at once and then the live
	// evidence they select: the two sides run at once.
	var (
		open     finding.OpenChecks
		ev       assessment
		exc      exceptionIndex
		evidence liveEvidence
	)
	err := concurrent.Reads(ctx,
		func(ctx context.Context) (err error) {
			ev, err = s.assessedChecks(ctx)
			return err
		},
		func(ctx context.Context) error {
			err := concurrent.Reads(ctx,
				func(ctx context.Context) (err error) {
					// Empty source = all sources; controls map to checks from cspm, ciem, k8s, etc.
					open, err = s.findings.OpenCheckIDs(ctx, "")
					return err
				},
				func(ctx context.Context) (err error) {
					exc, err = s.activeExceptions(ctx)
					return err
				})
			if err != nil {
				return err
			}
			evidence, err = s.readLiveEvidence(ctx, setOf(open.Live), exc)
			return err
		})
	if err != nil {
		return Coverage{}, fmt.Errorf("Compute: %w", err)
	}

	live, declared := setOf(open.Live), setOf(open.Declared)

	cov := Coverage{Total: len(controls), Controls: make([]Status, 0, len(controls)), Clouds: sortedClouds(ev.clouds)}
	// Per-framework rollup: a control counts toward every framework it satisfies.
	fwCov := map[string]*FrameworkCoverage{}
	for _, c := range controls {
		ce := evidenceFor(c, live, evidence, exc[c.ID])
		state := controlState(c, ce.failing, ev)
		countState(&cov.Passing, &cov.Failing, &cov.Partial, &cov.NotAssessed, &cov.OutOfScope, state)
		c.Frameworks = s.frameworks(c.ID)
		for _, fw := range c.Frameworks {
			fc := fwCov[fw]
			if fc == nil {
				fc = &FrameworkCoverage{Framework: fw}
				fwCov[fw] = fc
			}
			fc.Total++
			countState(&fc.Passing, &fc.Failing, &fc.Partial, &fc.NotAssessed, &fc.OutOfScope, state)
		}
		st := Status{Control: c, State: state, Passing: state == StatePassing,
			StaleClouds: staleClouds(c, ev), DeclaredChecks: declaredChecks(c.CheckIDs, declared),
			Exceptions: exceptionsOf(exc[c.ID]), IntendedResources: ce.intended}
		switch state {
		case StateFailing:
			st.FailingChecks = s.failingChecksOf(c, ce)
			st.FailingResources, st.FailingResourcesKnown = ce.resources, ce.resourcesKnown
		case StateNotAssessed, StatePartial:
			st.UnassessedChecks = s.unassessedChecks(c, ev)
		}
		cov.Controls = append(cov.Controls, st)
	}
	// Stable framework order for the UI.
	for _, fw := range frameworkOrder {
		if fc := fwCov[fw]; fc != nil {
			cov.Frameworks = append(cov.Frameworks, *fc)
		}
	}
	return cov, nil
}

// countState adds one control in state to its counter.
func countState(passing, failing, partial, notAssessed, outOfScope *int, state string) {
	switch state {
	case StatePassing:
		*passing++
	case StateFailing:
		*failing++
	case StatePartial:
		*partial++
	case StateOutOfScope:
		*outOfScope++
	default:
		*notAssessed++
	}
}

// failingCheck is a check's title, catalog severity and fix, from the
// registry or, for a CIEM rule, the rule (the same text sync_ciem stamps on its
// findings). How its findings were graded is not here: evidenceFor reads it.
func (s *Service) failingCheck(id string) FailingCheck {
	if chk, ok := s.registry.ByID(id); ok {
		return FailingCheck{CheckID: id, Title: chk.Title, CatalogSeverity: string(chk.Severity), Remediation: chk.Remediation}
	}
	if r, ok := privescRules[id]; ok {
		return FailingCheck{CheckID: id, Title: ciem.PrivescTitle(r.Technique), CatalogSeverity: r.Severity,
			Remediation: ciem.PrivescRemediation(r.Technique)}
	}
	return FailingCheck{CheckID: id}
}

// privescRules is every CIEM rule a control maps, by ID.
var privescRules = func() map[string]ciem.PrivescRule {
	out := map[string]ciem.PrivescRule{}
	for _, r := range slices.Concat(ciem.AWSPrivescRules(), ciem.GCPPrivescRules()) {
		out[r.ID] = r
	}
	return out
}()

// controlState: an open live finding is evidence of failure whatever the
// inventory says (failing holds live evidence only; an IaC declaration is
// never in it); without one, the control passes only if every in-scope mapped check
// was evaluated on a cloud whose evidence is current. A check that evaluated nothing is not evidence of compliance,
// so a control with some unevaluated checks is partial, never passing. A check
// for a cloud with neither a configured connector nor inventory is out of
// scope (a two-cloud control in a single-cloud estate), not a hole in the
// evidence; a configured cloud with no inventory yet is in scope and
// unevaluated. A control whose every check is out of scope is out of scope
// itself: it is reported apart, never as passing or not assessed.
func controlState(c Control, failing map[string]bool, ev assessment) string {
	n, inScope := 0, 0
	for _, id := range c.CheckIDs {
		if failing[id] {
			return StateFailing
		}
		if ev.outOfScope[id] {
			continue
		}
		inScope++
		if ev.evaluated[id] && !ev.stale[id] {
			n++
		}
	}
	switch {
	case inScope == 0 && len(c.CheckIDs) > 0:
		return StateOutOfScope
	case n == 0:
		return StateNotAssessed
	case n < inScope:
		return StatePartial
	default:
		return StatePassing
	}
}

// assessment is, per mapped check, whether it evaluated the estate, whether
// its cloud is out of scope (no configured connector and no inventory), and
// whether its cloud's evidence is stale. clouds is every in-scope cloud's
// evidence health, keyed by provider.
type assessment struct {
	evaluated map[string]bool
	// why is, for a check that evaluated nothing, the Gap* reason.
	why map[string]string
	// missing is, for a GapMissingEvidence check, the live assets that lack
	// what it reads, and for a GapUnreadRegions check the unread assets it
	// grades and their regions.
	missing    map[string]missingAssets
	outOfScope map[string]bool
	stale      map[string]bool
	provider   map[string]string
	clouds     map[string]CloudEvidence
}

// setOf is ids as a set.
func setOf(ids []string) map[string]bool {
	out := make(map[string]bool, len(ids))
	for _, id := range ids {
		out[id] = true
	}
	return out
}

// declaredChecks is, in mapping order, the checks with an open IaC finding:
// declared in code, with no live evidence behind it. It is a separate signal,
// never a failure.
func declaredChecks(ids []string, declared map[string]bool) []string {
	var out []string
	for _, id := range ids {
		if declared[id] {
			out = append(out, id)
		}
	}
	return out
}

// staleClouds is the sorted providers whose stale evidence holds back some of
// the control's in-scope checks.
func staleClouds(c Control, ev assessment) []string {
	set := map[string]bool{}
	for _, id := range c.CheckIDs {
		if ev.stale[id] && !ev.outOfScope[id] {
			set[ev.provider[id]] = true
		}
	}
	return sortedKeys(set)
}

// assessedChecks classifies every check a control maps against one inventory
// sample read. A check is evaluated only when every live asset it applies to
// carries the evidence it reads (the requirements rollup's classify rule): a
// registry check by checks.Check.Evaluable, a CIEM rule by ciem.Graded on the
// principals of its scope. A check ID that is neither is never evaluated —
// nothing is known to evaluate it. Scope is the requirements rollup's rule: a
// cloud with a configured connector or inventory.
func (s *Service) assessedChecks(ctx context.Context) (assessment, error) {
	if s.conns == nil {
		return assessment{}, errors.New("assessedChecks: no connector source: which clouds are in scope is unknown")
	}
	var ids []string
	for _, c := range controls {
		ids = append(ids, c.CheckIDs...)
	}
	conns, err := s.conns.List(ctx, true)
	if err != nil {
		return assessment{}, fmt.Errorf("assessedChecks: %w", err)
	}
	spec := s.inventorySpec(conns, ids)
	var (
		samples []Sample
		clouds  map[string]CloudEvidence
	)
	err = concurrent.Reads(ctx,
		func(ctx context.Context) (err error) {
			samples, err = s.inventory.Samples(ctx, spec)
			return err
		},
		func(ctx context.Context) (err error) {
			clouds, err = s.clouds(ctx, conns)
			return err
		})
	if err != nil {
		return assessment{}, fmt.Errorf("assessedChecks: %w", err)
	}

	ev := assessment{evaluated: map[string]bool{}, why: map[string]string{}, missing: map[string]missingAssets{},
		outOfScope: map[string]bool{}, stale: map[string]bool{}, provider: map[string]string{}, clouds: clouds}
	assets := sampleAssets(samples)
	for _, id := range ids {
		if p, ok := s.checkProvider(id); ok {
			ce, configured := clouds[string(p)]
			if !configured {
				ev.outOfScope[id] = true
				continue
			}
			ev.provider[id], ev.stale[id] = string(p), ce.Stale
		}
		ev.evaluated[id], ev.why[id] = s.checkEvaluated(id, assets)
		switch ev.why[id] {
		case GapMissingEvidence:
			ev.missing[id] = s.missingEvidence(id, samples)
		case GapNoAssets:
			if unread := s.unreadAssets(id, samples); unread.n > 0 {
				ev.why[id], ev.missing[id] = GapUnreadRegions, unread
			}
		}
	}
	return ev, nil
}

// missingAssets is how many live assets lack what a check reads, and up to
// MaxUnassessedAssetIDs of their IDs, sorted; for unread assets, also their
// regions.
type missingAssets struct {
	n       int
	ids     []string
	regions []string
}

// unreadAssets is the unread assets a check grades (Sample.Unread) and the
// regions they sit in. Nonzero only matters for a check no read asset
// reaches: it is unassessed because its regions went unread, not because the
// estate holds nothing it grades.
func (s *Service) unreadAssets(id string, samples []Sample) missingAssets {
	var out missingAssets
	for _, sm := range samples {
		if sm.Unread && s.appliesTo(id, sm.Asset) {
			out.n, out.ids = out.n+sm.Members, append(out.ids, sm.MemberIDs...)
			out.regions = append(out.regions, sm.Region)
		}
	}
	slices.Sort(out.ids)
	out.ids = slices.Compact(out.ids)
	if len(out.ids) > MaxUnassessedAssetIDs {
		out.ids = out.ids[:MaxUnassessedAssetIDs]
	}
	slices.Sort(out.regions)
	out.regions = slices.Compact(out.regions)
	return out
}

// appliesTo is whether check id grades a: a registry check by AppliesTo, a
// CIEM rule by its scope's provider and types.
func (s *Service) appliesTo(id string, a asset.Asset) bool {
	if chk, ok := s.registry.ByID(id); ok {
		return chk.AppliesTo(a)
	}
	sc, ok := ciemScopeFor(id)
	return ok && a.Provider == sc.provider && slices.Contains(sc.types, a.Type)
}

// missingEvidence is the live assets a check applies to but cannot evaluate:
// every member of each sample shape it cannot evaluate (checks.Check.Evaluable,
// or ciem.Graded for a CIEM rule), so the gap names the assets behind it.
func (s *Service) missingEvidence(id string, samples []Sample) missingAssets {
	chk, registered := s.registry.ByID(id)
	sc, isCIEM := ciemScopeFor(id)
	var out missingAssets
	for _, sm := range samples {
		switch {
		case registered && chk.AppliesTo(sm.Asset) && !chk.Evaluable(sm.Asset),
			!registered && isCIEM && sm.Provider == sc.provider && slices.Contains(sc.types, sm.Type) && !ciem.Graded(sm.Asset):
			out.n += sm.Members
			out.ids = append(out.ids, sm.MemberIDs...)
		}
	}
	slices.Sort(out.ids)
	out.ids = slices.Compact(out.ids)
	if len(out.ids) > MaxUnassessedAssetIDs {
		out.ids = out.ids[:MaxUnassessedAssetIDs]
	}
	return out
}

// inventorySpec is evidenceSpec for ids plus the connector sweeps that leave
// out asset rows the latest successful sync of their connector did not see.
func (s *Service) inventorySpec(conns []connector.Connector, ids []string) EvidenceSpec {
	spec := s.evidenceSpec(ids)
	spec.Sweeps = connectorSweeps(conns, s.now())
	spec.Excluded = connectorExclusions(conns)
	return spec
}

// evidenceSpec is what decides evaluability for the given checks: every
// registry check's RequiredKeys and HookKeys plus what ciem.Graded reads, the
// privilege_tier value, and each multi-key check's key set as a probe set.
func (s *Service) evidenceSpec(ids []string) EvidenceSpec {
	typeSet, keySet := map[string]bool{}, map[string]bool{}
	valueSet := map[string]bool{}
	for _, k := range ciemEvidenceValueKeys {
		valueSet[k] = true
	}
	seen := map[string]bool{}
	var probes []ProbeSet
	for _, id := range ids {
		if chk, ok := s.registry.ByID(id); ok {
			for _, t := range chk.AssetTypes() {
				typeSet[t] = true
			}
			for _, k := range chk.RequiredKeys {
				keySet[k] = true
				// A Conclusive hook judges the values of the evidence, so the
				// sample must keep them. A Settles hook's values are kept
				// through HookKeys below; every Settles check's RequiredKeys are
				// among them, and TestReducedEvidenceAgreesWithTheFullAsset fails
				// if one ever needs more.
				if chk.Conclusive != nil {
					valueSet[k] = true
				}
				// IAM evaluability removes partial role/tier evidence before
				// probing. Raw-present keys may therefore participate in a probe;
				// their values cannot be collapsed based on raw missingness alone.
				if chk.Provider == asset.ProviderGCP && chk.AssetType == "gcp_service_account" ||
					chk.Provider == asset.ProviderAWS && (chk.AssetType == "iam_role" || chk.AssetType == "iam_user") && slices.Contains(chk.RequiredKeys, ciem.MetaPrivilegeTier) {
					valueSet[k] = true
				}
			}
			// A hook can read keys Violates does not (Cloud SQL's public_access
			// beside its public flag, Cloud Run's public and invoker_public); the
			// sample keeps them and their values, or the hook judges an asset
			// stripped of its evidence.
			for _, k := range chk.HookKeys {
				keySet[k] = true
				valueSet[k] = true
			}
			if len(chk.RequiredKeys) > 1 && !seen[id] {
				seen[id] = true
				types := chk.AssetTypes()
				if types == nil {
					types = []string{""}
				}
				for _, t := range types {
					probes = append(probes, ProbeSet{Provider: string(chk.Provider), Type: t, Keys: slices.Sorted(slices.Values(chk.RequiredKeys))})
				}
			}
		} else if sc, ok := ciemScopeFor(id); ok {
			for _, t := range sc.types {
				typeSet[t] = true
			}
		}
	}
	for _, k := range ciemEvidenceKeys {
		keySet[k] = true
	}
	return EvidenceSpec{
		Types:     sortedKeys(typeSet),
		Keys:      sortedKeys(keySet),
		ValueKeys: sortedKeys(valueSet),
		Probes:    probes,
	}
}

func sortedKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// checkProvider is the cloud a check reads; false for an unknown check ID.
func (s *Service) checkProvider(id string) (asset.Provider, bool) {
	if chk, ok := s.registry.ByID(id); ok {
		return chk.Provider, true
	}
	if sc, ok := ciemScopeFor(id); ok {
		return sc.provider, true
	}
	return "", false
}

// checkEvaluated is whether a check evaluated every live asset it applies
// to, and, when not, why (a Gap* reason).
func (s *Service) checkEvaluated(id string, samples []asset.Asset) (bool, string) {
	if _, ok := s.registry.ByID(id); ok {
		switch s.classify(id, samples) {
		case evEvaluated:
			return true, ""
		case evAbsent:
			return false, GapNoAssets
		default:
			return false, GapMissingEvidence
		}
	}
	sc, ok := ciemScopeFor(id)
	if !ok {
		return false, GapUnknownCheck
	}
	seen := false
	for _, a := range samples {
		if a.Provider != sc.provider || !slices.Contains(sc.types, a.Type) {
			continue
		}
		if !ciem.Graded(a) {
			return false, GapMissingEvidence
		}
		seen = true
	}
	if !seen {
		return false, GapNoAssets
	}
	return true, ""
}

// unassessedChecks is, for a control that is not assessed or only partly,
// each in-scope check that cannot vouch for it and why, in mapping order.
func (s *Service) unassessedChecks(c Control, ev assessment) []UnassessedCheck {
	var out []UnassessedCheck
	for _, id := range c.CheckIDs {
		if ev.outOfScope[id] || ev.evaluated[id] && !ev.stale[id] {
			continue
		}
		u := UnassessedCheck{CheckID: id, Cloud: ev.provider[id], Reason: ev.why[id]}
		if ev.evaluated[id] {
			u.Reason = GapStaleCloud
		}
		if chk, ok := s.registry.ByID(id); ok {
			u.ResourceType = chk.AssetType
			if u.Reason == GapMissingEvidence {
				u.EvidenceKeys = chk.RequiredKeys
			}
		} else if sc, ok := ciemScopeFor(id); ok {
			u.ResourceType = strings.Join(sc.types, ", ")
			if u.Reason == GapMissingEvidence {
				u.EvidenceKeys = []string{ciem.MetaPrivilegeTier}
			}
		}
		switch u.Reason {
		case GapMissingEvidence:
			u.Assets, u.AssetIDs = ev.missing[id].n, ev.missing[id].ids
		case GapUnreadRegions:
			u.Assets, u.AssetIDs, u.Regions = ev.missing[id].n, ev.missing[id].ids, ev.missing[id].regions
		}
		out = append(out, u)
	}
	return out
}

// Coverage is an alias for Compute that satisfies the chat.ComplianceReader interface.
func (s *Service) Coverage(ctx context.Context) (Coverage, error) {
	return s.Compute(ctx)
}
