// Deletion-scoping logic for the sync worker: deciding which stored asset
// hashes absent from a sweep's collected set may actually be treated as
// deleted. Split out of sync.go because it is a cohesive, high-stakes unit —
// exactly the kind of "a zero value is not a measurement" logic that
// deserves its own scrutiny.
package jobs

import (
	"context"
	"slices"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/forget"
	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// deletionCap bounds the blast radius of one scope-aware deletion decision to
// something reviewable, reusing forget.MaxForgetPerSweep's VALUE (not its
// evaluation engine) rather than inventing a second number for the same kind
// of bound.
//
// The immediate decision still refuses larger sets. confirmedDeletionBatch
// records scoped absence in Postgres and requires another complete observation
// at least ConfirmWindow later before allowing bounded progress through them.
const deletionCap = forget.MaxForgetPerSweep

// Larger sets require durable, repeated complete absence. Drain at most ten
// ordinary write batches per sync; pending work disables unchanged-sync backoff.
const confirmedDeletionLimit = 10 * deletionCap

type deletionObserver interface {
	ObserveDeletionCandidates(context.Context, string, []string, time.Time, time.Time, int) ([]string, error)
}

func confirmedDeletionBatch(ctx context.Context, store deletionObserver, connectorID string, decision deletionDecision, complete bool, at time.Time) ([]string, error) {
	ids := decision.Candidates
	if !complete {
		ids = nil
	}
	confirmed, err := store.ObserveDeletionCandidates(ctx, connectorID, ids, at, at.Add(-forget.ConfirmWindow), confirmedDeletionLimit)
	if err != nil {
		return nil, err
	}
	if !complete {
		return nil, nil
	}
	if decision.Refused > 0 {
		return confirmed, nil
	}
	if len(decision.ConfirmFirst) == 0 {
		return decision.Deleted, nil
	}
	// A type whose family confirms absence (forget.ConfirmsAbsence) retires
	// only once confirmed, however small the set.
	isConfirmed := make(map[string]bool, len(confirmed))
	for _, id := range confirmed {
		isConfirmed[id] = true
	}
	var out []string
	for _, id := range decision.Deleted {
		if !decision.ConfirmFirst[id] || isConfirmed[id] {
			out = append(out, id)
		}
	}
	return out, nil
}

// deletionDecision is the outcome of scope-aware deletion reconciliation for
// one sweep — see findDeletedAssets.
type deletionDecision struct {
	// Candidates retains the fully scoped absent set for durable confirmation.
	// The immediate Deleted decision still refuses an unconfirmed large set.
	Candidates []string
	// Deleted is what reconciliation will actually act on: hashes pruned from
	// Postgres and findings resolved as ReasonResourceGone. nil (not merely
	// short) when the candidate set was refused entirely for exceeding
	// deletionCap — see Refused.
	Deleted []string
	// Considered is the RAW absent count — every stored hash absent from this
	// sweep's collected set, before any type/scope narrowing or capping.
	Considered int
	// UnscopedNoType is, of Considered, how many were dropped because their
	// stored AssetType was empty: the collector wrote the asset without a type
	// (see connector.StoredAssetHash). It is reported separately from
	// UnscopedUncovered because it points at a different fix (the collector
	// vs. MarkComplete coverage).
	UnscopedNoType int
	// UnscopedUncovered is, of Considered, how many had a real stored
	// AssetType/Region but no completed scope this sweep proved covers that
	// exact (region, type) pair — either because no collector for that type
	// calls MarkComplete at all yet, or because a SIBLING region/scope of the
	// same type completed while this row's own region/scope did not (the
	// per-scope suppression collect.Result.MarkComplete's doc comment
	// requires, and the scope collapse isCovered/coveredScopes prevents).
	UnscopedUncovered int
	// Refused is the set requiring durable confirmation before any progress.
	// Deleted remains nil here; confirmedDeletionBatch can admit a bounded
	// batch only after repeated complete observations across ConfirmWindow.
	Refused int
	// ConfirmFirst are the candidates whose type confirms absence
	// (forget.ConfirmsAbsence): they leave Deleted only once
	// confirmedDeletionBatch finds them confirmed.
	ConfirmFirst map[string]bool
}

// coverageKey is one (region, type) pair a completed scope this sweep proved
// it fully enumerated. Region is "" for a family that is NOT region-scoped
// (forget.Family.RegionScoped == false, e.g. GCP's aggregatedList families) —
// such a family's completeness claim covers every region for its types, so
// its coverage is intentionally stored as a region-independent wildcard
// rather than one entry per region seen. A region-scoped family's coverage is
// always keyed on its actual region: see MarkComplete's "PER-SCOPE
// SUPPRESSION on truncation" paragraph — one region's completion must never
// license deletion in a sibling region of the same type.
//
// account is the claim's account (collect.ScopeEnumeration.Account), empty
// for a claim with no account. An account-scoped claim covers only rows
// stored under that account (isCoveredIn).
type coverageKey struct {
	account string
	region  string
	typ     string
}

// coveredScopes returns the set of (region, type) pairs this sweep PROVED
// were fully enumerated by at least one completed scope — the granularity
// collect.Result.CompletedEnumerations exists to provide, keyed the way
// isCovered/findDeletedAssets need to enforce per-scope (not just per-type)
// suppression.
//
// Reuses internal/app/forget's scope grammar (ParseScope, Family.RegionScoped)
// rather than inventing a second parser for the same key format. A scope this
// sweep reported that ParseScope does not recognise contributes NO coverage —
// fail closed, exactly like an empty/unknown stored AssetType.
//
// Deliberately iterates sc.Family.Types (the audited family's own type list),
// not the collector's own claimed types — the same choice
// forget.Service.Evaluate makes, so a collector cannot widen its own
// deletion authority by claiming a type MarkComplete was never audited
// against.
//
// An empty/nil result is the safe default: any collector without its own
// MarkComplete calls returns nil here, so findDeletedAssets treats every one
// of its stored (region, type) pairs as unproven and reconciles nothing for
// them — the deliberately safe direction, trading "reconciles nothing" for
// "never wrongly resolves a live finding".
func coveredScopes(completed []collect.ScopeEnumeration) map[coverageKey]bool {
	if len(completed) == 0 {
		return nil
	}
	var out map[coverageKey]bool
	for _, se := range completed {
		sc, ok := forget.ParseScope(se.Scope)
		if !ok {
			continue // unaudited/malformed scope: contributes no coverage
		}
		if out == nil {
			out = make(map[coverageKey]bool, len(completed))
		}
		region := ""
		if sc.Family.RegionScoped {
			region = sc.Region
		}
		// Only the types this claim names: a family claimed type by type
		// covers a type only when its own claim was delivered.
		for _, t := range sc.Family.Types {
			if slices.Contains(se.Types, t) {
				out[coverageKey{account: se.Account, region: region, typ: t}] = true
			}
		}
	}
	return out
}

// isCovered reports whether a stored row's (region, type) is proven-complete
// by `covered` this sweep. It checks the row's exact region first (the
// region-scoped case), then the region-independent wildcard (the
// non-region-scoped case) — never the reverse, and never a bare type-only
// match, which is exactly the scope collapse this function prevents: one
// region's completed scope must not license deletion for the same
// type in a sibling region that did not complete.
//
// A row with an empty/unrecorded region can only ever match the wildcard
// entry (a non-region-scoped family) — it can never match a region-scoped
// family's coverage, which fails closed exactly like an empty AssetType does.
func isCovered(covered map[coverageKey]bool, region, typ string) bool {
	return isCoveredIn(covered, "", region, typ)
}

// isCoveredIn is isCovered for a row stored under account. A claim for an
// account covers only that account's rows, so an AWS connector repointed at
// another account, or one account of an organization connector, never
// reads another account's stored inventory as deleted. A claim with no
// account (GitHub, Kubernetes, GCP, Azure) covers rows of any account.
func isCoveredIn(covered map[coverageKey]bool, account, region, typ string) bool {
	if len(covered) == 0 {
		return false
	}
	if account != "" && (covered[coverageKey{account: account, region: region, typ: typ}] ||
		covered[coverageKey{account: account, typ: typ}]) {
		return true
	}
	return covered[coverageKey{region: region, typ: typ}] || covered[coverageKey{typ: typ}]
}

// findDeletedAssets narrows the flat set-difference (a stored hash absent
// from this sweep's collected set) to the (region, type) pairs `covered` says
// a completed scope this sweep proved it fully enumerated — instead of
// treating every absence as deletion regardless of which family of resource
// it belongs to or whether anything actually proved that family was looked
// at this sweep.
//
// A stored row's AssetType empty, or its (Region, AssetType) not covered, is
// NEVER treated as a candidate — see connector.StoredAssetHash's doc comment
// for why an empty/unknown type or region must read as "unknown", not as
// "not excluded". This includes the case covered == nil: every stored row is
// then unscoped, by construction.
//
// The cap is a REFUSAL, not a trim: if the candidate set exceeds
// deletionCap, NOTHING is deleted this sweep — see deletionCap's doc comment
// for why trimming to the cap would be wrong even though it looks more
// "helpful".
func findDeletedAssets(storedHashes map[string]connector.StoredAssetHash, collected []asset.Asset, covered map[coverageKey]bool) deletionDecision {
	if len(storedHashes) == 0 {
		return deletionDecision{}
	}
	seen := make(map[string]bool, len(collected))
	for _, a := range collected {
		seen[a.ID] = true
	}
	var candidates []string
	var confirmFirst map[string]bool
	var considered, unscopedNoType, unscopedUncovered int
	for id, h := range storedHashes {
		if seen[id] {
			continue
		}
		considered++
		if h.AssetType == "" {
			unscopedNoType++
			continue
		}
		if !isCoveredIn(covered, h.AccountID, h.Region, h.AssetType) {
			unscopedUncovered++
			continue
		}
		candidates = append(candidates, id)
		if forget.ConfirmsAbsence(h.AssetType) {
			if confirmFirst == nil {
				confirmFirst = map[string]bool{}
			}
			confirmFirst[id] = true
		}
	}
	var refused int
	allCandidates := candidates
	if len(candidates) > deletionCap {
		refused = len(candidates)
		candidates = nil
	}
	return deletionDecision{
		Candidates:        allCandidates,
		Deleted:           candidates,
		Considered:        considered,
		UnscopedNoType:    unscopedNoType,
		UnscopedUncovered: unscopedUncovered,
		Refused:           refused,
		ConfirmFirst:      confirmFirst,
	}
}

// ociTerminalDecision requires a positive provider tombstone for a previously
// observed OCID of the same kind and region. Compartment moves and permissions
// can both hide a live resource from a listing.
func ociTerminalDecision(stored map[string]connector.StoredAssetHash, res collect.Result) deletionDecision {
	proven := make(map[string]connector.StoredAssetHash, len(res.OCITerminal))
	scopes := map[coverageKey]bool{}
	for _, terminal := range res.OCITerminal {
		h, ok := stored[terminal.ID]
		if !ok || terminal.ID == "" || terminal.Region == "" || h.Region != terminal.Region || h.AssetType != terminal.AssetType {
			continue
		}
		if _, ok := collect.OCITerminalStates[h.AssetType]; !ok {
			continue
		}
		proven[terminal.ID] = h
		scopes[coverageKey{region: h.Region, typ: h.AssetType}] = true
	}
	return findDeletedAssets(proven, res.Assets, scopes)
}

// A pre-upgrade proof can survive deletion of its connector hash. Reintroduce
// those IDs only into this sweep's absence comparison, never as observations.
func (w *SyncWorker) addQuarantinedPods(ctx context.Context, c connector.Connector, res collect.Result, hashes map[string]connector.StoredAssetHash) error {
	scope := connector.KubernetesScope(c.Config)
	for _, se := range res.CompletedEnumerations {
		if se.Scope != scope+"/kubernetes:pods" || len(se.Types) != 1 || se.Types[0] != "k8s_pod" {
			continue
		}
		ids, err := w.connectors.QuarantinedKubernetesPods(ctx, c.ID, scope)
		if err != nil {
			return err
		}
		if len(ids) == 0 {
			return nil
		}
		// Count only the claimed family; no estate-sized delivery map is needed.
		delivered := 0
		for _, a := range res.Assets {
			if a.Type == "k8s_pod" && a.Region == scope {
				delivered++
			}
		}
		if delivered != se.Count {
			log.FromContext(ctx).Warn().Str("connector_id", c.ID).Int("claimed", se.Count).Int("delivered", delivered).Int("quarantined", len(ids)).
				Msg("sync: quarantined pod recovery skipped — the pod listing does not match its completeness claim")
			return nil
		}
		for _, id := range ids {
			if _, exists := hashes[id]; !exists {
				hashes[id] = connector.StoredAssetHash{AssetType: "k8s_pod", Region: scope}
			}
		}
		break
	}
	return nil
}
