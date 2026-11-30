package correlate

import (
	"context"
	"slices"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// partialScope is what a partial run loads. Loading every row of every needed
// type made a partial run cost the same as a full sweep however few assets
// changed.
//
// A rule with context evaluates each remaining row against the complete
// context and nothing else (stagedRuleInput). While no context row changed,
// the changed rows alone therefore produce every edge a full replay of that
// rule could alter. A changed context row can alter the edges of any row, so
// that rule's types are then loaded in full, as are the types of rules that
// read all their input at once.
type partialScope struct {
	// full types are loaded completely.
	full []string
	// changedOnly types are loaded for the changed IDs alone.
	changedOnly []string
	// anchored maps an anchor type to changedOnly types that are loaded
	// completely instead once the snapshot holds a row of the anchor. DNS
	// resolution caps the targets sharing a value by rank among all of them,
	// and a GCP firewall rule links instances of a project to each other, so
	// neither can be evaluated on the changed assets alone. Both produce
	// nothing without their anchor, which is what makes deferring safe.
	anchored map[string][]string
}

func partialScopeFor(rules []Rule, changedTypes map[string]bool) partialScope {
	full := make(map[string]bool)
	anchored := make(map[string]map[string]bool)
	for _, rule := range rules {
		types, contextTypes, anchor := stagedRuleInput(rule)
		switch rule.(type) {
		case DNSPointsTo, GCPFirewallApplies, GCPFirewallReachability:
			full[anchor] = true
			if anchored[anchor] == nil {
				anchored[anchor] = make(map[string]bool)
			}
			for _, kind := range types {
				anchored[anchor][kind] = true
			}
			continue
		}
		contextChanged := contextTypes == nil
		for _, kind := range contextTypes {
			full[kind] = true
			contextChanged = contextChanged || changedTypes[kind]
		}
		if contextChanged {
			for _, kind := range types {
				full[kind] = true
			}
		}
	}
	scope := partialScope{anchored: make(map[string][]string)}
	for _, kind := range neededTypesFor(rules) {
		if full[kind] {
			scope.full = append(scope.full, kind)
			continue
		}
		scope.changedOnly = append(scope.changedOnly, kind)
		for anchor, types := range anchored {
			if types[kind] {
				scope.anchored[anchor] = append(scope.anchored[anchor], kind)
			}
		}
	}
	slices.Sort(scope.full)
	slices.Sort(scope.changedOnly)
	for _, types := range scope.anchored {
		slices.Sort(types)
	}
	return scope
}

// stagePartialRows completes a partial snapshot after its full types are in.
func stagePartialRows(ctx context.Context, loader stagedViewLoader, snapshot stagedView, scope partialScope, changed []asset.Asset) error {
	var promoted []string
	for anchor, types := range scope.anchored {
		if snapshot.Count([]string{anchor}) == 0 {
			continue
		}
		for _, kind := range types {
			if !slices.Contains(promoted, kind) {
				promoted = append(promoted, kind)
			}
		}
	}
	slices.Sort(promoted)
	if err := loader.StageRows(ctx, snapshot, promoted, nil); err != nil {
		return err
	}
	var changedOnly, ids []string
	for _, kind := range scope.changedOnly {
		if !slices.Contains(promoted, kind) {
			changedOnly = append(changedOnly, kind)
		}
	}
	for _, a := range changed {
		if slices.Contains(changedOnly, a.Type) {
			ids = append(ids, a.ID)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	return loader.StageRows(ctx, snapshot, changedOnly, ids)
}
