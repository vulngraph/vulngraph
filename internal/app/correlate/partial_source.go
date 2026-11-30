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
// rule could alter. A changed context row can alter the edges of the rows that
// read it: the rows stagedContextRefs selects, or every row of the rule's
// types where the rule states no exact reference. The types of rules that
// read all their input at once are loaded in full.
type partialScope struct {
	// full types are loaded completely.
	full []string
	// changedOnly types are loaded for the changed IDs alone.
	changedOnly []string
	// anchored maps an anchor type to changedOnly types that need more than
	// the changed rows once the snapshot holds a row of the anchor. DNS
	// resolution caps the targets sharing a value by rank among all of them,
	// so a changed record loads its types completely. A GCP firewall rule
	// links instances of one project to each other, so its types are loaded
	// for the projects of the changed rows (changedFirewallAccounts). Both
	// produce nothing without their anchor, which is what makes deferring safe.
	anchored map[string][]string
	// dnsByValue: DNS resolution runs and no record changed, so it is limited
	// to the values the changed targets carry (stageDNSTargets).
	dnsByValue bool
	// referenced adds, to changedOnly types, the rows that read a changed
	// context row.
	referenced []partialReference
}

// partialReference selects the rows of types that read a changed row of the
// context type.
type partialReference struct {
	context string
	types   []string
	kind    stagedRefKind
	keys    []string
}

const firewallAnchor = "gcp_firewall"

// changedFirewallAccounts are the projects whose firewall edges a partial run
// can alter. GCPFirewallApplies and GCPFirewallReachability link a firewall
// only to instances of its own non-empty account, so every edge is derived
// from the rows of one project and changes only when one of those rows does.
// A row keeps its project: the collector derives both ID and account from it.
func changedFirewallAccounts(changed []asset.Asset) []string {
	return changedAccounts(changed, GCPFirewallApplies{}.InterestedIn())
}

// changedAccounts returns the distinct non-empty accounts of the changed rows
// of the given types.
func changedAccounts(changed []asset.Asset, types []string) []string {
	var accounts []string
	for _, a := range changed {
		if a.AccountID != "" && slices.Contains(types, a.Type) && !slices.Contains(accounts, a.AccountID) {
			accounts = append(accounts, a.AccountID)
		}
	}
	slices.Sort(accounts)
	return accounts
}

func partialScopeFor(rules []Rule, changedTypes map[string]bool) partialScope {
	full := make(map[string]bool)
	anchored := make(map[string]map[string]bool)
	var referenced []partialReference
	dnsByValue := false
	for _, rule := range rules {
		types, contextTypes, anchor := stagedRuleInput(rule)
		switch rule.(type) {
		case DNSPointsTo:
			if !changedTypes[anchor] {
				full[anchor] = true
				dnsByValue = true
				continue
			}
		}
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
		if contextTypes == nil {
			for _, kind := range types {
				full[kind] = true
			}
			continue
		}
		var pageTypes []string
		for _, kind := range types {
			if !slices.Contains(contextTypes, kind) {
				pageTypes = append(pageTypes, kind)
			}
		}
		refs := stagedContextRefs(rule)
		for _, kind := range contextTypes {
			full[kind] = true
			if !changedTypes[kind] {
				continue
			}
			readers, stated := refs[kind]
			if !stated {
				readers = []stagedContextRef{{}}
			}
			for _, reader := range readers {
				pages := reader.pages
				if pages == nil {
					pages = pageTypes
				}
				if reader.kind != refFull {
					referenced = append(referenced, partialReference{context: kind, types: pages, kind: reader.kind, keys: reader.keys})
					continue
				}
				for _, page := range pages {
					full[page] = true
				}
			}
		}
	}
	scope := partialScope{anchored: make(map[string][]string), dnsByValue: dnsByValue}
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
	for _, ref := range referenced {
		var types []string
		for _, kind := range scope.changedOnly {
			if slices.Contains(ref.types, kind) {
				types = append(types, kind)
			}
		}
		if len(types) > 0 {
			ref.types = types
			scope.referenced = append(scope.referenced, ref)
		}
	}
	return scope
}

// stagePartialRows completes a partial snapshot after its full types are in.
func stagePartialRows(ctx context.Context, loader stagedViewLoader, snapshot stagedView, scope partialScope, changed []asset.Asset, limits StagedViewLimits) error {
	changedIDs := make(map[string][]string)
	for _, a := range changed {
		changedIDs[a.Type] = append(changedIDs[a.Type], a.ID)
	}
	var promoted []string
	promote := func(types []string) {
		for _, kind := range types {
			if !slices.Contains(promoted, kind) {
				promoted = append(promoted, kind)
			}
		}
	}
	type narrowedLoad struct {
		types []string
		ref   stagedReference
	}
	var loads []narrowedLoad
	for anchor, types := range scope.anchored {
		switch {
		case snapshot.Count([]string{anchor}) == 0:
		case anchor == firewallAnchor:
			loads = append(loads, narrowedLoad{types, stagedReference{kind: refAccount, ids: changedFirewallAccounts(changed)}})
		default:
			promote(types)
		}
	}
	for _, ref := range scope.referenced {
		ids := changedIDs[ref.context]
		if ref.kind == refAccount {
			ids = changedAccounts(changed, []string{ref.context})
		}
		loads = append(loads, narrowedLoad{ref.types, stagedReference{kind: ref.kind, keys: ref.keys, ids: ids}})
	}
	// A narrowed query aggregates every row of its types on the server. More
	// IDs than one query holds cost more that way than the complete load does.
	for _, load := range loads {
		if load.ref.kind != refDeclaredTarget && len(load.ref.ids) > stagedRowIDsPerQuery {
			promote(load.types)
		}
	}
	slices.Sort(promoted)
	if err := loader.StageRows(ctx, snapshot, promoted, nil); err != nil {
		return err
	}
	remaining := func(types []string) []string {
		var out []string
		for _, kind := range types {
			if !slices.Contains(promoted, kind) {
				out = append(out, kind)
			}
		}
		return out
	}
	changedOnly := remaining(scope.changedOnly)
	var ids []string
	for _, kind := range changedOnly {
		ids = append(ids, changedIDs[kind]...)
	}
	if len(ids) > 0 {
		if err := loader.StageRows(ctx, snapshot, changedOnly, ids); err != nil {
			return err
		}
	}
	for _, load := range loads {
		types := remaining(load.types)
		if len(types) == 0 || len(load.ref.ids) == 0 {
			continue
		}
		if load.ref.kind != refDeclaredTarget {
			if err := loader.StageReferencing(ctx, snapshot, types, load.ref); err != nil {
				return err
			}
			continue
		}
		targets, err := declaredTargets(ctx, snapshot, load.ref.ids, limits)
		if err != nil {
			return err
		}
		// A nil ID list asks StageRows for every row.
		if len(targets) == 0 {
			continue
		}
		if err := loader.StageRows(ctx, snapshot, types, targets); err != nil {
			return err
		}
	}
	if !scope.dnsByValue || snapshot.Count([]string{"dns_record"}) == 0 {
		return nil
	}
	changedSet := make(map[string]bool, len(changed))
	for _, a := range changed {
		changedSet[a.ID] = true
	}
	return stageDNSTargets(ctx, loader, snapshot, changedSet, append(promoted, scope.full...), limits)
}

// declaredTargets returns the live IDs the given declarations name, read the
// way TFOwnership reads them.
func declaredTargets(ctx context.Context, snapshot stagedView, ids []string, limits StagedViewLimits) ([]string, error) {
	changed := make(map[string]bool, len(ids))
	for _, id := range ids {
		changed[id] = true
	}
	var targets []string
	err := snapshot.Read(ctx, []string{"declared_tf_resource"}, nil, limits.PageRows, limits.PageBytes, func(page []asset.Asset) error {
		for _, d := range page {
			if !changed[d.ID] {
				continue
			}
			target := d.Metadata["target_arn"]
			if target == "" {
				target = d.Metadata["target_id"]
			}
			if target != "" {
				targets = append(targets, target)
			}
		}
		return nil
	})
	slices.Sort(targets)
	return slices.Compact(targets), err
}
