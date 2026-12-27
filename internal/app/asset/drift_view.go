package asset

import (
	"sort"
	"strings"
	"time"
)

// DriftViewQuery is one read of the Drift view over a window. The list
// filters (Providers, Accounts, Regions, AssetTypes) each match any of their
// values; an empty list is no filter. Group, when set, lists that group's
// members as Events; Flat lists every matching event; otherwise the view
// lists groups. InScope, when set, keeps only the events of the accounts it
// admits before anything is counted (an account-limited MCP credential).
type DriftViewQuery struct {
	Since       time.Duration
	Kind        DriftKind
	Providers   []string
	Accounts    []string
	Regions     []string
	AssetTypes  []string
	HasFindings bool
	Exposed     bool
	Search      string
	ShowHidden  bool
	Group       string
	Flat        bool
	Offset      int
	Limit       int
	InScope     func(account string) bool
}

// DriftFacet is one value of a filter and how many changes have it.
type DriftFacet struct {
	Value string
	Count int
}

// DriftViewEvent is a listed event and the mute that hides it ("" if none).
type DriftViewEvent struct {
	DriftEvent
	HiddenBy string
}

// DriftMuteHit is how many of the window's changes a mute hides.
type DriftMuteHit struct {
	ID     string
	Hidden int
}

// DriftView is the Drift view of a window. Every count is exact over the
// window when Complete; when it is not, the window held more than
// DriftWindowCeiling changes and the counts cover the newest of them, so they
// are lower bounds.
//
// Total is the changes that match the filters and are shown (hidden ones
// included only with ShowHidden); Hidden is the changes that match the
// filters and a mute hides, reported whether or not they are shown. ByKind
// and the facets count with every filter applied but their own, so each
// value's count is what choosing it would show.
type DriftView struct {
	Complete    bool
	Scanned     int
	Total       int
	Hidden      int
	ByKind      []DriftFacet
	Providers   []DriftFacet
	Accounts    []DriftFacet
	Regions     []DriftFacet
	AssetTypes  []DriftFacet
	Groups      []DriftGroup
	GroupsTotal int
	Events      []DriftViewEvent
	EventsTotal int
	MuteHits    []DriftMuteHit
}

// Drift view paging bounds.
const (
	DefaultDriftViewLimit = 50
	MaxDriftViewLimit     = 500
)

// driftDim is one filter the facets count by.
type driftDim int

const (
	dimKind driftDim = iota
	dimProvider
	dimAccount
	dimRegion
	dimType
	dimCount
)

func dimValue(e DriftEvent, d driftDim) string {
	switch d {
	case dimKind:
		return string(e.Kind)
	case dimProvider:
		return e.Provider
	case dimAccount:
		return e.AccountID
	case dimRegion:
		return e.Region
	default:
		return e.AssetType
	}
}

// driftFilter is a query's filters, ready to test events against.
type driftFilter struct {
	sets        [dimCount]map[string]bool
	hasFindings bool
	exposed     bool
	search      string
}

func newDriftFilter(q DriftViewQuery) driftFilter {
	set := func(vs []string) map[string]bool {
		if len(vs) == 0 {
			return nil
		}
		m := make(map[string]bool, len(vs))
		for _, v := range vs {
			m[v] = true
		}
		return m
	}
	f := driftFilter{hasFindings: q.HasFindings, exposed: q.Exposed, search: strings.ToLower(strings.TrimSpace(q.Search))}
	if q.Kind != "" {
		f.sets[dimKind] = map[string]bool{string(q.Kind): true}
	}
	f.sets[dimProvider] = set(q.Providers)
	f.sets[dimAccount] = set(q.Accounts)
	f.sets[dimRegion] = set(q.Regions)
	f.sets[dimType] = set(q.AssetTypes)
	return f
}

// failing returns the facet dimensions the event fails (as a bit set) and
// whether it fails a filter that is not a facet.
func (f driftFilter) failing(e DriftEvent) (dims uint, other bool) {
	for d := driftDim(0); d < dimCount; d++ {
		if s := f.sets[d]; s != nil && !s[dimValue(e, d)] {
			dims |= 1 << d
		}
	}
	switch {
	case f.hasFindings && (!e.FindingsKnown || e.FindingsCount == 0):
		other = true
	case f.exposed && !driftExposed(e):
		other = true
	case f.search != "" && !driftSearchHit(e, f.search):
		other = true
	}
	return dims, other
}

// driftExposed is the exposure filter: an exposure change, or an asset with a
// public IP.
func driftExposed(e DriftEvent) bool {
	return e.Kind == DriftKindNewExposure || e.Kind == DriftKindRemovedExposure || e.PublicIP != ""
}

func driftSearchHit(e DriftEvent, needle string) bool {
	for _, v := range []string{e.AssetName, e.AssetID, e.AssetType, e.AccountID, e.Region, e.PublicIP, e.PrivateIP, e.Domain, e.Endpoint} {
		if strings.Contains(strings.ToLower(v), needle) {
			return true
		}
	}
	return false
}

// buildDriftView is the view of a window's events (newest first) under the
// mutes active at now.
func buildDriftView(w DriftWindow, mutes []DriftMute, q DriftViewQuery, now time.Time) DriftView {
	active := make([]DriftMute, 0, len(mutes))
	for _, m := range mutes {
		if m.Active(now) {
			active = append(active, m)
		}
	}
	f := newDriftFilter(q)
	var facetCounts [dimCount]map[string]int
	for d := range facetCounts {
		facetCounts[d] = map[string]int{}
	}
	hits := map[string]int{}
	var shown []DriftEvent
	var shownHidden []bool
	var hiddenBy []string
	view := DriftView{Complete: w.Complete}
	for _, e := range w.Events {
		if q.InScope != nil && !q.InScope(e.AccountID) {
			continue
		}
		view.Scanned++
		mute := ""
		for _, m := range active {
			if m.Matches(e) {
				mute = m.ID
				hits[m.ID]++
				break
			}
		}
		dims, other := f.failing(e)
		if other {
			continue
		}
		if dims == 0 && mute != "" {
			view.Hidden++
		}
		if mute != "" && !q.ShowHidden {
			continue
		}
		for d := driftDim(0); d < dimCount; d++ {
			if dims&^(1<<d) == 0 {
				facetCounts[d][dimValue(e, d)]++
			}
		}
		if dims == 0 {
			shown = append(shown, e)
			shownHidden = append(shownHidden, mute != "")
			hiddenBy = append(hiddenBy, mute)
		}
	}
	view.Total = len(shown)
	view.ByKind = driftFacetList(facetCounts[dimKind])
	view.Providers = driftFacetList(facetCounts[dimProvider])
	view.Accounts = driftFacetList(facetCounts[dimAccount])
	view.Regions = driftFacetList(facetCounts[dimRegion])
	view.AssetTypes = driftFacetList(facetCounts[dimType])
	for _, m := range active {
		view.MuteHits = append(view.MuteHits, DriftMuteHit{ID: m.ID, Hidden: hits[m.ID]})
	}

	offset, limit := pageBounds(q.Offset, q.Limit)
	if q.Group != "" || q.Flat {
		var listed []DriftViewEvent
		b, pattern, ok := parseDriftGroupKey(q.Group)
		for i, e := range shown {
			if q.Group != "" && (!ok || !inDriftGroup(e, b, pattern)) {
				continue
			}
			listed = append(listed, DriftViewEvent{DriftEvent: e, HiddenBy: hiddenBy[i]})
		}
		view.EventsTotal = len(listed)
		view.Events = pageSlice(listed, offset, limit)
		return view
	}
	groups := groupDrift(shown, shownHidden)
	view.GroupsTotal = len(groups)
	view.Groups = pageSlice(groups, offset, limit)
	return view
}

// driftFacetList orders a facet's values by count, then value.
func driftFacetList(counts map[string]int) []DriftFacet {
	out := make([]DriftFacet, 0, len(counts))
	for v, n := range counts {
		out = append(out, DriftFacet{Value: v, Count: n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Value < out[j].Value
	})
	return out
}

func pageBounds(offset, limit int) (int, int) {
	if limit <= 0 {
		limit = DefaultDriftViewLimit
	}
	return max(offset, 0), min(limit, MaxDriftViewLimit)
}

func pageSlice[T any](items []T, offset, limit int) []T {
	if offset >= len(items) {
		return nil
	}
	return items[offset:min(offset+limit, len(items))]
}
