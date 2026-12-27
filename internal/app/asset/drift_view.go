package asset

import (
	"sort"
	"strings"
	"time"
)

// DriftViewQuery is one read of the Drift view over a window. The list
// filters (Providers, Accounts, Regions, AssetTypes) each match any of their
// values; an empty list is no filter. Group, when set, lists that group's
// members as Events (with or without Flat); Flat lists every matching event; otherwise the view
// lists groups (Group takes precedence over Flat). InScope, when set, keeps only the events of the accounts it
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
// window when Complete; when it is not, a kind held more than
// DriftWindowCeiling changes (or a read stopped making progress) and the
// counts cover what was read, so they are lower bounds. Since is the preset
// the window was read for.
//
// Total is the changes that match the filters and no mute hides; Hidden is
// the changes that match the filters and a mute hides. They never overlap.
// ShowHidden lists the hidden ones too (each with HiddenBy), and ByKind, the
// facets, GroupsTotal and EventsTotal then count them as well; Total and
// Hidden do not change. ByKind and the facets count with every filter applied
// but their own, so each value's count is what choosing it would list.
// MuteHits splits Hidden by rule: it uses the same filters, so it sums to
// Hidden. UnknownAccount counts, for an account-limited caller, the changes
// whose account is not known (no ClickHouse row), which it is not shown but
// is told of.
type DriftView struct {
	Since          time.Duration
	UnknownAccount int
	Complete       bool
	Scanned        int
	Total          int
	Hidden         int
	ByKind         []DriftFacet
	Providers      []DriftFacet
	Accounts       []DriftFacet
	Regions        []DriftFacet
	AssetTypes     []DriftFacet
	Groups         []DriftGroup
	GroupsTotal    int
	Events         []DriftViewEvent
	EventsTotal    int
	MuteHits       []DriftMuteHit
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
	// An asset whose findings were not read may have some: it stays in,
	// shown as unknown, never dropped as "none".
	case f.hasFindings && e.FindingsKnown && e.FindingsCount == 0:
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
	// An account-limited caller sees only the rules that can touch its
	// accounts.
	active := make([]DriftMute, 0, len(mutes))
	for _, m := range mutes {
		if m.Active(now) && (q.InScope == nil || m.AccountID == "" || q.InScope(m.AccountID)) {
			active = append(active, m)
		}
	}
	f := newDriftFilter(q)
	var facetCounts [dimCount]map[string]int
	for d := range facetCounts {
		facetCounts[d] = map[string]int{}
	}
	hits := map[string]int{}
	var listed []DriftEvent
	var listedHidden []bool
	var hiddenBy []string
	view := DriftView{Since: w.Since, Complete: w.Complete}
	for _, e := range w.Events {
		if q.InScope != nil && e.AccountID == "" {
			view.UnknownAccount++
			continue
		}
		if q.InScope != nil && !q.InScope(e.AccountID) {
			continue
		}
		view.Scanned++
		dims, other := f.failing(e)
		if other {
			continue
		}
		mute := ""
		for _, m := range active {
			if m.Matches(e) {
				mute = m.ID
				break
			}
		}
		if dims == 0 {
			if mute != "" {
				view.Hidden++
				hits[mute]++
			} else {
				view.Total++
			}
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
			listed = append(listed, e)
			listedHidden = append(listedHidden, mute != "")
			hiddenBy = append(hiddenBy, mute)
		}
	}
	view.ByKind = driftFacetList(facetCounts[dimKind])
	view.Providers = driftFacetList(facetCounts[dimProvider])
	view.Accounts = driftFacetList(facetCounts[dimAccount])
	view.Regions = driftFacetList(facetCounts[dimRegion])
	view.AssetTypes = driftFacetList(facetCounts[dimType])
	for _, m := range active {
		// An account-limited caller is told only of the rules that hide
		// something of its own.
		if q.InScope != nil && hits[m.ID] == 0 {
			continue
		}
		view.MuteHits = append(view.MuteHits, DriftMuteHit{ID: m.ID, Hidden: hits[m.ID]})
	}

	offset, limit := pageBounds(q.Offset, q.Limit)
	if q.Flat && q.Group == "" {
		events := make([]DriftViewEvent, 0, len(listed))
		for i, e := range listed {
			events = append(events, DriftViewEvent{DriftEvent: e, HiddenBy: hiddenBy[i]})
		}
		view.EventsTotal = len(events)
		view.Events = pageSlice(events, offset, limit)
		return view
	}
	groups, members := groupDrift(listed, listedHidden)
	if q.Group != "" {
		// A group's members are the events its row counted, computed the
		// same way over the same listed changes.
		idx := members[q.Group]
		events := make([]DriftViewEvent, 0, len(idx))
		for _, i := range idx {
			events = append(events, DriftViewEvent{DriftEvent: listed[i], HiddenBy: hiddenBy[i]})
		}
		view.EventsTotal = len(events)
		view.Events = pageSlice(events, offset, limit)
		return view
	}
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
