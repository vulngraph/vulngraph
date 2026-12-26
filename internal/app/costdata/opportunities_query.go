package costdata

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// MaxSavingsPage is the largest page a savings read returns: the whole idle
// read, so one page can carry an export.
const MaxSavingsPage = asset.IdleCandidateLimit

// unknownGroupKey labels items with no value for the grouped dimension, so
// they are counted in a group of their own instead of dropped.
const unknownGroupKey = "unknown"

// Validate rejects a query the reads cannot answer.
func (q OpportunityQuery) Validate() error {
	switch q.Sort {
	case "", SortSavingDesc, SortSavingAsc:
	default:
		return fmt.Errorf("%w: sort must be %s or %s", ErrInvalidQuery, SortSavingDesc, SortSavingAsc)
	}
	switch q.GroupBy {
	case "", GroupByCategory, GroupByAccount, GroupByRegion, GroupByType, GroupByReason:
	default:
		return fmt.Errorf("%w: group_by must be one of %s, %s, %s, %s, %s", ErrInvalidQuery,
			GroupByCategory, GroupByAccount, GroupByRegion, GroupByType, GroupByReason)
	}
	if q.Offset < 0 {
		return fmt.Errorf("%w: cursor must not be negative", ErrInvalidQuery)
	}
	if q.Limit < 0 || q.Limit > MaxSavingsPage {
		return fmt.Errorf("%w: limit must be between 1 and %d", ErrInvalidQuery, MaxSavingsPage)
	}
	return nil
}

func (q OpportunityQuery) matches(o Opportunity) bool {
	return (q.Category == "" || o.Category == q.Category) &&
		(q.Reason == "" || o.Reason == q.Reason) &&
		(q.AccountID == "" || o.AccountID == q.AccountID) &&
		(q.Region == "" || o.Region == q.Region) &&
		(q.Type == "" || o.Type == q.Type) &&
		(q.DNSDangling == nil || (o.DNSKnown && (len(o.DNSRecords) > 0) == *q.DNSDangling))
}

func groupKey(o Opportunity, by string) string {
	var k string
	switch by {
	case GroupByCategory:
		k = o.Category
	case GroupByAccount:
		k = o.AccountID
	case GroupByRegion:
		k = o.Region
	case GroupByType:
		k = o.Type
	case GroupByReason:
		k = o.Reason
	}
	if k == "" {
		return unknownGroupKey
	}
	return k
}

// SelectOpportunities filters, sorts, groups and pages a report. The REST
// read and MCP get_cost_summary both call it, so they cannot disagree.
//
// A total over a filtered set is a floor whenever the report itself is
// incomplete (truncated, stale, unassessed or unread types): the missing
// resources may match the filter. So is a DNS filter over any item whose DNS
// link is unknown. An empty match is then "at least $0", never "nothing".
func SelectOpportunities(rep OpportunityReport, q OpportunityQuery) OpportunityView {
	incomplete := rep.Truncated || rep.Stale > 0 || rep.Unassessed > 0 || len(rep.Unread) > 0
	if q.DNSDangling != nil {
		for _, o := range rep.Items {
			incomplete = incomplete || !o.DNSKnown
		}
	}
	var matched []Opportunity
	priced, notPriced := 0, 0
	var sum float64
	for _, o := range rep.Items {
		if !q.matches(o) {
			continue
		}
		matched = append(matched, o)
		if o.Priced {
			priced++
			sum += o.MonthlyUSD
		} else {
			notPriced++
		}
	}

	desc := q.Sort != SortSavingAsc
	slices.SortStableFunc(matched, func(a, b Opportunity) int {
		if a.Priced != b.Priced {
			if a.Priced {
				return -1
			}
			return 1
		}
		byUSD := cmp.Compare(a.MonthlyUSD, b.MonthlyUSD)
		if desc {
			byUSD = -byUSD
		}
		return cmp.Or(byUSD, strings.Compare(a.AssetID, b.AssetID))
	})

	view := OpportunityView{
		Matched:        len(matched),
		MatchedUSD:     sum,
		MatchedKnown:   rep.MonthlyKnown && (priced > 0 || notPriced == 0),
		MatchedIsFloor: incomplete || notPriced > 0,
		Groups:         groupOpportunities(matched, q.GroupBy, incomplete),
		NextOffset:     -1,
	}
	start := min(q.Offset, len(matched))
	end := len(matched)
	if q.Limit > 0 {
		end = min(start+q.Limit, len(matched))
	}
	view.Items = matched[start:end]
	if end < len(matched) {
		view.NextOffset = end
	}
	return view
}

// groupOpportunities totals the matching items by one dimension, largest
// saving first. No dimension gives no groups.
func groupOpportunities(items []Opportunity, by string, incomplete bool) []OpportunityGroup {
	if by == "" {
		return nil
	}
	idx := map[string]int{}
	var out []OpportunityGroup
	for _, o := range items {
		k := groupKey(o, by)
		i, ok := idx[k]
		if !ok {
			i = len(out)
			idx[k] = i
			out = append(out, OpportunityGroup{Key: k})
		}
		g := &out[i]
		g.Count++
		if o.Priced {
			g.Priced++
			g.MonthlyUSD += o.MonthlyUSD
		} else {
			g.NotPriced++
		}
	}
	for i := range out {
		out[i].MonthlyIsFloor = incomplete || out[i].NotPriced > 0
	}
	slices.SortFunc(out, func(a, b OpportunityGroup) int {
		return cmp.Or(cmp.Compare(b.MonthlyUSD, a.MonthlyUSD), cmp.Compare(b.Count, a.Count), strings.Compare(a.Key, b.Key))
	})
	return out
}
