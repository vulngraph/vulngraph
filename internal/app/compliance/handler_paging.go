package compliance

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/vulngraph/vulngraph/pkg/errs"
)

// MaxRequirementsPage bounds limit on a paged framework read.
const MaxRequirementsPage = 500

// Requirement orders: the framework's own, or failing first (then unknown,
// passing, manual; the framework's order within each).
const (
	OrderFramework    = ""
	OrderFailingFirst = "failing_first"
)

// ErrInvalidPage: a limit, cursor or order a paged framework read cannot use.
var ErrInvalidPage = errors.New("compliance: invalid page")

// FrameworkPageResponse is one framework with one page of its requirements.
// The counts (total, passing, ...) are always the whole framework's;
// next_cursor, present while requirements remain, reads the next page.
type FrameworkPageResponse struct {
	FrameworkResponse
	NextCursor string `json:"next_cursor,omitempty"`
}

var requirementRank = map[string]int{RequirementFailing: 0, RequirementUnknown: 1, RequirementPassing: 2, RequirementManual: 3}

// PageRequirements keeps the requirements after cursor (one this function
// issued for this framework and order, "" for the start), at most limit of
// them (0 for every remaining one), in order. A cursor is bound to its
// framework and order, so it can never silently skip into another listing.
//
// The framework's own order never changes between reads, so its cursor is an
// offset ("<framework>:<offset>", the form MCP has always issued). Failing
// first is re-sorted on every read from live state, so its cursor is the last
// requirement served, by state rank and ID ("<framework>@failing_first:<rank>:<id>"):
// the next page starts after that position in (rank, framework order), so a
// requirement whose state did not change is never skipped or served twice.
func PageRequirements(resp FrameworkResponse, order, cursor string, limit int) (FrameworkPageResponse, error) {
	if order != OrderFramework && order != OrderFailingFirst {
		return FrameworkPageResponse{}, fmt.Errorf("%w: order must be failing_first or absent", ErrInvalidPage)
	}
	if limit < 0 || limit > MaxRequirementsPage {
		return FrameworkPageResponse{}, fmt.Errorf("%w: limit must be 1-%d", ErrInvalidPage, MaxRequirementsPage)
	}
	if order == OrderFailingFirst {
		return pageFailingFirst(resp, cursor, limit)
	}
	reqs := resp.Requirements
	key := cursorKey(resp.ID, order)
	start := 0
	if cursor != "" {
		n, ok := requirementsOffset(cursor, key)
		if !ok || n > len(reqs) {
			return FrameworkPageResponse{}, fmt.Errorf("%w: invalid cursor (pass the next_cursor of a page of this framework and order)", ErrInvalidPage)
		}
		start = n
	}
	end := len(reqs)
	if limit > 0 && start+limit < end {
		end = start + limit
	}
	page := FrameworkPageResponse{FrameworkResponse: resp}
	page.Requirements = reqs[start:end]
	if end < len(reqs) {
		page.NextCursor = key + ":" + strconv.Itoa(end)
	}
	return page, nil
}

// pageFailingFirst pages failing first with a keyset cursor (PageRequirements).
func pageFailingFirst(resp FrameworkResponse, cursor string, limit int) (FrameworkPageResponse, error) {
	pos := make(map[string]int, len(resp.Requirements))
	for i, r := range resp.Requirements {
		pos[r.ID] = i
	}
	reqs := slices.Clone(resp.Requirements)
	slices.SortStableFunc(reqs, func(a, b RequirementResponse) int { return requirementRank[a.State] - requirementRank[b.State] })
	key := cursorKey(resp.ID, OrderFailingFirst)
	start := 0
	if cursor != "" {
		rank, id, ok := failingFirstCursor(cursor, key)
		at, known := pos[id]
		if !ok || !known {
			return FrameworkPageResponse{}, fmt.Errorf("%w: invalid cursor (pass the next_cursor of a page of this framework and order)", ErrInvalidPage)
		}
		start = sort.Search(len(reqs), func(i int) bool {
			r := requirementRank[reqs[i].State]
			return r > rank || r == rank && pos[reqs[i].ID] > at
		})
	}
	end := len(reqs)
	if limit > 0 && start+limit < end {
		end = start + limit
	}
	page := FrameworkPageResponse{FrameworkResponse: resp}
	page.Requirements = reqs[start:end]
	if end < len(reqs) {
		last := reqs[end-1]
		page.NextCursor = key + ":" + strconv.Itoa(requirementRank[last.State]) + ":" + last.ID
	}
	return page, nil
}

// failingFirstCursor reads "<key>:<rank>:<id>"; false for any other cursor.
// The ID is everything after the rank, so an ID holding ':' still parses.
func failingFirstCursor(cursor, key string) (int, string, bool) {
	rest, ok := strings.CutPrefix(cursor, key+":")
	if !ok {
		return 0, "", false
	}
	rankText, id, ok := strings.Cut(rest, ":")
	rank, err := strconv.Atoi(rankText)
	if !ok || err != nil || rank < 0 || id == "" {
		return 0, "", false
	}
	return rank, id, true
}

// cursorKey is the framework ID, plus the order when it is not the
// framework's own (an MCP cursor, "<framework>:<offset>", is unchanged).
func cursorKey(framework, order string) string {
	if order == OrderFramework {
		return framework
	}
	return framework + "@" + order
}

// requirementsOffset reads a cursor issued for key; false for any other.
func requirementsOffset(cursor, key string) (int, bool) {
	i := strings.LastIndexByte(cursor, ':')
	if i < 0 || cursor[:i] != key {
		return 0, false
	}
	n, err := strconv.Atoi(cursor[i+1:])
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

// pageParams reads GET /api/compliance/frameworks/{id}'s paging: limit
// (absent: every requirement), cursor and order.
func pageParams(r *http.Request) (order, cursor string, limit int, err error) {
	q := r.URL.Query()
	if v := q.Get("limit"); v != "" {
		limit, err = strconv.Atoi(v)
		if err != nil || limit < 1 {
			return "", "", 0, fmt.Errorf("%w: limit must be 1-%d", ErrInvalidPage, MaxRequirementsPage)
		}
	}
	return q.Get("order"), q.Get("cursor"), limit, nil
}

func writePageError(w http.ResponseWriter, err error) bool {
	if !errors.Is(err, ErrInvalidPage) {
		return false
	}
	errs.WriteHTTPError(w, errs.InvalidInput(strings.TrimPrefix(err.Error(), ErrInvalidPage.Error()+": ")))
	return true
}
