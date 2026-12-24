package compliance

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

func pagedFramework() FrameworkResponse {
	r := func(id, state string) RequirementResponse { return RequirementResponse{ID: id, State: state} }
	return FrameworkResponse{
		FrameworkSummaryResponse: FrameworkSummaryResponse{ID: "nist", Total: 6, Passing: 1, Failing: 2, Unknown: 2, Manual: 1},
		Requirements: []RequirementResponse{
			r("AC-1", RequirementManual), r("AC-2", RequirementFailing), r("AC-3", RequirementUnknown),
			r("AC-4", RequirementPassing), r("AC-5", RequirementFailing), r("AC-6", RequirementUnknown),
		},
	}
}

func ids(p FrameworkPageResponse) []string {
	var out []string
	for _, r := range p.Requirements {
		out = append(out, r.ID)
	}
	return out
}

// TestPageRequirements: failing first keeps the framework's order within each
// state; pages walk the whole list with no gap or repeat; a cursor is bound
// to its framework and order; the counts are always the whole framework's.
func TestPageRequirements(t *testing.T) {
	resp := pagedFramework()

	all, err := PageRequirements(resp, OrderFramework, "", 0)
	require.NoError(t, err)
	require.Equal(t, []string{"AC-1", "AC-2", "AC-3", "AC-4", "AC-5", "AC-6"}, ids(all))
	require.Empty(t, all.NextCursor)

	var walked []string
	cursor := ""
	for {
		p, err := PageRequirements(resp, OrderFailingFirst, cursor, 4)
		require.NoError(t, err)
		require.Equal(t, 2, p.Failing, "counts are the whole framework's on every page")
		walked = append(walked, ids(p)...)
		if p.NextCursor == "" {
			break
		}
		cursor = p.NextCursor
	}
	require.Equal(t, []string{"AC-2", "AC-5", "AC-3", "AC-6", "AC-4", "AC-1"}, walked)
	require.Equal(t, []string{"AC-1", "AC-2", "AC-3", "AC-4", "AC-5", "AC-6"}, ids(all), "the response's own order is not reordered in place")

	first, err := PageRequirements(resp, OrderFramework, "", 2)
	require.NoError(t, err)
	require.Equal(t, "nist:2", first.NextCursor, "the framework-order cursor keeps its MCP format")

	for name, tc := range map[string]struct {
		order, cursor string
		limit         int
	}{
		"a failing-first cursor in framework order": {OrderFramework, "nist@failing_first:2", 2},
		"a framework-order cursor in failing first": {OrderFailingFirst, "nist:2", 2},
		"another framework's cursor":                {OrderFramework, "pci:2", 2},
		"past the end":                              {OrderFramework, "nist:7", 2},
		"not a number":                              {OrderFramework, "nist:x", 2},
		"an unknown order":                          {"worst", "", 2},
		"limit over the max":                        {OrderFramework, "", MaxRequirementsPage + 1},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := PageRequirements(resp, tc.order, tc.cursor, tc.limit)
			require.ErrorIs(t, err, ErrInvalidPage)
		})
	}
}

// TestPageRequirements_FailingFirstSurvivesAStateChange: failing first is
// re-sorted from live state on every read. A requirement served on page one
// that changes state before page two must not shift the rest, so none whose
// state stayed the same is skipped (an offset cursor would skip AC-3 here).
func TestPageRequirements_FailingFirstSurvivesAStateChange(t *testing.T) {
	resp := pagedFramework()
	first, err := PageRequirements(resp, OrderFailingFirst, "", 2)
	require.NoError(t, err)
	require.Equal(t, []string{"AC-2", "AC-5"}, ids(first))
	require.Equal(t, "nist@failing_first:0:AC-5", first.NextCursor)

	changed := pagedFramework()
	changed.Requirements[1].State = RequirementPassing // AC-2 fixed between the reads
	next, err := PageRequirements(changed, OrderFailingFirst, first.NextCursor, 2)
	require.NoError(t, err)
	require.Equal(t, []string{"AC-3", "AC-6"}, ids(next))

	_, err = PageRequirements(resp, OrderFailingFirst, "nist@failing_first:0:AC-99", 2)
	require.ErrorIs(t, err, ErrInvalidPage, "a cursor naming no requirement of the framework")
	ided := pagedFramework()
	ided.Requirements[4].ID = "x:y"
	p, err := PageRequirements(ided, OrderFailingFirst, "", 1)
	require.NoError(t, err)
	p, err = PageRequirements(ided, OrderFailingFirst, p.NextCursor, 1)
	require.NoError(t, err)
	require.Equal(t, []string{"x:y"}, ids(p), "an ID holding ':' still pages")
}

func TestGetFramework_RejectsABadPageBeforeComputing(t *testing.T) {
	h := NewHandler(&Service{})
	for _, q := range []string{"limit=0", "limit=x", "limit=-3"} {
		rec := httptest.NewRecorder()
		h.GetFramework(rec, httptest.NewRequest(http.MethodGet, "/api/compliance/frameworks/nist?"+q, nil))
		require.Equal(t, http.StatusBadRequest, rec.Code, q)
	}
}
