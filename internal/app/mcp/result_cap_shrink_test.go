package mcp

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func strs(n, size int, prefix string) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = long(fmt.Sprintf("%s%05d-", prefix, i), size)
	}
	return out
}

func capped(t *testing.T, v any, s resultShape) (map[string]any, truncation) {
	t.Helper()
	in, err := json.Marshal(v)
	require.NoError(t, err)
	text, _ := capResult(in, s)
	require.LessOrEqual(t, len(text), maxResultBytes)
	var out map[string]any
	require.NoError(t, json.Unmarshal([]byte(text), &out))
	var tr struct {
		T truncation `json:"response_truncated"`
	}
	require.NoError(t, json.Unmarshal([]byte(text), &tr))
	return out, tr.T
}

// Three lists over the cap are shortened together, each to about the same
// share, so none is wiped while another stays whole, and none is reported as
// holding an entry too large to list.
func TestCapResult_ShortensListsInProportion(t *testing.T) {
	out, tr := capped(t, map[string]any{"a": strs(2000, 30, "a"), "b": strs(1700, 30, "b"), "c": strs(1700, 30, "c")}, shapeWith(""))
	require.Len(t, tr.Lists, 3)
	shares := map[string]float64{}
	for _, c := range tr.Lists {
		require.Positive(t, c.Kept, "%s is not wiped", c.Field)
		require.False(t, c.EntryOverCap, c.Field)
		require.Len(t, out[c.Field], c.Kept)
		shares[c.Field] = float64(c.Kept) / float64(c.Total)
	}
	require.InDelta(t, shares["a"], shares["b"], 0.01)
	require.InDelta(t, shares["a"], shares["c"], 0.01)
	require.NotContains(t, tr.HowToPage, "one entry alone")
}

// Only a list whose single entry is over the cap is said to be one; it is
// emptied without taking the other lists with it.
func TestCapResult_EntryOverCapOnlyWhenOneEntryIs(t *testing.T) {
	out, tr := capped(t, map[string]any{
		"findings": []any{map[string]any{"id": "f1", "body": strings.Repeat("x", 2*maxResultBytes)}},
		"assets":   strs(5000, 30, "a"),
	}, shapeWith("", "check_id"))
	byField := map[string]listCut{}
	for _, c := range tr.Lists {
		byField[c.Field] = c
	}
	require.True(t, byField["findings"].EntryOverCap)
	require.Zero(t, byField["findings"].Kept)
	require.False(t, byField["assets"].EntryOverCap)
	require.Positive(t, byField["assets"].Kept, "the other list keeps what fits")
	require.Len(t, out["assets"], byField["assets"].Kept)
	require.Contains(t, tr.HowToPage, "findings keeps 0 of 1 entries: one entry alone is over the cap, so read entries one at a time with get_finding_context")
	require.NotContains(t, tr.HowToPage, "assets keeps "+strconv.Itoa(byField["assets"].Kept)+" of 5000 entries: one entry alone")
}

var limitAdvice = regexp.MustCompile(`limit=(\d+)`)

// list_note_suggestions' limit counts accounts while the list holds
// suggestions, several per account: the advised limit is in accounts and always
// smaller than the accounts returned, so following it shrinks the request.
func TestCapResult_SuggestionsAdviceShrinksTheRequest(t *testing.T) {
	h := newHandler().WithNoteReads(newFakeNotes())
	tl := h.tools["list_note_suggestions"]
	for _, tc := range []struct{ accounts, perAccount, size int }{
		{20, 2, 3000}, {50, 2, 1500}, {2, 2, 30000}, {5, 1, 25000}, {40, 2, 1400},
	} {
		t.Run(fmt.Sprintf("%dx%d", tc.accounts, tc.perAccount), func(t *testing.T) {
			var items []any
			for a := range tc.accounts {
				for range tc.perAccount {
					items = append(items, map[string]any{"account": fmt.Sprintf("%012d", a), "relation": "deploys_from", "value": strings.Repeat("v", tc.size)})
				}
			}
			_, tr := capped(t, map[string]any{"suggestions": items, "next_cursor": "c", "unread_accounts": []string{}},
				shapeOf(tl, map[string]any{"limit": float64(tc.accounts)}))
			m := limitAdvice.FindStringSubmatch(tr.HowToPage)
			require.NotNil(t, m, tr.HowToPage)
			n, _ := strconv.Atoi(m[1])
			require.GreaterOrEqual(t, n, 1)
			require.Less(t, n, tc.accounts, "the advised limit shrinks the request: %s", tr.HowToPage)
			require.Contains(t, tr.HowToPage, "same cursor")
		})
	}
}

// Only list_notes with claims=all pages: the subject and relation forms refuse
// limit and cursor, so their advice names the narrowing that works instead.
func TestCapResult_ListNotesAdviceFollowsTheForm(t *testing.T) {
	h := newHandler().WithNoteReads(newFakeNotes())
	tl := h.tools["list_notes"]
	notes := make([]any, 3000)
	for i := range notes {
		notes[i] = map[string]any{"id": fmt.Sprintf("n%04d", i), "body": strings.Repeat("b", 200)}
	}
	result := map[string]any{"notes": notes, "count": len(notes)}
	for name, tc := range map[string]struct {
		args    map[string]any
		want    []string
		wantNot []string
	}{
		"claims=all pages": {
			args: map[string]any{"claims": "all"}, want: []string{"limit=", "next_cursor"},
		},
		"relation form": {
			args: map[string]any{"relation": "note"}, want: []string{"this form does not page", "subject_kind and subject_id", "claims=all"},
			wantNot: []string{"limit=", "same cursor"},
		},
		"subject form": {
			args: map[string]any{"subject_kind": "asset", "subject_id": "a1"}, want: []string{"this form does not page"},
			wantNot: []string{"limit=", "same cursor"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := result
			if tc.args["claims"] == "all" {
				r = map[string]any{"notes": notes, "count": len(notes), "next_cursor": "c"}
			}
			_, tr := capped(t, r, shapeOf(tl, tc.args))
			for _, w := range tc.want {
				require.Contains(t, tr.HowToPage, w)
			}
			for _, w := range tc.wantNot {
				require.NotContains(t, tr.HowToPage, w)
			}
		})
	}
}
