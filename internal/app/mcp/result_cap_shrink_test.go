package mcp

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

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
	text, notice := capResult(in, s)
	require.LessOrEqual(t, len(text), maxResultBytes)
	require.True(t, json.Valid([]byte(text)))
	var out map[string]any
	require.NoError(t, json.Unmarshal([]byte(text), &out))
	var tr struct {
		T truncation `json:"response_truncated"`
	}
	require.NoError(t, json.Unmarshal([]byte(text), &tr))
	require.Contains(t, notice, tr.T.HowToPage)
	return out, tr.T
}

// Three lists over the cap are refilled round-robin: each keeps about the
// same number of entries, none is wiped, and none is said to hold an entry too
// large to list.
func TestCapResult_RoundRobinKeepsListsLevel(t *testing.T) {
	out, tr := capped(t, map[string]any{"a": strs(2000, 30, "a"), "b": strs(1700, 30, "b"), "c": strs(1700, 30, "c")}, shapeWith(""))
	require.Len(t, tr.Lists, 3)
	lo, hi := tr.Lists[0].Kept, tr.Lists[0].Kept
	for _, c := range tr.Lists {
		require.Positive(t, c.Kept, "%s is not wiped", c.Field)
		require.False(t, c.EntryOverCap, c.Field)
		require.Len(t, out[c.Field], c.Kept)
		lo, hi = min(lo, c.Kept), max(hi, c.Kept)
	}
	require.LessOrEqual(t, hi-lo, 1, "fair to within one entry")
	require.NotContains(t, tr.HowToPage, "one entry alone")
}

// Only a list whose first entry alone does not fit is said to hold one; it is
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
	require.Equal(t, 1, strings.Count(tr.HowToPage, "one entry alone"))
}

// When the bulk that leaves no room is not in a list, the advice names that
// field, blames no entry, and does not claim there is no list.
func TestCapResult_NonListBulkIsNamed(t *testing.T) {
	_, tr := capped(t, map[string]any{"description": strings.Repeat("d", 2*maxResultBytes), "items": strs(3, 30, "i")}, shapeWith("", "source"))
	require.Empty(t, tr.Lists)
	require.Contains(t, tr.HowToPage, "even with every list emptied")
	require.Contains(t, tr.HowToPage, "field description")
	require.NotContains(t, tr.HowToPage, "one entry alone")
	require.NotContains(t, tr.HowToPage, "no list")

	_, tr = capped(t, map[string]any{"data": strings.Repeat("d", 2*maxResultBytes), "count": 1}, shapeWith("", "source"))
	require.Contains(t, tr.HowToPage, "has no list to shorten")
	require.Contains(t, tr.HowToPage, "field data")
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

// list_notes advice follows the call's own arguments: it names only arguments
// the form accepts and the call has not passed, suggests claims=all only where
// it would reach the rows (never beside relation, never for plain notes or a
// finding), and says plainly when the form cannot reach the rest.
func TestCapResult_ListNotesAdviceFollowsTheCall(t *testing.T) {
	h := newHandler().WithNoteReads(newFakeNotes())
	tl := h.tools["list_notes"]
	notes := make([]any, 3000)
	for i := range notes {
		notes[i] = map[string]any{"id": fmt.Sprintf("n%04d", i), "body": strings.Repeat("b", 200)}
	}
	for name, tc := range map[string]struct {
		args    map[string]any
		want    []string
		wantNot []string
	}{
		"claims=all across subjects": {
			args: map[string]any{"claims": "all"}, want: []string{"same cursor and limit="},
			wantNot: []string{"relation"},
		},
		"claims=all on one subject": {
			args: map[string]any{"claims": "all", "subject_kind": "asset", "subject_id": "a1"}, want: []string{"same cursor and limit="},
			wantNot: []string{"relation", "narrow the call with"},
		},
		"a claim relation across subjects": {
			args:    map[string]any{"relation": "runbook"},
			want:    []string{"add subject_kind and subject_id", "drop relation and call with claims=all"},
			wantNot: []string{"limit=", "same cursor", "keeping the subject"},
		},
		"a claim relation with only subject_kind": {
			args:    map[string]any{"relation": "runbook", "subject_kind": "asset"},
			want:    []string{"add subject_id ", "drop relation and call with claims=all, keeping the subject arguments"},
			wantNot: []string{"add subject_kind", "limit="},
		},
		"a claim relation on one subject": {
			args:    map[string]any{"relation": "runbook", "subject_kind": "asset", "subject_id": "a1"},
			want:    []string{"drop relation and call with claims=all, keeping the subject arguments"},
			wantNot: []string{"add subject", "limit="},
		},
		"plain notes as a relation": {
			args: map[string]any{"relation": "note"}, want: []string{"add subject_kind and subject_id"},
			wantNot: []string{"claims=all", "limit="},
		},
		"plain notes of one subject by relation": {
			args: map[string]any{"relation": "note", "subject_kind": "finding", "subject_id": "f1"},
			want: []string{"cannot return the rest", "GET /api/notes"}, wantNot: []string{"claims=all", "add subject", "limit="},
		},
		"a claim relation on a finding": {
			args: map[string]any{"relation": "runbook", "subject_kind": "finding", "subject_id": "f1"},
			want: []string{"cannot return the rest"}, wantNot: []string{"claims=all", "limit="},
		},
		"one subject's notes": {
			args:    map[string]any{"subject_kind": "asset", "subject_id": "a1"},
			want:    []string{"this subject's notes are more than one response carries", "cannot return the rest", "GET /api/notes"},
			wantNot: []string{"claims=all", "add subject", "limit=", "same cursor"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := map[string]any{"notes": notes, "count": len(notes)}
			if tc.args["claims"] == "all" {
				r["next_cursor"] = "c"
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

// Narrowing advice names only filters that narrow and that the call has not
// set; a false boolean or a zero is not set.
func TestResultShape_Filters(t *testing.T) {
	tl := tool{InputSchema: objSchema(map[string]any{
		"source": strProp(""), "owner": strProp(""), "sort": strProp(""), "include_resolved": boolProp(""),
		"must_fix": boolProp(""), "min_score": intProp(""), "limit": intProp(""), "cursor": strProp(""),
	})}
	for name, tc := range map[string]struct {
		args map[string]any
		want []string
	}{
		"nothing passed":                 {nil, []string{"min_score", "must_fix", "owner", "source"}},
		"a passed filter is not offered": {map[string]any{"source": "cspm"}, []string{"min_score", "must_fix", "owner"}},
		"false and zero are not set":     {map[string]any{"must_fix": false, "min_score": float64(0), "owner": ""}, []string{"min_score", "must_fix", "owner", "source"}},
		"true and nonzero are set":       {map[string]any{"must_fix": true, "min_score": float64(50)}, []string{"owner", "source"}},
	} {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, tc.want, shapeOf(tl, tc.args).filters())
		})
	}
}

// fillOf runs the fill on a payload and returns it with its encoding.
func fillOf(t *testing.T, payload []byte, s resultShape) (*fill, []byte, bool) {
	t.Helper()
	fields, ok := decodeFields(payload)
	require.True(t, ok)
	f := newFill(fields, truncation{ResultBytes: len(payload), MaxBytes: maxResultBytes}, s)
	if !f.run() {
		return f, nil, false
	}
	return f, f.encode(), true
}

// requireFillProperties checks one over-cap payload: the result is valid JSON
// within the cap and the same every time, the fill's counted size is the
// encoded size (in the final state and with any cut list one entry longer),
// no cut list could take its next entry, and every list is empty only when
// each one holds an entry over the cap.
func requireFillProperties(t *testing.T, in []byte, s resultShape) *fill {
	t.Helper()
	text, _ := capResult(in, s)
	again, _ := capResult(in, s)
	require.Equal(t, text, again, "deterministic")
	require.LessOrEqual(t, len(text), maxResultBytes)
	require.True(t, json.Valid([]byte(text)))

	f, out, ok := fillOf(t, in, s)
	if !ok {
		require.Contains(t, text, "even with every list emptied")
		// Notice-only only when no state holding an entry fits: from empty, the
		// fill accepts any single entry whose state fits.
		for _, i := range f.lists {
			probe := make([]int, len(f.fields))
			probe[i] = 1
			require.Greater(t, f.sizeOf(probe, f.overCap), maxResultBytes, "a state keeping %s's first entry fits", f.fields[i].key)
		}
		return nil
	}
	require.Equal(t, text, string(out))
	require.Equal(t, len(out), f.size(), "the counted size is the encoded size")
	anyKept, allOverCap := false, true
	for _, i := range f.lists {
		anyKept = anyKept || f.kept[i] > 0
		allOverCap = allOverCap && f.overCap[i]
		if f.kept[i] == len(f.fields[i].full) {
			continue
		}
		f.kept[i]++
		grown := f.encode()
		require.Equal(t, len(grown), f.size(), "the counted size is the encoded size")
		require.Greater(t, len(grown), maxResultBytes, "%s stopped at %d/%d while its next entry fits",
			f.fields[i].key, f.kept[i]-1, len(f.fields[i].full))
		f.kept[i]--
	}
	require.True(t, anyKept || allOverCap, "never every list empty while an entry fits")
	return f
}

// Over random list shapes, many entries per list.
func TestCapResult_RandomShapes(t *testing.T) {
	for seed := range uint64(150) {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			rng := rand.New(rand.NewPCG(seed, 7))
			uniform := seed%3 == 0
			note := rng.IntN(maxResultBytes / 2)
			if seed%4 == 1 {
				note = maxResultBytes - rng.IntN(4000) // bulk that leaves the lists almost no room
			}
			obj := map[string]any{"count": seed, "note": strings.Repeat("n", note)}
			size := 1 + rng.IntN(3000)
			for l := range 1 + rng.IntN(5) {
				list := make([]string, rng.IntN(800))
				for i := range list {
					if !uniform {
						size = 1 + rng.IntN(4000)
						if rng.IntN(200) == 0 {
							size = maxResultBytes + rng.IntN(1000) // an entry that can never fit
						}
					}
					list[i] = strings.Repeat(string(rune('a'+l)), size)
				}
				obj[fmt.Sprintf("list_%d", l)] = list
			}
			in, err := json.Marshal(obj)
			require.NoError(t, err)
			if len(in) <= maxResultBytes {
				t.Skip("under the cap")
			}
			f := requireFillProperties(t, in, shapeWith("", "source"))
			if f == nil || !uniform {
				return
			}
			// Fewest first: equally sized lists that were cut stay within one entry.
			var cut []int
			for _, i := range f.lists {
				if f.kept[i] < len(f.fields[i].full) {
					cut = append(cut, i)
				}
			}
			for _, i := range cut {
				for _, j := range cut {
					require.LessOrEqual(t, f.kept[j]-f.kept[i], 1, "equally sized lists stay level")
				}
			}
		})
	}
}

// Over random near-cap shapes: a few lists of a few entries beside a filler
// that leaves only a few kilobytes, where a list completing shrinks the
// notice enough for a stopped list to take its next entry.
func TestCapResult_RandomNearCapShapes(t *testing.T) {
	for seed := range uint64(1200) {
		rng := rand.New(rand.NewPCG(seed, 11))
		obj := map[string]any{"filler": strings.Repeat("f", maxResultBytes-2048-rng.IntN(3072))}
		for l := range 2 + rng.IntN(3) {
			list := make([]string, 1+rng.IntN(4))
			for i := range list {
				list[i] = strings.Repeat(string(rune('a'+l)), 1+rng.IntN(1500))
			}
			obj[fmt.Sprintf("l%d", l)] = list
		}
		if seed%3 == 0 {
			// A one-entry list beside an entry that can never fit and bulk right
			// at the cap: the empty state can be over while keeping the small
			// list (which then drops its part of the notice) is not.
			obj["a"] = []int{1}
			obj["b"] = []string{strings.Repeat("x", maxResultBytes+10)}
			obj["filler"] = strings.Repeat("f", maxResultBytes-300-rng.IntN(300))
		}
		in, err := json.Marshal(obj)
		require.NoError(t, err)
		if len(in) <= maxResultBytes {
			continue
		}
		requireFillProperties(t, in, shapeWith("", "source"))
	}
}

// Regression: one list's first entry nearly fills the cap. It still fits, so
// the list keeps both its entries and the other list takes what is left.
func TestCapResult_ANearCapEntryStillFits(t *testing.T) {
	in, err := json.Marshal(map[string]any{
		"a": []string{strings.Repeat("x", maxResultBytes-800), "y"},
		"b": strs(5000, 30, "b"),
	})
	require.NoError(t, err)
	f := requireFillProperties(t, in, shapeWith("", "source"))
	require.NotNil(t, f)
	byKey := map[string]int{}
	for _, i := range f.lists {
		byKey[f.fields[i].key] = f.kept[i]
	}
	require.Equal(t, 2, byKey["a"], "a's entries fit, so a keeps both")
	require.Positive(t, byKey["b"])
}

// Regression: a stopped list is retried once another list completes and its
// part of the notice drops out.
func TestCapResult_StoppedListIsRetriedWhenAnotherCompletes(t *testing.T) {
	// Find a state where l1 completes and frees exactly enough for l0's next entry.
	for pad := range 3000 {
		in, err := json.Marshal(map[string]any{
			"filler": strings.Repeat("f", maxResultBytes-pad),
			"l0":     []string{strings.Repeat("a", 600), strings.Repeat("a", 600)},
			"l1":     []string{"b", "b"},
		})
		require.NoError(t, err)
		if len(in) > maxResultBytes {
			requireFillProperties(t, in, shapeWith("", "source"))
		}
	}
}

// The fill stays fast on large lists: each step costs one notice, not one
// result, and each suggestion's account is read once.
func TestCapResult_LargeListsAreFast(t *testing.T) {
	ints := make([]int, 300_000)
	for i := range ints {
		ints[i] = i
	}
	intsJSON, err := json.Marshal(map[string]any{"items": ints})
	require.NoError(t, err)

	suggestions := make([]any, 20_000)
	for i := range suggestions {
		suggestions[i] = map[string]any{"account": fmt.Sprintf("%012d", i/2), "relation": "deploys_from", "value": map[string]string{"repo": "org/infra"}, "coverage": "9 of 10 resources"}
	}
	suggJSON, err := json.Marshal(map[string]any{"suggestions": suggestions, "next_cursor": "c", "unread_accounts": []string{}})
	require.NoError(t, err)
	tl := newHandler().WithNoteReads(newFakeNotes()).tools["list_note_suggestions"]

	for name, tc := range map[string]struct {
		in    []byte
		shape resultShape
	}{
		"300k small ints": {intsJSON, shapeWith("", "limit")},
		"20k suggestions": {suggJSON, shapeOf(tl, map[string]any{"limit": float64(50)})},
	} {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			text, _ := capResult(tc.in, tc.shape)
			took := time.Since(start)
			t.Logf("%s: %v for %d input bytes", name, took, len(tc.in))
			require.LessOrEqual(t, len(text), maxResultBytes)
			require.Less(t, took, time.Second)
		})
	}
}

// A cut paged list carries its count down with it: list_findings' count and
// list_drift_events' returned said 100 beside 95 rows, and a client that
// trusted them stopped paging early.
func TestCapResult_PageCountFollowsTheKeptEntries(t *testing.T) {
	rows := strs(300, 1000, "f")
	s := shapeWith("findings", "cursor", "limit")
	s.count = "count"
	in, err := json.Marshal(map[string]any{"count": len(rows), "findings": rows, "next_cursor": "c1"})
	require.NoError(t, err)
	requireFillProperties(t, in, s)

	out, tr := capped(t, map[string]any{"count": len(rows), "findings": rows, "next_cursor": "c1"}, s)
	require.Len(t, tr.Lists, 1)
	require.Less(t, tr.Lists[0].Kept, len(rows))
	require.EqualValues(t, tr.Lists[0].Kept, out["count"], "count is the rows kept")
	require.Len(t, out["findings"], tr.Lists[0].Kept)

	// Without a count member nothing else is rewritten.
	out, _ = capped(t, map[string]any{"count": len(rows), "findings": rows}, shapeWith("findings", "cursor", "limit"))
	require.EqualValues(t, len(rows), out["count"])
}

// The paged tools whose result counts its page declare that member, so a cut
// rewrites it.
func TestPagedToolsDeclareTheirPageCount(t *testing.T) {
	h := everyToolHandler()
	for name, count := range map[string]string{"list_findings": "count", "list_drift_events": "returned"} {
		require.Equal(t, count, h.tools[name].pageCount, name)
	}
}
