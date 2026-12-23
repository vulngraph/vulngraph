package mcp

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Regression: the flags lengthen the notice, so the all-empty state is checked
// with them; when that is over the cap the result is the notice alone.
func TestCapResult_FlagsAreCountedInTheEmptyState(t *testing.T) {
	in, err := json.Marshal(map[string]any{
		"filler":   strings.Repeat("f", maxResultBytes-293),
		"findings": []string{strings.Repeat("x", maxResultBytes+10)},
	})
	require.NoError(t, err)
	text, _ := capResult(in, shapeWith("", "source"))
	require.LessOrEqual(t, len(text), maxResultBytes)
	require.True(t, json.Valid([]byte(text)))
	require.Contains(t, text, "even with every list emptied")
	requireFillProperties(t, in, shapeWith("", "source"))
}

// Regression: the empty state is over the cap, but keeping a's one entry
// completes a, drops its part of the notice and fits, so the result keeps it
// rather than falling back to the notice alone.
func TestCapResult_AStateWithDataCanFitWhenEmptyDoesNot(t *testing.T) {
	in, err := json.Marshal(map[string]any{
		"a":      []int{1},
		"b":      []string{strings.Repeat("x", maxResultBytes+10)},
		"filler": strings.Repeat("f", maxResultBytes-418),
	})
	require.NoError(t, err)
	s := shapeWith("", "source")
	fields, ok := decodeFields(in)
	require.True(t, ok)
	empty := newFill(fields, truncation{ResultBytes: len(in), MaxBytes: maxResultBytes}, s)
	empty.flagEntriesOverCap()
	require.Greater(t, empty.size(), maxResultBytes, "the empty state is over the cap")

	f := requireFillProperties(t, in, s)
	require.NotNil(t, f, "a state holding data fits, so the result is not the notice alone")
	text, _ := capResult(in, s)
	var out map[string]any
	require.NoError(t, json.Unmarshal([]byte(text), &out))
	require.Equal(t, []any{float64(1)}, out["a"])
	require.Contains(t, out, "filler")
}

// Regression: a list's flag does not depend on the order lists are probed in,
// and every list ends empty only when each holds an entry over the cap.
func TestCapResult_FlagsDoNotDependOnOrder(t *testing.T) {
	for name, obj := range map[string]map[string]any{
		"over-cap list last":  {"a": []string{strings.Repeat("a", maxResultBytes-281)}, "filler": "", "z": []string{strings.Repeat("z", maxResultBytes+5)}},
		"over-cap list first": {"a": []string{strings.Repeat("a", maxResultBytes+5)}, "filler": "", "z": []string{strings.Repeat("z", maxResultBytes-281)}},
	} {
		t.Run(name, func(t *testing.T) {
			in, err := json.Marshal(obj)
			require.NoError(t, err)
			f := requireFillProperties(t, in, shapeWith("", "source"))
			require.NotNil(t, f)
			st := f.state()
			for _, c := range st.Lists {
				if c.Kept == 0 {
					require.True(t, c.EntryOverCap, "%s is empty, so it is flagged", c.Field)
					require.NotContains(t, readRest(c, st, shapeWith("", "source")), "left no room")
				}
			}
		})
	}
}

// A next_cursor whose value is an array is a member like any other, never a
// list to refill, and is counted once.
func TestCapResult_ArrayCursorIsNotRefilled(t *testing.T) {
	in, err := json.Marshal(map[string]any{
		"items":       strs(5000, 30, "i"),
		"next_cursor": []string{"2026-12-01T00:00:00Z", "f-123"},
	})
	require.NoError(t, err)
	f := requireFillProperties(t, in, shapeWith("items", "cursor", "limit"))
	require.NotNil(t, f)
	for _, i := range f.lists {
		require.NotEqual(t, "next_cursor", f.fields[i].key)
	}
}

// Many lists of small entries refill quickly too.
func TestCapResult_ManyListsAreFast(t *testing.T) {
	obj := map[string]any{}
	for l := range 20 {
		list := make([]int, 20_000)
		for i := range list {
			list[i] = i
		}
		obj[fmt.Sprintf("list_%02d", l)] = list
	}
	in, err := json.Marshal(obj)
	require.NoError(t, err)
	start := time.Now()
	text, _ := capResult(in, shapeWith("", "source"))
	took := time.Since(start)
	t.Logf("20 lists x 20k small entries: %v for %d input bytes", took, len(in))
	require.LessOrEqual(t, len(text), maxResultBytes)
	require.Less(t, took, 2*time.Second)
}
