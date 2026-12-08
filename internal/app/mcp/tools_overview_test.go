package mcp

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/overview"
)

type fakeOverview struct {
	ov  overview.Overview
	err error
}

func (f fakeOverview) Get(context.Context) (overview.Overview, error) { return f.ov, f.err }

func TestGetEstateOverview_ListedOnlyWhenWired(t *testing.T) {
	list := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	require.NotContains(t, toolNames(rpc(t, newHandler(), list)), "get_estate_overview")

	h := newHandler().WithEstateOverview(fakeOverview{})
	require.Contains(t, toolNames(rpc(t, h, list)), "get_estate_overview")
}

func TestGetEstateOverview_ReturnsKnownFlagsAndNoNumbersForUnknownSections(t *testing.T) {
	now := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	ov := overview.Overview{
		GeneratedAt:  now,
		Findings:     overview.FindingsSection{Known: true, Open: 7, BySeverity: map[string]int{"high": 7}},
		Suppressions: overview.SuppressionsSection{Known: true, Active: 2},
	}
	h := newHandler().WithEstateOverview(fakeOverview{ov: ov})
	out := fencedBody(t, rpc(t, h, toolCall(t, "get_estate_overview", nil)))

	require.Equal(t, now.Format(time.RFC3339), out["generated_at"])
	findings := out["findings"].(map[string]any)
	require.Equal(t, true, findings["known"])
	require.EqualValues(t, 7, findings["open"])
	for _, name := range []string{"graph", "connectors", "changes"} {
		sec := out[name].(map[string]any)
		require.Equal(t, map[string]any{"known": false}, sec, "%s carries no value keys when not measured", name)
	}
	require.Equal(t, true, out["suppressions"].(map[string]any)["known"])
}

func TestGetEstateOverview_FailureIsAnError(t *testing.T) {
	h := newHandler().WithEstateOverview(fakeOverview{err: errors.New("nothing measured")})
	resp := rpc(t, h, toolCall(t, "get_estate_overview", nil))
	require.NotNil(t, resp.Error)
}
