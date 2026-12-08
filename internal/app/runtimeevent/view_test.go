package runtimeevent

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestExpectedView_ConfirmedBy(t *testing.T) {
	at := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	proposed, err := json.Marshal(expectedView(&Expectation{Status: StatusProposed, AuthorKind: AuthorAgent, SetBy: "mcp:a", ExpiresAt: at}))
	require.NoError(t, err)
	require.NotContains(t, string(proposed), "confirmed_by", "a proposal has no confirmer")

	confirmed, err := json.Marshal(expectedView(&Expectation{
		Status: StatusConfirmed, AuthorKind: AuthorAgent, SetBy: "mcp:a", ConfirmedBy: "boss@x.example", ExpiresAt: at,
	}))
	require.NoError(t, err)
	require.Contains(t, string(confirmed), `"confirmed_by":"boss@x.example"`)
	require.Contains(t, string(confirmed), `"set_by":"mcp:a"`)
}

func TestViews_SeverityIsTheHighestSeenAndLatestIsSaidWhenItDiffers(t *testing.T) {
	t.Run("a rule lowered mid-window shows its highest and names the latest", func(t *testing.T) {
		v := Views([]RuleSummary{{Source: SourceFalco, Rule: "r", Severity: "critical", Latest: Event{Severity: "notice"}}})[0]
		require.Equal(t, "critical", v.Severity)
		require.Equal(t, "notice", v.LatestSeverity)
	})
	t.Run("when the latest is the highest nothing extra is said", func(t *testing.T) {
		v := Views([]RuleSummary{{Source: SourceFalco, Rule: "r", Severity: "error", Latest: Event{Severity: "error"}}})[0]
		require.Equal(t, "error", v.Severity)
		require.Empty(t, v.LatestSeverity)
		b, err := json.Marshal(v)
		require.NoError(t, err)
		require.NotContains(t, string(b), "latest_severity")
	})
	t.Run("a rule that once stated a level and now states none says so", func(t *testing.T) {
		v := Views([]RuleSummary{{Source: SourceFalco, Rule: "r", Severity: "warning"}})[0]
		require.Equal(t, "warning", v.Severity)
		require.Empty(t, v.LatestSeverity)
		require.Equal(t, "", v.Latest.Args)
	})
}
