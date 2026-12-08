package overview

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func marshalToMap(t *testing.T, ov Overview) map[string]any {
	t.Helper()
	raw, err := json.Marshal(ov)
	require.NoError(t, err)
	var out map[string]any
	require.NoError(t, json.Unmarshal(raw, &out))
	return out
}

func TestMarshalJSON_UnmeasuredSectionsCarryNoValues(t *testing.T) {
	out := marshalToMap(t, Overview{GeneratedAt: time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)})
	for _, name := range []string{"findings", "graph", "connectors", "changes", "suppressions"} {
		require.Equal(t, map[string]any{"known": false}, out[name], name)
	}
}

func TestMarshalJSON_MeasuredSectionsKeepTheirZeroValues(t *testing.T) {
	out := marshalToMap(t, Overview{
		Findings:     FindingsSection{Known: true},
		Graph:        GraphSection{Known: true},
		Connectors:   ConnectorsSection{Known: true},
		Changes:      ChangesSection{Known: true},
		Suppressions: SuppressionsSection{Known: true},
	})
	section := func(name string) map[string]any { return out[name].(map[string]any) }
	require.EqualValues(t, 0, section("findings")["open"], "a measured zero is a value")
	require.Equal(t, false, section("graph")["ready"])
	require.EqualValues(t, 0, section("suppressions")["active"])
	require.Contains(t, section("changes"), "counts_at_least")
	require.Contains(t, section("connectors"), "total")
}
