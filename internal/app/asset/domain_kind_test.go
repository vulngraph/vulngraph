package asset

import (
	"slices"
	"sort"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestEveryEmittedTypeHasAKind is the guard behind the kind tabs: every type a
// producer writes (emittedValues: literals, constants and helper results) is
// listed under a kind on purpose. MCP refuses a type filter outside the
// listed types, so a type missing here is also one no agent can filter on. Without it a new
// identity or code type lands among Cloud & infrastructure, KindOf's
// fall-through, and the Riskiest view leads with it.
func TestEveryEmittedTypeHasAKind(t *testing.T) {
	listed := map[string]Kind{}
	for _, k := range Kinds {
		for _, typ := range KindTypes[k] {
			prev, dup := listed[typ]
			require.False(t, dup, "%s is listed under both %s and %s", typ, prev, k)
			listed[typ] = k
		}
	}
	var missing []string
	emitted := loadEmitted(t).types
	for typ, files := range emitted {
		if _, ok := listed[typ]; ok || typ == "" || slices.Contains(NonInventoryTypes, typ) {
			continue
		}
		missing = append(missing, typ+" ("+files[0]+")")
	}
	sort.Strings(missing)
	require.Empty(t, missing, "asset types written by a producer with no kind: list each under KindTypes")
	require.Contains(t, emitted, "ec2_instance", "the scan must see the collectors")
	require.Contains(t, emitted, "rds_cluster", "the scan must resolve a helper's return values")
	require.Contains(t, emitted, "mq_broker", "the scan must resolve a constant")
}
