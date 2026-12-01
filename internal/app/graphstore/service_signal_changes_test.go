package graphstore

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// settled takes the delta after a clean baseline: the first build names every
// node, which overflows nothing here but is not what the cases below measure.
func settledGate(t *testing.T) (*gateFixture, uint64) {
	t.Helper()
	f := newGateFixture(t)
	require.True(t, f.sync(t))
	_, gen, _ := f.svc.TakeSignalDelta(0)
	return f, gen
}

func TestSignalDeltaNamesExactlyTheResourcesWhoseServedSignalsChanged(t *testing.T) {
	t.Run("nothing changed", func(t *testing.T) {
		f, gen := settledGate(t)
		require.False(t, f.sync(t))
		ids, now, ok := f.svc.TakeSignalDelta(gen)
		require.True(t, ok)
		assert.Equal(t, gen, now)
		assert.Empty(t, ids)
	})
	t.Run("a privilege-escalation count changed in place", func(t *testing.T) {
		f, gen := settledGate(t)
		f.sigs = map[string]NodeSignals{
			"lb-1":  {HasKEV: true, Exploitable: true, MaxScore: 90, PrivescCount: 5},
			"pod-1": f.sigs["pod-1"],
		}
		require.False(t, f.sync(t))
		ids, now, ok := f.svc.TakeSignalDelta(gen)
		require.True(t, ok)
		assert.Greater(t, now, gen)
		assert.Equal(t, []string{"lb-1"}, ids)
	})
	t.Run("a signal the fingerprint does not read changed", func(t *testing.T) {
		f, gen := settledGate(t)
		f.sigs = map[string]NodeSignals{
			"lb-1":  {HasKEV: true, Exploitable: true, MaxScore: 12, PrivescCount: 2},
			"pod-1": f.sigs["pod-1"],
		}
		require.False(t, f.sync(t))
		ids, _, ok := f.svc.TakeSignalDelta(gen)
		require.True(t, ok)
		assert.Empty(t, ids, "a score change moves the generation but names no resource to recheck")
	})
	t.Run("a resource outside the graph gained a finding", func(t *testing.T) {
		f, gen := settledGate(t)
		f.sigs["not-loaded"] = NodeSignals{PrivescCount: 1}
		require.False(t, f.sync(t))
		ids, _, ok := f.svc.TakeSignalDelta(gen)
		require.True(t, ok)
		assert.Equal(t, []string{"not-loaded"}, ids)
	})
	t.Run("a resource lost its findings", func(t *testing.T) {
		f, gen := settledGate(t)
		delete(f.sigs, "lb-1")
		require.False(t, f.sync(t))
		ids, _, ok := f.svc.TakeSignalDelta(gen)
		require.True(t, ok)
		assert.Equal(t, []string{"lb-1"}, ids)
	})
	t.Run("a rebuild changed exposure", func(t *testing.T) {
		f, gen := settledGate(t)
		f.marker.version++
		f.edges = append(f.edges, asset.Edge{SrcID: "pod-1", SrcType: "k8s_pod", DstID: "internet", DstType: "internet",
			EdgeType: "exposed_to_internet", Properties: map[string]string{"public_access": "confirmed"}})
		require.True(t, f.sync(t))
		require.Equal(t, syncPathFull, f.svc.LastSyncPath())
		ids, _, ok := f.svc.TakeSignalDelta(gen)
		require.True(t, ok)
		assert.Contains(t, ids, "pod-1")
		assert.NotContains(t, ids, "lb-1", "an asset whose exposure and reach did not move is not rechecked")
	})
}

func TestSignalDeltaReportsUnknownRatherThanIncomplete(t *testing.T) {
	t.Run("before any graph is served", func(t *testing.T) {
		f := newGateFixture(t)
		_, _, ok := f.svc.TakeSignalDelta(0)
		assert.False(t, ok)
	})
	t.Run("since predates what was recorded", func(t *testing.T) {
		f, gen := settledGate(t)
		f.sigs["not-loaded"] = NodeSignals{PrivescCount: 1}
		require.False(t, f.sync(t))
		_, later, ok := f.svc.TakeSignalDelta(gen)
		require.True(t, ok)
		_, _, ok = f.svc.TakeSignalDelta(gen)
		assert.False(t, ok, "the first take dropped what happened between gen and later")
		_, _, ok = f.svc.TakeSignalDelta(later)
		assert.True(t, ok)
	})
	t.Run("more resources changed than the delta names", func(t *testing.T) {
		f, gen := settledGate(t)
		for i := range signalDeltaMax + 1 {
			f.sigs[fmt.Sprintf("extra-%d", i)] = NodeSignals{PrivescCount: 1}
		}
		require.False(t, f.sync(t))
		ids, now, ok := f.svc.TakeSignalDelta(gen)
		assert.False(t, ok)
		assert.Empty(t, ids)
		_, _, ok = f.svc.TakeSignalDelta(now)
		assert.True(t, ok, "an overflow is forgotten once reported")
	})
	t.Run("a change is in flight", func(t *testing.T) {
		f, gen := settledGate(t)
		f.svc.beginSignalChange()
		f.svc.noteSignalChange("lb-1")
		_, _, ok := f.svc.TakeSignalDelta(gen)
		assert.False(t, ok)
		f.svc.endSignalChange()
		ids, _, ok := f.svc.TakeSignalDelta(gen)
		require.True(t, ok, "an in-flight take must not have discarded the change")
		assert.Equal(t, []string{"lb-1"}, ids)
	})
}
