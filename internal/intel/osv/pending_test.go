package osv

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Once every waiting package is answered, nothing is accounted any more: a
// record's shared fields are released with the last pair holding them.
func TestPendingSet_ReleasesToZero(t *testing.T) {
	a := Package{Ecosystem: "Ubuntu:22.04:LTS", Name: "linux", Version: "1"}
	b := Package{Ecosystem: "Ubuntu:22.04:LTS", Name: "linux-aws", Version: "1"}
	set := &pendingSet{max: maxPendingBytes, state: map[Package]*pending{}, refs: map[string]int{}}
	stA := &pending{answer: Answer{Package: a}, ids: 2, remaining: 2}
	stB := &pending{answer: Answer{Package: b}, ids: 1, remaining: 1, rank: 1}
	set.state[a], set.state[b] = stA, stB

	shared := Vuln{ID: "UBUNTU-CVE-2026-0001", Upstream: []string{"CVE-2026-0001"}, Details: "a shared description"}
	own := Vuln{ID: "UBUNTU-CVE-2026-0002", Details: "only linux names this"}
	set.retain(stA, shared)
	set.retain(stB, shared)
	set.retain(stA, own)
	require.Positive(t, set.bytes)
	require.Equal(t, 2, set.refs[shared.ID])

	set.release(stB)
	require.Equal(t, 1, set.refs[shared.ID], "linux still holds the shared record")
	set.release(stA)
	require.Zero(t, set.bytes, "every byte retained is released")
	require.Empty(t, set.refs)
}
