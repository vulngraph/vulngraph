package findingctx

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/respond"
)

func TestPeerScoreKnownOnWire(t *testing.T) {
	r := ToResponse(FindingContext{ContextPack: respond.ContextPack{Peers: []respond.PeerSummary{{ScoreKnown: false}, {ScoreKnown: true}}}})
	require.False(t, r.Peers[0].ScoreKnown)
	require.True(t, r.Peers[1].ScoreKnown)
}

func TestSourceCandidatesKnownOnWire(t *testing.T) {
	r := ToResponse(FindingContext{ContextPack: respond.ContextPack{Provenance: respond.Provenance{SourceCandidatesKnown: true}}})
	require.True(t, r.Provenance.SourceCandidatesKnown)
	require.False(t, ToResponse(FindingContext{}).Provenance.SourceCandidatesKnown)
}
