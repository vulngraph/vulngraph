package reason

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/respond"
)

// The reasoner sees a public repository as its own observation, beside an
// internet_facing that stays false; a finding on anything else sees no change.
func TestExposureLine_PublicRepositoryIsItsOwnObservation(t *testing.T) {
	measured := respond.ExposureFlags{PeersKnown: true, EdgeKnown: true}
	require.Equal(t, "- Exposure: internet_facing=false, privesc_peer_finding=false"+respond.PrivescPeerNote+"\n", exposureLine(measured))

	public := measured
	public.PublicRepository = true
	line := exposureLine(public)
	require.Contains(t, line, "internet_facing=false")
	require.Contains(t, line, "public_repository=true")
	require.Contains(t, line, "not a runtime the internet can reach")
}
