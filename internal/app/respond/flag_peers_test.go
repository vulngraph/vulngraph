package respond

import (
	"context"
	"errors"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// sourcedPeers serves a resource's findings by source: every vm_vuln row on an
// unfiltered read, the CSPM rows on a cspm read.
type sourcedPeers struct {
	vm, cspm []finding.Finding
	cspmErr  error
}

func (p sourcedPeers) List(_ context.Context, f finding.Filter) ([]finding.Finding, error) {
	if f.Source == "cspm" {
		return p.cspm, p.cspmErr
	}
	return append(append([]finding.Finding{}, p.vm...), p.cspm...)[:min(len(p.vm)+len(p.cspm), f.Limit)], nil
}

func vmFindings(resource string, n int) []finding.Finding {
	out := make([]finding.Finding, n)
	for i := range out {
		out[i] = finding.Finding{ID: "cve-" + strconv.Itoa(i), ResourceID: resource, Source: "vm_vuln", Type: "vulnerability"}
	}
	return out
}

// A host with more CVE findings than the peer cap still has its exposure flags
// measured: they come only from CSPM findings, which a second read covers.
func TestContext_FlagPeersMeasureAHostPastThePeerCap(t *testing.T) {
	subject := finding.Finding{ID: "subject", ResourceID: "i-1", Source: "vm_vuln", CheckID: "CVE-2026-1"}
	exposure := finding.Finding{ID: "exp", ResourceID: "i-1", Source: "cspm", Type: "exposure",
		CheckID: "aws-s3-public-bucket", Severity: finding.SeverityHigh}

	pack, err := NewReadService(fakeBlast{n: 0}, sourcedPeers{vm: vmFindings("i-1", finding.DefaultLimit)}, nil).Context(t.Context(), subject)
	require.NoError(t, err)
	require.True(t, pack.Exposure.PeersKnown, "no CSPM finding on the host is a measured absence")
	require.False(t, pack.Exposure.InternetFacing)

	pack, err = NewReadService(fakeBlast{n: 0}, sourcedPeers{vm: vmFindings("i-1", finding.DefaultLimit), cspm: []finding.Finding{exposure}}, nil).Context(t.Context(), subject)
	require.NoError(t, err)
	require.True(t, pack.Exposure.PeersKnown)
	require.True(t, pack.Exposure.InternetFacing, "the exposure finding past the cap is seen")

	pack, err = NewReadService(fakeBlast{n: 0}, sourcedPeers{vm: vmFindings("i-1", finding.DefaultLimit), cspmErr: errors.New("ch down")}, nil).Context(t.Context(), subject)
	require.NoError(t, err)
	require.False(t, pack.Exposure.PeersKnown, "a failed CSPM read leaves the flags unmeasured")

	pack, err = NewReadService(fakeBlast{n: 0}, sourcedPeers{vm: vmFindings("i-1", 3), cspm: vmFindings("i-1", finding.DefaultLimit)}, nil).Context(t.Context(), subject)
	require.NoError(t, err)
	require.False(t, pack.Exposure.PeersKnown, "a CSPM read at its own cap is unmeasured too")
}
