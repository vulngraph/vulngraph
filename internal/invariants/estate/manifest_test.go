package estate

import (
	"context"
	"regexp"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
)

// Every subject names an asset the estate emits, every degraded subject has
// a twin (or says why none can exist), and twins point at real subjects.
func TestManifestSubjectsExistAndHaveTwins(t *testing.T) {
	m, err := LoadManifest()
	require.NoError(t, err)
	require.NotEmpty(t, m.Subjects)
	emitted := map[string]bool{}
	sweeps := &Sweeps{}
	for _, cfg := range []map[string]string{{"account_id": AccountA}, {"account_id": AccountB}} {
		res, err := (&AWS{Sweeps: sweeps}).Collect(context.Background(), cfg)
		require.NoError(t, err)
		for _, a := range res.Assets {
			emitted[a.ID] = true
			// A role a workload runs as is in the graph through the
			// executes_as edge correlation draws, even when not collected.
			if role := a.Metadata["exec_role"]; role != "" {
				emitted[role] = true
			}
		}
		for _, e := range res.Edges {
			emitted[e.DstID] = true
		}
	}
	gh := &GitHub{Sweeps: sweeps}
	for range 2 {
		res, err := gh.Collect(context.Background(), nil)
		require.NoError(t, err)
		for _, a := range res.Assets {
			emitted[a.ID] = true
		}
	}
	ids := map[string]bool{}
	for _, s := range m.Subjects {
		require.Falsef(t, ids[s.ID], "duplicate subject %s", s.ID)
		ids[s.ID] = true
	}
	for _, s := range m.Subjects {
		if s.Kind != "decisions" && s.Kind != "aws_org" {
			require.Truef(t, emitted[s.Asset], "subject %s names %s, which the estate does not emit", s.ID, s.Asset)
		}
		require.Truef(t, (s.Twin != "") != (s.TwinReason != ""), "subject %s needs exactly one of twin and twin_reason", s.ID)
		if s.Twin != "" {
			require.Truef(t, ids[s.Twin], "subject %s's twin %s is not a subject", s.ID, s.Twin)
			require.NotEqual(t, s.ID, s.Twin)
		}
	}
}

// The scripted estate stays free of real identifiers: only the placeholder
// accounts appear as 12-digit numbers.
func TestEstateUsesOnlyPlaceholderAccounts(t *testing.T) {
	twelve := regexp.MustCompile(`\b\d{12}\b`)
	for _, n := range twelve.FindAllString(string(manifestYAML), -1) {
		require.Contains(t, []string{AccountA, AccountB}, n)
	}
	res, err := (&AWS{Sweeps: &Sweeps{}}).Collect(context.Background(), map[string]string{"account_id": AccountA})
	require.NoError(t, err)
	for _, a := range res.Assets {
		for _, n := range twelve.FindAllString(a.ID, -1) {
			require.True(t, slices.Contains([]string{AccountA, AccountB}, n), a.ID)
		}
	}
}

// Sweep 2 terminates GoneInstance and lists the images in reverse order.
func TestSweepTwoChangesTheEstate(t *testing.T) {
	c := &AWS{Sweeps: &Sweeps{}}
	ids := func() map[string]bool {
		res, err := c.Collect(context.Background(), map[string]string{"account_id": AccountA})
		require.NoError(t, err)
		out := map[string]bool{}
		for _, a := range res.Assets {
			out[a.ID] = true
		}
		return out
	}
	require.True(t, ids()[GoneInstance])
	second := ids()
	require.False(t, second[GoneInstance])
	require.True(t, second[StayInstance])
}

func TestOSVPagesTheKernelAdvisories(t *testing.T) {
	o := NewOSV()
	list := o.byKey[advisoryKey{"Debian:12", "linux", KernelVulnerable}]
	require.Len(t, list, KernelAdvisories)
	require.Greater(t, KernelAdvisories, 10_000, "the kernel host must stay above the old 10-page bound")
	require.Empty(t, o.byKey[advisoryKey{"Debian:11", "zlib", SharedZlib}], "the shared zlib version is affected on Debian 12 only")
}
