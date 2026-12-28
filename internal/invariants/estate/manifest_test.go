package estate

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
	o, err := NewOSV()
	require.NoError(t, err)
	list := o.byKey[advisoryKey{"Debian:12", "linux", KernelVulnerable}]
	require.Len(t, list, KernelAdvisories)
	require.Greater(t, KernelAdvisories, 10_000, "the kernel host must stay above the old 10-page bound")
}

// The fixture answers synthetic, recorded and unrecorded package versions
// in one batch, in order, and pages a recorded answer through the corpus.
func TestOSVServesTheCorpusBesideTheSyntheticKernel(t *testing.T) {
	o, err := NewOSV()
	require.NoError(t, err)
	srv := httptest.NewServer(o)
	defer srv.Close()
	q := func(eco, name, version, token string) map[string]any {
		return map[string]any{"package": map[string]string{"ecosystem": eco, "name": name}, "version": version, "page_token": token}
	}
	batch := func(queries ...map[string]any) []wireResult {
		body, _ := json.Marshal(map[string]any{"queries": queries})
		resp, err := http.Post(srv.URL+"/v1/querybatch", "application/json", bytes.NewReader(body))
		require.NoError(t, err)
		defer resp.Body.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode)
		var out struct{ Results []wireResult }
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&out))
		return out.Results
	}
	res := batch(q("Debian:12", "linux", KernelVulnerable, ""), q("Debian:12", "zlib", SharedZlib, ""),
		q("Debian:11", "zlib", SharedZlib, ""), q("Red Hat", "kernel", "5.14.0-611.5.1.el9_7", ""))
	require.Len(t, res, 4)
	require.Len(t, res[0].Vulns, osvPage)
	require.Equal(t, "1000", res[0].NextPageToken)
	require.NotEmpty(t, res[1].Vulns, "the corpus records Debian 12 zlib advisories")
	require.Empty(t, res[2].Vulns, "Debian 11 has no advisory at the shared version")
	require.Len(t, res[3].Vulns, 287)
	require.EqualValues(t, 1, o.Unrecorded.Load())
	resp, err := http.Get(srv.URL + "/v1/vulns/" + res[1].Vulns[0].ID)
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
}
