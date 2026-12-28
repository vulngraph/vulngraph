package corpus

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/require"
)

func TestLoad_RecordingIsConsistent(t *testing.T) {
	c, err := Load()
	require.NoError(t, err)
	require.NotEmpty(t, c.Queries())
	require.Equal(t, len(c.Queries()), c.Manifest.Queries)
	require.Len(t, c.Manifest.Records, c.VulnIDs(), "MANIFEST.json lists every recorded document once")
	for _, r := range c.Manifest.Records {
		_, ok := c.Vuln(r.ID)
		require.True(t, ok, r.ID)
		require.NotEmpty(t, r.Recorded, r.ID)
		require.NotEmpty(t, r.URL, r.ID)
	}
}

// Every record is from a source whose licence suits an Apache-2.0
// repository: attribution only, no ShareAlike, NonCommercial or
// NoDerivatives term, and the manifest's licence table matches Sources.
func TestLoad_EveryRecordHasAConfirmedLicence(t *testing.T) {
	c, err := Load()
	require.NoError(t, err)
	for _, r := range c.Manifest.Records {
		src, ok := SourceFor(r.ID)
		require.True(t, ok, "%s is from no confirmed source", r.ID)
		require.Equal(t, src.Key, r.Source, r.ID)
		require.Equal(t, src.License, r.License, r.ID)
		require.Contains(t, []string{"CC-BY-4.0", "CC0-1.0", "MIT", "Apache-2.0"}, r.License, r.ID)
		require.NotContains(t, r.ID, "USN-")
		require.False(t, strings.HasPrefix(r.ID, "UBUNTU-"), r.ID)
	}
	for key, s := range c.Manifest.Sources {
		require.Equal(t, key, s.Key)
		require.NotEmpty(t, s.Attribution)
		require.NotEmpty(t, s.LicenseURL)
		require.Contains(t, s.Attribution, "modified", "CC-BY 4.0 requires saying the records were changed")
	}
}

func TestHandler_UnrecordedIsAnError(t *testing.T) {
	c, err := Load()
	require.NoError(t, err)
	srv := httptest.NewServer(c.Handler())
	t.Cleanup(srv.Close)

	resp, err := srv.Client().Post(srv.URL+"/v1/querybatch", "application/json",
		strings.NewReader(`{"queries":[{"package":{"ecosystem":"npm","name":"left-pad"},"version":"1.0.0"}]}`))
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusInternalServerError, resp.StatusCode)

	resp, err = srv.Client().Get(srv.URL + "/v1/vulns/GHSA-none-0000-0000")
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
}

func gz(t *testing.T, lines ...any) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	for _, l := range lines {
		raw, err := json.Marshal(l)
		require.NoError(t, err)
		_, _ = zw.Write(append(raw, '\n'))
	}
	require.NoError(t, zw.Close())
	return buf.Bytes()
}

func synthetic(t *testing.T, queries ...Query) *Corpus {
	t.Helper()
	var docs []any
	for _, q := range queries {
		if q.Version == "" {
			continue
		}
		for _, id := range q.IDs {
			docs = append(docs, map[string]string{"id": id})
		}
	}
	lines := make([]any, len(queries))
	for i, q := range queries {
		lines[i] = q
	}
	c, err := LoadFS(fstest.MapFS{
		QueriesFile:  {Data: gz(t, lines...)},
		VulnsFile:    {Data: gz(t, docs...)},
		ManifestFile: {Data: []byte(`{}`)},
	})
	require.NoError(t, err)
	return c
}

type batchPage struct {
	Results []struct {
		Vulns         []struct{ ID string }
		NextPageToken string `json:"next_page_token"`
	}
}

func ask(t *testing.T, srv *httptest.Server, eco, name, version, token string) (batchPage, int) {
	t.Helper()
	body := fmt.Sprintf(`{"queries":[{"package":{"ecosystem":%q,"name":%q},"version":%q,"page_token":%q}]}`, eco, name, version, token)
	resp, err := srv.Client().Post(srv.URL+"/v1/querybatch", "application/json", strings.NewReader(body))
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	var p batchPage
	if resp.StatusCode == http.StatusOK {
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&p))
	}
	return p, resp.StatusCode
}

func TestHandler_PagesLikeOSV(t *testing.T) {
	q := Query{Ecosystem: "npm", Name: "big", Version: "1.0.0"}
	for i := range PageSize + 5 {
		q.IDs = append(q.IDs, fmt.Sprintf("GHSA-%04d", i))
	}
	srv := httptest.NewServer(synthetic(t, q).Handler())
	t.Cleanup(srv.Close)

	first, status := ask(t, srv, "npm", "big", "1.0.0", "")
	require.Equal(t, http.StatusOK, status)
	require.Len(t, first.Results[0].Vulns, PageSize)
	require.NotEmpty(t, first.Results[0].NextPageToken)

	second, status := ask(t, srv, "npm", "big", "1.0.0", first.Results[0].NextPageToken)
	require.Equal(t, http.StatusOK, status)
	require.Len(t, second.Results[0].Vulns, 5)
	require.Empty(t, second.Results[0].NextPageToken)
}

// A name-only answer recorded to its first page says so with a token, and
// following it fails: the unrecorded pages never read as the end.
func TestHandler_FirstPageOnlyCannotBeFollowed(t *testing.T) {
	q := Query{Ecosystem: "npm", Name: "big", IDs: []string{"GHSA-0001"}, FirstPageOnly: true}
	srv := httptest.NewServer(synthetic(t, q).Handler())
	t.Cleanup(srv.Close)

	first, status := ask(t, srv, "npm", "big", "", "")
	require.Equal(t, http.StatusOK, status)
	require.NotEmpty(t, first.Results[0].NextPageToken)
	_, status = ask(t, srv, "npm", "big", "", first.Results[0].NextPageToken)
	require.Equal(t, http.StatusInternalServerError, status)
}

func TestLoadFS_AnswerNamingAnUnrecordedAdvisoryFails(t *testing.T) {
	_, err := LoadFS(fstest.MapFS{
		QueriesFile:  {Data: gz(t, Query{Ecosystem: "npm", Name: "a", Version: "1", IDs: []string{"GHSA-gone"}})},
		VulnsFile:    {Data: gz(t)},
		ManifestFile: {Data: []byte(`{}`)},
	})
	require.ErrorContains(t, err, "GHSA-gone")
}

func TestIDPrefix(t *testing.T) {
	for id, want := range map[string]string{
		"DEBIAN-CVE-2023-4039": "DEBIAN-CVE", "DSA-5611-1": "DSA", "DLA-4855-1": "DLA",
		"RHSA-2024:2447": "RHSA", "USN-6450-1": "USN", "UBUNTU-CVE-2018-5709": "UBUNTU",
	} {
		require.Equal(t, want, IDPrefix(id), id)
	}
}
