package osv

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCleanSummary(t *testing.T) {
	cases := []struct{ in, want string }{
		// GHSA-xmj3-9gf7-h52w as OSV serves it.
		{"setuptools: Windows path escape via namespace_packages.txt during legacy wheel installation  Description",
			"setuptools: Windows path escape via namespace_packages.txt during legacy wheel installation"},
		{"Path traversal in extract\n\n### Summary", "Path traversal in extract"},
		{"Path traversal in extract\nDetails:", "Path traversal in extract"},
		{"Path traversal in  extract", "Path traversal in extract"},
		// Prose that ends with one of the words stays.
		{"Stored XSS in the package Description", "Stored XSS in the package Description"},
		{"Missing input validation in Summary", "Missing input validation in Summary"},
		{"Denial of service in the Impact report", "Denial of service in the Impact report"},
		{"  Remote code execution  ", "Remote code execution"},
		{"", ""},
	}
	for _, c := range cases {
		assert.Equal(t, c.want, CleanSummary(c.in), "%q", c.in)
	}
}

// A record's summary is cleaned where it is read, so every finding titled from
// it is.
func TestGetVuln_CleansPastedHeadingFromSummary(t *testing.T) {
	fake := &fakeOSV{records: map[string]string{"GHSA-xmj3-9gf7-h52w": `{
		"id": "GHSA-xmj3-9gf7-h52w",
		"summary": "setuptools: Windows path escape during legacy wheel installation  Description"
	}`}}
	v, err := newTestClient(fake.server(t)).getVuln(t.Context(), "GHSA-xmj3-9gf7-h52w")
	require.NoError(t, err)
	title, _ := Hit{Vuln: v, CheckID: "CVE-2026-0001"}.Describe("setuptools")
	assert.Equal(t, "setuptools: Windows path escape during legacy wheel installation", title)
}
