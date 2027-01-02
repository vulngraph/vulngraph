package nodejs

import (
	"context"
	_ "embed"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/pkg/safenet"
)

//go:embed testdata/ranges.json
var publishedRanges []byte

func TestFeedMatching(t *testing.T) {
	fixture := `{"1":{"cve":["CVE-2026-111497"],"vulnerable":"22.x || 24.x || 26.x","patched":"^22.23.4 || ^24.22.1 || ^26.12.1","severity":"high"}}`
	advisories, err := Parse(strings.NewReader(fixture))
	require.NoError(t, err)
	require.Len(t, advisories, 1)
	for _, tc := range []struct {
		version, fixed string
		affected       bool
	}{
		{"24.14.0", "24.22.1", true},
		{"24.22.1", "", false},
		{"22.23.4", "", false},
		{"20.18.0", "", false},
	} {
		matched, fixed, err := advisories[0].Match(tc.version)
		require.NoError(t, err)
		require.Equal(t, tc.affected, matched, tc.version)
		require.Equal(t, tc.fixed, fixed, tc.version)
	}
}

func TestNoFixedVersionSentinels(t *testing.T) {
	for _, patched := range []string{"", "^0.0.0", "<0.0.0", " ^0.0.0 "} {
		fixture := `{"1":{"vulnerable":"24.x","patched":` + strconv.Quote(patched) + `}}`
		advisories, err := Parse(strings.NewReader(fixture))
		require.NoError(t, err)
		matched, fixed, err := advisories[0].Match("24.14.0")
		require.NoError(t, err)
		require.True(t, matched)
		require.Empty(t, fixed)
	}
}

func TestVersionExpressions(t *testing.T) {
	for _, tc := range []struct {
		expression, version string
		want                bool
	}{
		{"22.x || 24.x", "v24.14.0", true},
		{"22.x || 24.x", "v20.0.0", false},
		{"18.12.x", "v18.12.3", true},
		{"18.12.x", "v18.13.0", false},
		{">=20.0.0 <20.19.2", "v20.19.1", true},
		{">=20.0.0 <20.19.2", "v20.19.2", false},
		{"<= 10", "v10.99.0", true},
		{"<= 10", "v11.0.0", false},
		{">= 10.9.0", "v10.9.0", true},
		{"^0.10.48", "v0.10.49", true},
		{"^0.10.48", "v0.11.0", false},
		{"^24.22.1", "v25.0.0", false},
		{"~18.12.1", "v18.13.0", false},
		{"*", "v2.0.0", true},
		{"8.5.0", "v8.5.1", false},
		{">2.0.0 <=2.1.0", "v2.1.0", true},
	} {
		t.Run(tc.expression+tc.version, func(t *testing.T) {
			r, err := parseExpression(tc.expression)
			require.NoError(t, err)
			require.Equal(t, tc.want, matches(r, tc.version))
		})
	}
	_, err := parseExpression("not-a-version")
	require.Error(t, err)
}

func TestPublishedRangeSyntax(t *testing.T) {
	var expressions []string
	require.NoError(t, json.Unmarshal(publishedRanges, &expressions))
	require.NotEmpty(t, expressions)
	for _, expression := range expressions {
		_, err := parseExpression(expression)
		require.NoError(t, err, "%q", expression)
	}
}

func TestFetchRejectsUnavailableAndInvalidFeed(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
		good   bool
	}{
		{http.StatusOK, `{"1":{"cve":["CVE-2026-111497"],"vulnerable":"24.x","patched":"^24.22.1"}}`, true},
		{http.StatusServiceUnavailable, "", false},
		{http.StatusOK, `{}`, false},
		{http.StatusOK, `{"1":{"vulnerable":"nonsense"}}`, false},
		{http.StatusOK, strings.Repeat(" ", maxFeedBytes+1), false},
	} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(tc.status)
			_, _ = w.Write([]byte(tc.body))
		}))
		c := &Client{http: safenet.NewInternal(5 * time.Second), url: s.URL}
		_, err := c.Fetch(context.Background())
		s.Close()
		if tc.good {
			require.NoError(t, err)
		} else {
			require.Error(t, err)
		}
	}
}
