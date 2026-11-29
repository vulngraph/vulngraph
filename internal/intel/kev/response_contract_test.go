package kev

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestResponseContractKEVCatalogMustBeObserved(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		good       bool
	}{
		{"observed", `{"count":1,"dateReleased":"2026-11-29T00:00:00Z","vulnerabilities":[{"cveID":"CVE-2021-44228"}]}`, true},
		{"null", `null`, false},
		{"missing_list", `{}`, false},
		{"null_list", `{"vulnerabilities":null}`, false},
		{"missing_identity", `{"count":1,"vulnerabilities":[{}]}`, false},
		{"short_catalog", `{"count":2,"vulnerabilities":[{"cveID":"CVE-2021-44228"}]}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			catalog, err := (&Fetcher{client: srv.Client(), url: srv.URL}).Fetch(t.Context())
			if tc.good {
				require.NoError(t, err)
				require.True(t, catalog.IsKnownExploited("CVE-2021-44228"))
			} else {
				require.Error(t, err, "unread or contradictory catalog cannot count as a successful refresh")
			}
		})
	}
}
