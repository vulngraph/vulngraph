package scc

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/api/option"
	securitycenter "google.golang.org/api/securitycenter/v1"
)

func TestFetchRejectsUnobservedFindings(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		valid      bool
	}{
		{"empty", `{}`, true},
		{"observed", `{"listFindingsResults":[{"finding":{"name":"organizations/org/sources/src/findings/one","category":"malware"}}]}`, true},
		{"null_entry", `{"listFindingsResults":[null]}`, false},
		{"missing_finding", `{"listFindingsResults":[{}]}`, false},
		{"missing_identity", `{"listFindingsResults":[{"finding":{"category":"malware"}}]}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			svc, err := securitycenter.NewService(t.Context(), option.WithHTTPClient(srv.Client()), option.WithEndpoint(srv.URL+"/"))
			require.NoError(t, err)
			_, err = NewFetcher("org", "").fetch(t.Context(), svc)
			if tc.valid {
				require.NoError(t, err)
			} else {
				require.Error(t, err, "an unread finding must prevent provider closure")
			}
		})
	}
}
