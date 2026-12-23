package github

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestResponseContractGHASPageCapAndNullMustReportIncomplete(t *testing.T) {
	old := maxPages
	maxPages = 1
	t.Cleanup(func() { maxPages = old })
	for _, mode := range []string{"null", "page_cap"} {
		for _, kind := range []string{"code", "secret"} {
			t.Run(mode+"/"+kind, func(t *testing.T) {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					if mode == "null" {
						_, _ = w.Write([]byte(`null`))
						return
					}
					rows := make([]string, perPage)
					for i := range rows {
						if kind == "code" {
							rows[i] = codeAlertJSON("org/repo0", i+1)
						} else {
							rows[i] = secretAlertJSON("org/repo0", i+1)
						}
					}
					w.Header().Set("Link", "<http://"+r.Host+r.URL.Path+"?page=2>; rel=\"next\"")
					_, _ = w.Write([]byte("[" + strings.Join(rows, ",") + "]"))
				}))
				defer srv.Close()
				c := newTestCollector(srv)
				r := repo{Name: "repo0", FullName: "org/repo0"}
				active := map[string]repo{r.FullName: r}
				if kind == "code" {
					_, err := c.orgCodeScanningFindings(t.Context(), srv.URL, "test", "org", active)
					require.Error(t, err, "open-alert coverage is incomplete")
					_, skip := c.repoCodeScanningAlerts(t.Context(), srv.URL, "test", r)
					require.Equal(t, skipOther, skip)
				} else {
					_, err := c.orgSecretScanningFindings(t.Context(), srv.URL, "test", "org", active)
					require.Error(t, err, "open-alert coverage is incomplete")
					_, skip := c.repoSecretScanningAlerts(t.Context(), srv.URL, "test", r)
					require.Equal(t, skipOther, skip)
				}
				_, _, reasons := c.collectGHAS(t.Context(), srv.URL, "test", []repo{r})
				require.NotEmpty(t, reasons, "alert coverage must reach the collector's partial reasons")
			})
		}
	}
}
