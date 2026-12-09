package cloudflare

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func appWith(id string, uris ...string) accessApp {
	app := accessApp{id: id}
	for _, u := range uris {
		if r, ok := parseDestination(u); ok {
			app.routes = append(app.routes, r)
		} else {
			app.unmodeled = true
		}
	}
	return app
}

func TestHostCoverage(t *testing.T) {
	full := accessEvidence{complete: true}
	for _, tt := range []struct {
		name string
		host string
		apps []accessApp
		ev   accessEvidence
		want string
		ids  []string
	}{
		{"exact host", "app.example.test", []accessApp{appWith("a", "app.example.test")}, full, coverageCovered, []string{"a"}},
		{"host is case and trailing-dot insensitive", "App.Example.Test.", []accessApp{appWith("a", "app.example.test")}, full, coverageCovered, []string{"a"}},
		{"explicit all-paths wildcard", "app.example.test", []accessApp{appWith("a", "app.example.test/*")}, full, coverageCovered, []string{"a"}},
		{"wildcard covers one label", "a.example.test", []accessApp{appWith("w", "*.example.test")}, full, coverageCovered, []string{"w"}},
		{"wildcard does not cover the apex", "example.test", []accessApp{appWith("w", "*.example.test")}, full, coverageNone, nil},
		{"wildcard does not span levels", "a.b.example.test", []accessApp{appWith("w", "*.example.test")}, full, coverageNone, nil},
		{"partial wildcard", "alphatest.example.test", []accessApp{appWith("w", "*test.example.test")}, full, coverageCovered, []string{"w"}},
		{"partial wildcard matching empty is a maybe", "test.example.test", []accessApp{appWith("w", "*test.example.test")}, full, coverageUnknown, nil},
		{"partial wildcard does not span levels", "beta.test.example.test", []accessApp{appWith("w", "*test.example.test")}, full, coverageNone, nil},
		{"other host", "other.example.test", []accessApp{appWith("a", "app.example.test")}, full, coverageNone, nil},
		{"most specific listed first", "app.example.test", []accessApp{appWith("w", "*.example.test"), appWith("a", "app.example.test")}, full, coverageCovered, []string{"a", "w"}},
		{"path-limited application only", "app.example.test", []accessApp{appWith("a", "app.example.test/admin/*")}, full, coverageUnknown, []string{"a"}},
		{"path-limited next to a whole-host application", "app.example.test", []accessApp{appWith("a", "app.example.test/admin/*"), appWith("w", "*.example.test")}, full, coverageCovered, []string{"a", "w"}},
		{"destination with a port is not modeled", "app.example.test", []accessApp{appWith("a", "app.example.test:8443")}, full, coverageUnknown, nil},
		{"two wildcards in a label are not modeled", "app.example.test", []accessApp{appWith("a", "a*p*.example.test")}, full, coverageUnknown, nil},
		{"unmodeled destination does not undo a cover", "app.example.test", []accessApp{appWith("a", "app.example.test"), appWith("b", "x://y")}, full, coverageCovered, []string{"a"}},
		{"unread applications", "other.example.test", []accessApp{appWith("a", "app.example.test")}, accessEvidence{complete: false}, coverageUnknown, nil},
		{"unmodeled application kind", "other.example.test", []accessApp{appWith("a", "app.example.test")}, accessEvidence{complete: true, unmodeled: true}, coverageUnknown, nil},
		{"unread applications do not undo a cover", "app.example.test", []accessApp{appWith("a", "app.example.test")}, accessEvidence{complete: false}, coverageCovered, []string{"a"}},
		{"wildcard hostname equal to a destination is unknown", "*.example.test", []accessApp{appWith("w", "*.example.test")}, full, coverageUnknown, nil},
		{"wildcard hostname against another pattern", "*.example.test", []accessApp{appWith("a", "app.example.test")}, full, coverageUnknown, nil},
		{"wildcard hostname with no application", "*.example.test", nil, full, coverageUnknown, nil},
		{"longer literal path first", "app.example.test", []accessApp{appWith("a", "app.example.test/*"), appWith("b", "app.example.test/admin/*")}, full, coverageCovered, []string{"b", "a"}},
		{"no applications", "app.example.test", nil, full, coverageNone, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, ids := hostCoverage(tt.host, tt.apps, tt.ev)
			require.Equal(t, tt.want, got)
			require.Equal(t, tt.ids, ids)
		})
	}
}

const joinTunnelConfig = `{"success":true,"result":{"tunnel_id":"` + tunnelA + `","config":{"ingress":[` +
	`{"hostname":"admin.example.test","service":"http://localhost:8080"},` +
	`{"hostname":"open.example.test","path":"/api","service":"http://localhost:9090"},` +
	`{"service":"http_status:404"}]}}}`

func joinCollector(t *testing.T, accountList *http.Response) (*Collector, map[string]string) {
	t.Helper()
	c, cfg := tunnelCollector(t, tunnelA+".cfargotunnel.com", joinTunnelConfig, 200)
	cfg["include_access_apps"] = "true"
	inner := c.client.Transport
	c.client.Transport = transport(func(r *http.Request) (*http.Response, error) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/client/v4/accounts/"+account+"/access/apps"):
			return accountList, nil
		case strings.HasSuffix(r.URL.Path, "/policies"):
			return response(200, onePolicy), nil
		case strings.HasSuffix(r.URL.Path, "/access/apps"):
			return response(200, accessPage), nil
		}
		return inner.RoundTrip(r)
	})
	return c, cfg
}

func TestCoverageJoinOnRecordsAndTunnelIngress(t *testing.T) {
	c, cfg := joinCollector(t, response(200, emptyList))
	res, err := c.Collect(t.Context(), cfg)
	require.NoError(t, err)
	require.False(t, res.Partial)
	var tunnelMeta, recordMeta map[string]string
	for _, a := range res.Assets {
		switch a.Type {
		case "cloudflare_tunnel":
			if a.Metadata["tunnel_id"] == tunnelA {
				tunnelMeta = a.Metadata
			}
		case "dns_record":
			recordMeta = a.Metadata
		}
	}
	require.JSONEq(t, `[
	 {"hostname":"admin.example.test","service":"http://localhost:8080","access_coverage":"covered","access_application_ids":["`+zoneAppID+`"]},
	 {"hostname":"open.example.test","path":"/api","service":"http://localhost:9090","access_coverage":"none"},
	 {"service":"http_status:404"}]`, tunnelMeta["ingress"])
	require.Equal(t, coverageNone, recordMeta["access_coverage"], "www.example.test matches no application")
	require.Equal(t, "[]", recordMeta["access_application_ids"])
}

func TestCoverageIsUnknownWhenAccessReadWasPartial(t *testing.T) {
	c, cfg := joinCollector(t, response(403, "denied"))
	res, err := c.Collect(t.Context(), cfg)
	require.NoError(t, err)
	require.True(t, res.Partial)
	for _, a := range res.Assets {
		if a.Metadata["tunnel_id"] == tunnelA {
			require.Contains(t, a.Metadata["ingress"], `"service":"http://localhost:9090","access_coverage":"unknown"`)
			require.Contains(t, a.Metadata["ingress"], `"access_coverage":"covered"`)
		}
	}
}

func TestNoCoverageMetadataWithoutAccessCollection(t *testing.T) {
	c, cfg := tunnelCollector(t, tunnelA+".cfargotunnel.com", joinTunnelConfig, 200)
	res, err := c.Collect(t.Context(), cfg)
	require.NoError(t, err)
	for _, a := range res.Assets {
		require.NotContains(t, a.Metadata, "access_coverage")
		require.NotContains(t, a.Metadata["ingress"], "access_coverage")
	}
}
