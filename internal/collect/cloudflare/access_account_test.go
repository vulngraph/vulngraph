package cloudflare

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

const (
	zoneAppID    = "22461e52-70e6-41b8-8dda-09100a723267"
	accountAppID = "99999999-9999-4999-8999-999999999999"
)

func appsPage(id, host string) string {
	return `{"success":true,"result":[{"id":"` + id + `","name":"App","type":"self_hosted","destinations":[{"type":"public","uri":"` + host + `"}]}],"result_info":{"count":1,"page":1,"total_count":1,"total_pages":1}}`
}

// accessScopes serves a zone list and an account list; accountList "denied"
// answers the account request with 403, accountPolicies likewise for policies.
func accessScopes(t *testing.T, zoneList, accountList string, accountPoliciesCode int) (*Collector, map[string]string, *[]string) {
	t.Helper()
	c, cfg, _ := fixture(t, account, page(1, 1, 1, strings.Repeat("a", 32), "A", "192.0.2.1"))
	dns := c.client.Transport
	cfg["include_access_apps"] = "true"
	var paths []string
	c.client.Transport = transport(func(r *http.Request) (*http.Response, error) {
		if !strings.Contains(r.URL.Path, "/access/apps") {
			return dns.RoundTrip(r)
		}
		paths = append(paths, r.URL.Path)
		switch {
		case r.URL.Path == "/client/v4/accounts/"+account+"/access/apps/"+accountAppID+"/policies":
			return response(accountPoliciesCode, onePolicy), nil
		case strings.HasSuffix(r.URL.Path, "/policies"):
			return response(200, onePolicy), nil
		case r.URL.Path == "/client/v4/zones/"+zoneID+"/access/apps":
			return response(200, zoneList), nil
		case r.URL.Path == "/client/v4/accounts/"+account+"/access/apps":
			if accountList == "denied" {
				return response(403, "denied"), nil
			}
			return response(200, accountList), nil
		}
		t.Fatalf("unexpected request %s", r.URL.Path)
		return nil, nil
	})
	return c, cfg, &paths
}

func TestAccountLevelAccessApplicationsAreCollected(t *testing.T) {
	c, cfg, paths := accessScopes(t, appsPage(zoneAppID, "zone.example.test"), appsPage(accountAppID, "acct.example.test"), 200)
	res, err := c.Collect(t.Context(), cfg)
	require.NoError(t, err)
	require.False(t, res.Partial)
	got := map[string]map[string]string{}
	for _, a := range res.Assets {
		if a.Type == "cloudflare_access_app" {
			got[a.ID] = a.Metadata
		}
	}
	require.Len(t, got, 2)
	require.Contains(t, got, "cloudflare:access_app:"+zoneID+":"+zoneAppID, "a zone-level application keeps its id")
	acct := got["cloudflare:access_app:"+account+":"+accountAppID]
	require.Equal(t, "account", acct["scope"])
	require.NotContains(t, acct, "zone_id")
	require.Contains(t, acct["policies"], "email_domain")
	require.Contains(t, *paths, "/client/v4/accounts/"+account+"/access/apps/"+accountAppID+"/policies")
}

func TestAccessApplicationListedAtBothScopesIsKeptOnce(t *testing.T) {
	c, cfg, _ := accessScopes(t, appsPage(zoneAppID, "zone.example.test"), appsPage(zoneAppID, "zone.example.test"), 200)
	res, err := c.Collect(t.Context(), cfg)
	require.NoError(t, err)
	n := 0
	for _, a := range res.Assets {
		if a.Type == "cloudflare_access_app" {
			n++
			require.Equal(t, "cloudflare:access_app:"+zoneID+":"+zoneAppID, a.ID)
		}
	}
	require.Equal(t, 1, n)
}

func TestDeniedAccountAccessListIsPartialNotSilent(t *testing.T) {
	c, cfg, _ := accessScopes(t, appsPage(zoneAppID, "zone.example.test"), "denied", 200)
	res, err := c.Collect(t.Context(), cfg)
	require.NoError(t, err)
	require.True(t, res.Partial)
	n := 0
	for _, a := range res.Assets {
		if a.Type == "cloudflare_access_app" {
			n++
		}
	}
	require.Equal(t, 1, n, "the zone-level application is still collected")
}

func TestAccountAccessPolicyReadFailureIsPartial(t *testing.T) {
	c, cfg, _ := accessScopes(t, appsPage(zoneAppID, "zone.example.test"), appsPage(accountAppID, "acct.example.test"), 403)
	res, err := c.Collect(t.Context(), cfg)
	require.NoError(t, err)
	require.True(t, res.Partial)
	for _, a := range res.Assets {
		if a.Metadata["application_id"] == accountAppID {
			require.NotContains(t, a.Metadata, "policies")
		}
	}
}

func appIDs(assets []asset.Asset) []string {
	var out []string
	for _, a := range assets {
		if a.Type == "cloudflare_access_app" {
			out = append(out, a.ID)
		}
	}
	return out
}

// accountDiscovery serves one zone whose Access list can be switched to fail
// on its first or second page, and an account list holding the same application.
func accountDiscovery(t *testing.T, zoneFail *string) (*Collector, map[string]string) {
	t.Helper()
	c, cfg := accountCollector(t, zoneList(zoneRow(zoneID, "a.test", account)), nil)
	dns := c.client.Transport
	cfg["include_access_apps"] = "true"
	c.client.Transport = transport(func(r *http.Request) (*http.Response, error) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/policies"):
			return response(200, onePolicy), nil
		case r.URL.Path == "/client/v4/zones/"+zoneID+"/access/apps":
			switch {
			case *zoneFail == "first":
				return response(403, "denied"), nil
			case *zoneFail == "second" && r.URL.Query().Get("page") == "2":
				return response(403, "denied"), nil
			case *zoneFail == "second":
				return response(200, strings.Replace(appsPage(zoneAppID, "zone.example.test"), `"total_count":1,"total_pages":1`, `"total_count":2,"total_pages":2`, 1)), nil
			}
			return response(200, appsPage(zoneAppID, "zone.example.test")), nil
		case r.URL.Path == "/client/v4/accounts/"+account+"/access/apps":
			return response(200, appsPage(zoneAppID, "zone.example.test")), nil
		}
		return dns.RoundTrip(r)
	})
	return c, cfg
}

// A zone list that fails in one sync must not move its application to the
// account-prefixed id: the next sync would add it back under the zone id.
func TestApplicationKeepsOneIdAcrossAZoneListFailure(t *testing.T) {
	want := []string{"cloudflare:access_app:" + zoneID + ":" + zoneAppID}
	mode := ""
	c, cfg := accountDiscovery(t, &mode)
	for _, step := range []struct {
		fail string
		ids  []string
	}{{"", want}, {"first", nil}, {"second", nil}, {"", want}} {
		mode = step.fail
		res, err := c.Collect(t.Context(), cfg)
		require.NoError(t, err)
		require.Equal(t, step.fail != "", res.Partial, step.fail)
		require.Equal(t, step.ids, appIDs(res.Assets), "zone list failure %q", step.fail)
	}
}

// The first page of a zone's list is read before the second fails; the ids of
// that half-read list must not make the account pass skip them.
func TestFailedZoneListDoesNotHideApplicationsFromTheAccountList(t *testing.T) {
	known := map[string]bool{}
	c, cfg, _ := accessScopes(t, strings.Replace(appsPage(zoneAppID, "zone.example.test"), `"total_count":1,"total_pages":1`, `"total_count":2,"total_pages":2`, 1), "", 200)
	_, err := c.accessApplications(t.Context(), accessScope{path: "/zones/" + zoneID, id: zoneID, zone: true}, account, cfg["api_token"], time.Now(), known)
	require.Error(t, err)
	require.Empty(t, known)
}

func TestApplicationWithoutRoutingFieldsIsUnmodeled(t *testing.T) {
	bare := `{"success":true,"result":[{"id":"` + zoneAppID + `","name":"App","type":"self_hosted"}],"result_info":{"count":1,"page":1,"total_count":1,"total_pages":1}}`
	empty := `{"success":true,"result":[{"id":"` + zoneAppID + `","name":"App","type":"self_hosted","destinations":[{"type":"private","hostname":"x"}]}],"result_info":{"count":1,"page":1,"total_count":1,"total_pages":1}}`
	for name, tc := range map[string]struct {
		body       string
		unobserved bool
		coverage   string
	}{"fields absent": {bare, true, coverageUnknown}, "observed private-only": {empty, false, coverageNone}} {
		t.Run(name, func(t *testing.T) {
			c, cfg, _ := accessScopes(t, tc.body, emptyList, 200)
			res, err := c.Collect(t.Context(), cfg)
			require.NoError(t, err)
			require.False(t, res.Partial)
			for _, a := range res.Assets {
				switch a.Type {
				case "cloudflare_access_app":
					require.Equal(t, tc.unobserved, a.Metadata["routing_unobserved"] == "true")
				case "dns_record":
					a.Metadata["proxied"] = "true"
				}
			}
			apps := accessApps(res.Assets)
			cov, _ := hostCoverage("www.example.test", apps, accessEvidence{complete: true})
			require.Equal(t, tc.coverage, cov)
		})
	}
}
