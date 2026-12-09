package cloudflare

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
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
