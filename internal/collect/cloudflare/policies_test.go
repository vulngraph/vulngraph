package cloudflare

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const policyAppID = "22461e52-70e6-41b8-8dda-09100a723267"

const twoPolicies = `{"success":true,"result":[` +
	`{"id":"44444444-4444-4444-4444-444444444444","name":"Public health","decision":"bypass","precedence":2,"include":[{"everyone":{}}],"exclude":[],"require":[]},` +
	`{"id":"33333333-3333-3333-3333-333333333333","name":"Staff","decision":"allow","precedence":1,"include":[{"email":{"email":"person@example.test"}},{"saml":{"attribute_name":"x"}}],"exclude":[{"ip":{"ip":"192.0.2.1/32"}}],"require":[{"certificate":{}}],"approval_required":true,"approval_groups":[{"email_addresses":["private@example.test"]}]}` +
	`],"result_info":{"count":2,"page":1,"total_count":2,"total_pages":1}}`

func policyApps(t *testing.T, policies func() *http.Response, appExtra string) (*Collector, map[string]string) {
	t.Helper()
	c, cfg, _ := fixture(t, account, page(1, 1, 1, strings.Repeat("a", 32), "CNAME", "origin.test"))
	dns := c.client.Transport
	cfg["include_access_apps"] = "true"
	apps := strings.Replace(accessPage, `"type":"self_hosted",`, `"type":"self_hosted",`+appExtra, 1)
	c.client.Transport = transport(func(r *http.Request) (*http.Response, error) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/client/v4/accounts/"):
			return response(200, emptyList), nil
		case strings.HasSuffix(r.URL.Path, "/policies"):
			require.Equal(t, "/client/v4/zones/"+zoneID+"/access/apps/"+policyAppID+"/policies", r.URL.Path)
			return policies(), nil
		case strings.Contains(r.URL.Path, "/access/apps"):
			return response(200, apps), nil
		}
		return dns.RoundTrip(r)
	})
	return c, cfg
}

func TestAccessPoliciesStoredInPrecedenceOrderWithoutSelectorValues(t *testing.T) {
	c, cfg := policyApps(t, func() *http.Response { return response(200, twoPolicies) }, "")
	res, err := c.Collect(t.Context(), cfg)
	require.NoError(t, err)
	require.False(t, res.Partial)
	got := res.Assets[2].Metadata["policies"]
	require.JSONEq(t, `[
	 {"id":"33333333-3333-3333-3333-333333333333","name":"Staff","decision":"allow","precedence":1,"include":["email","unmodeled"],"exclude":["ip"],"require":["certificate"]},
	 {"id":"44444444-4444-4444-4444-444444444444","name":"Public health","decision":"bypass","precedence":2,"include":["everyone"],"exclude":[],"require":[]}]`, got)
	for _, secret := range []string{"person@example.test", "private@example.test", "192.0.2.1"} {
		require.NotContains(t, got, secret)
	}
}

func TestAccessPolicyReadFailureIsPartialAndUnknown(t *testing.T) {
	for name, body := range map[string]func() *http.Response{
		"denied": func() *http.Response { return response(403, "denied") },
		"no decision": func() *http.Response {
			return response(200, strings.Replace(twoPolicies, `"decision":"bypass"`, `"decision":""`, 1))
		},
		"unrecognised decision": func() *http.Response {
			return response(200, strings.Replace(twoPolicies, `"decision":"bypass"`, `"decision":"service_auth"`, 1))
		},
		"missing include": func() *http.Response {
			return response(200, strings.Replace(twoPolicies, `"include":[{"everyone":{}}],`, ``, 1))
		},
		"empty include": func() *http.Response {
			return response(200, strings.Replace(twoPolicies, `"include":[{"everyone":{}}]`, `"include":[]`, 1))
		},
		"short count": func() *http.Response {
			return response(200, strings.Replace(twoPolicies, `"total_count":2`, `"total_count":3`, 1))
		},
	} {
		t.Run(name, func(t *testing.T) {
			c, cfg := policyApps(t, body, "")
			res, err := c.Collect(t.Context(), cfg)
			require.NoError(t, err)
			require.True(t, res.Partial)
			require.Len(t, res.Assets, 3)
			require.NotContains(t, res.Assets[2].Metadata, "policies", "an unread list is absent, never empty")
		})
	}
}

func TestAccessEmptyPolicyListIsObserved(t *testing.T) {
	empty := `{"success":true,"result":[],"result_info":{"count":0,"page":1,"total_count":0,"total_pages":0}}`
	c, cfg := policyApps(t, func() *http.Response { return response(200, empty) }, "")
	res, err := c.Collect(t.Context(), cfg)
	require.NoError(t, err)
	require.False(t, res.Partial)
	require.Equal(t, "[]", res.Assets[2].Metadata["policies"])
}

// An application that lists policies of its own while the policy read returns
// none was not observed completely.
func TestAccessPolicyCountMismatchWithApplicationIsUnknown(t *testing.T) {
	empty := `{"success":true,"result":[],"result_info":{"count":0,"page":1,"total_count":0,"total_pages":0}}`
	c, cfg := policyApps(t, func() *http.Response { return response(200, empty) }, `"policies":["33333333-3333-3333-3333-333333333333"],`)
	res, err := c.Collect(t.Context(), cfg)
	require.NoError(t, err)
	require.True(t, res.Partial)
	require.NotContains(t, res.Assets[2].Metadata, "policies")
}
