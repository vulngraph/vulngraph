package cloudflare

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const onePolicy = `{"success":true,"result":[{"id":"33333333-3333-3333-3333-333333333333","name":"Staff","decision":"allow","precedence":1,"include":[{"email_domain":{"domain":"example.test"}}],"exclude":[],"require":[]}],"result_info":{"count":1,"page":1,"total_count":1,"total_pages":1}}`

const emptyList = `{"success":true,"result":[],"result_info":{"count":0,"page":1,"total_count":0,"total_pages":1}}`

const accessPage = `{"success":true,"result":[{"id":"22461e52-70e6-41b8-8dda-09100a723267","name":"Admin","type":"self_hosted","domain":"old.example.test","oauth_configuration":{"secret":"private-token"},"destinations":[{"type":"public","uri":"admin.example.test","overrides":[{"behavior":"public","path_pattern":"/health/*"}]},{"type":"private","hostname":"internal"}]}],"result_info":{"count":1,"page":1,"total_count":1,"total_pages":1}}`

func TestAccessAppsWithZoneInventory(t *testing.T) {
	for _, mode := range []string{"routes", "denied", "repeat", "legacy", "empty-destinations"} {
		t.Run(mode, func(t *testing.T) {
			c, cfg, _ := fixture(t, account, page(1, 1, 1, strings.Repeat("a", 32), "CNAME", "origin.test"))
			dns := c.client.Transport
			cfg["include_access_apps"] = "true"
			c.client.Transport = transport(func(r *http.Request) (*http.Response, error) {
				if !strings.Contains(r.URL.Path, "/access/apps") {
					return dns.RoundTrip(r)
				}
				if strings.HasPrefix(r.URL.Path, "/client/v4/accounts/") {
					return response(200, emptyList), nil
				}
				if strings.HasSuffix(r.URL.Path, "/policies") {
					return response(200, onePolicy), nil
				}
				require.Equal(t, "/client/v4/zones/"+zoneID+"/access/apps", r.URL.Path)
				require.Equal(t, http.MethodGet, r.Method)
				require.Equal(t, "Bearer secret", r.Header.Get("Authorization"))
				switch mode {
				case "denied":
					return response(403, "potentially private error response"), nil
				case "repeat":
					page := r.URL.Query().Get("page")
					data := strings.ReplaceAll(accessPage, `"page":1`, `"page":`+page)
					return response(200, strings.ReplaceAll(data, `"total_count":1,"total_pages":1`, `"total_count":2,"total_pages":2`)), nil
				case "legacy":
					return response(200, strings.Replace(accessPage, `"destinations":`, `"unused":`, 1)), nil
				case "empty-destinations":
					return response(200, strings.Replace(accessPage, `"destinations":`, `"destinations":[],"unused":`, 1)), nil
				default:
					return response(200, accessPage), nil
				}
			})
			res, err := c.Collect(t.Context(), cfg)
			if mode == "denied" || mode == "repeat" {
				require.Error(t, err)
				require.Empty(t, res.Assets)
				return
			}
			require.NoError(t, err)
			require.Len(t, res.Assets, 3)
			a := res.Assets[2]
			require.Equal(t, "cloudflare_access_app", a.Type)
			require.Equal(t, zoneID, a.Metadata["zone_id"])
			routes := a.Metadata["public_destinations"]
			switch mode {
			case "routes":
				require.JSONEq(t, `[{"type":"public","uri":"admin.example.test","overrides":[{"behavior":"public","path_pattern":"/health/*"}]}]`, routes)
			case "legacy":
				require.JSONEq(t, `[{"type":"public","uri":"old.example.test"}]`, routes)
			case "empty-destinations":
				require.JSONEq(t, "[]", routes)
			}
			require.NotContains(t, a.Metadata, "oauth_configuration")
		})
	}
}
