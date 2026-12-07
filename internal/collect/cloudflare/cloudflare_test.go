package cloudflare

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const account = "11111111111111111111111111111111"
const zoneID = "22222222222222222222222222222222"

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func response(code int, body string) *http.Response {
	return &http.Response{StatusCode: code, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}
}
func fixture(t *testing.T, zoneAccount string, pages ...string) (*Collector, map[string]string, *int) {
	t.Helper()
	calls := 0
	c := New()
	c.client.Transport = transport(func(r *http.Request) (*http.Response, error) {
		require.Equal(t, "https", r.URL.Scheme)
		require.Equal(t, "api.cloudflare.com", r.URL.Host)
		require.Equal(t, http.MethodGet, r.Method)
		require.Equal(t, "Bearer secret", r.Header.Get("Authorization"))
		calls++
		if calls == 1 {
			require.Equal(t, "/client/v4/zones/"+zoneID, r.URL.Path)
			return response(200, fmt.Sprintf(`{"success":true,"result":{"id":"%s","name":"example.test","account":{"id":"%s"}}}`, zoneID, zoneAccount)), nil
		}
		require.Equal(t, "/client/v4/zones/"+zoneID+"/dns_records", r.URL.Path)
		require.Equal(t, fmt.Sprint(calls-1), r.URL.Query().Get("page"))
		require.LessOrEqual(t, calls-1, len(pages))
		if pages[calls-2] == "denied" {
			return response(403, "credential data must not be logged"), nil
		}
		return response(200, pages[calls-2]), nil
	})
	return c, map[string]string{"account_id": account, "zone_id": zoneID, "api_token": "secret"}, &calls
}
func page(n, max, total int, id, kind, value string) string {
	return fmt.Sprintf(`{"success":true,"result":[{"id":"%s","name":"www.example.test","type":"%s","content":"%s","proxied":true,"ttl":1}],"result_info":{"count":1,"page":%d,"total_count":%d,"total_pages":%d}}`, id, kind, value, n, total, max)
}
func TestReadZoneAndDNS(t *testing.T) {
	c, cfg, calls := fixture(t, account, page(1, 2, 2, strings.Repeat("a", 32), "CNAME", "origin.test"), page(2, 2, 2, strings.Repeat("b", 32), "TXT", "keep-private"))
	res, err := c.Collect(t.Context(), cfg)
	require.NoError(t, err)
	require.Equal(t, 3, *calls)
	require.Len(t, res.Assets, 3)
	require.Len(t, res.Edges, 2)
	for i, a := range res.Assets {
		require.Equal(t, account, a.AccountID)
		if i > 0 {
			require.Equal(t, a.ID, res.Edges[i-1].SrcID)
			require.Equal(t, res.Assets[0].ID, res.Edges[i-1].DstID)
			require.Equal(t, "member_of_zone", res.Edges[i-1].EdgeType)
			require.Empty(t, a.PublicIP)
		}
	}
	require.Equal(t, "origin.test", res.Assets[1].Metadata["values"])
	require.Equal(t, "true", res.Assets[1].Metadata["proxied"])
	require.NotContains(t, res.Assets[2].Metadata, "values")
}
func TestIncompleteZoneIsNeverPublished(t *testing.T) {
	first := page(1, 2, 2, strings.Repeat("a", 32), "A", "192.0.2.1")
	for _, tc := range []struct {
		name, owner string
		pages       []string
	}{
		{"other account", zoneID, nil}, {"denied later page", account, []string{first, "denied"}}, {"duplicate page", account, []string{first, page(2, 2, 2, strings.Repeat("a", 32), "A", "192.0.2.1")}}, {"truncated", account, []string{page(1, 1, 2, strings.Repeat("b", 32), "A", "192.0.2.1")}}, {"null", account, []string{`{"success":true,"result":null}`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, cfg, _ := fixture(t, tc.owner, tc.pages...)
			res, err := c.Collect(t.Context(), cfg)
			require.Error(t, err)
			require.NotContains(t, err.Error(), "credential data")
			require.Empty(t, res.Assets)
			require.Empty(t, res.Edges)
		})
	}
}
