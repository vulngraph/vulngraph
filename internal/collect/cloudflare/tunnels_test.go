package cloudflare

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const (
	tunnelA = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
	tunnelB = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
	tunnelC = "cccccccc-cccc-cccc-cccc-cccccccccccc"
)

const tunnelList = `{"success":true,"result":[` +
	`{"id":"` + tunnelA + `","name":"web","status":"healthy","config_src":"cloudflare","connections":[{"origin_ip":"198.51.100.1"}]},` +
	`{"id":"` + tunnelB + `","name":"edge","status":"down","config_src":"local"},` +
	`{"id":"` + tunnelC + `","name":"old","status":"inactive","config_src":"cloudflare","deleted_at":"2020-01-01T00:00:00Z"}` +
	`],"result_info":{"count":3,"page":1,"per_page":100,"total_count":3}}`

const tunnelConfigBody = `{"success":true,"result":{"tunnel_id":"` + tunnelA + `","config":{"ingress":[` +
	`{"hostname":"app.example.test","path":"/api","service":"http://user:pass@localhost:8080","originRequest":{"caPool":"/x"}},` +
	`{"service":"http_status:404"}]}}}`

func tunnelCollector(t *testing.T, content, configBody string, configCode int) (*Collector, map[string]string) {
	t.Helper()
	c, cfg, _ := fixture(t, account, page(1, 1, 1, strings.Repeat("a", 32), "CNAME", content))
	dns := c.client.Transport
	cfg["include_tunnels"] = "true"
	c.client.Transport = transport(func(r *http.Request) (*http.Response, error) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/cfd_tunnel"):
			require.Equal(t, "/client/v4/accounts/"+account+"/cfd_tunnel", r.URL.Path)
			require.Equal(t, "false", r.URL.Query().Get("is_deleted"))
			return response(200, tunnelList), nil
		case strings.HasSuffix(r.URL.Path, "/configurations"):
			require.Contains(t, r.URL.Path, tunnelA, "a locally managed tunnel's configuration is not requested")
			return response(configCode, configBody), nil
		}
		return dns.RoundTrip(r)
	})
	return c, cfg
}

func TestTunnelsInventoryIngressAndDNSLink(t *testing.T) {
	c, cfg := tunnelCollector(t, strings.ToUpper(tunnelA)+".cfargotunnel.com.", tunnelConfigBody, 200)
	res, err := c.Collect(t.Context(), cfg)
	require.NoError(t, err)
	require.False(t, res.Partial)
	require.Len(t, res.Assets, 4, "zone, record and two live tunnels")
	web, edge := res.Assets[2], res.Assets[3]
	require.Equal(t, "cloudflare_tunnel", web.Type)
	require.Equal(t, "cloudflare:tunnel:"+account+":"+tunnelA, web.ID)
	require.Equal(t, "healthy", web.Metadata["status"])
	require.JSONEq(t, `[{"hostname":"app.example.test","path":"/api","service":"http://localhost:8080"},{"service":"http_status:404"}]`, web.Metadata["ingress"])
	require.NotContains(t, web.Metadata, "origin_ip")
	require.NotContains(t, web.Metadata["ingress"], "pass")
	require.NotContains(t, edge.Metadata, "ingress", "a locally managed tunnel's ingress is not available")
	require.Equal(t, "local", edge.Metadata["config_src"])
	require.Len(t, res.Edges, 2)
	link := res.Edges[1]
	require.Equal(t, "dns_points_to", link.EdgeType)
	require.Equal(t, res.Assets[1].ID, link.SrcID)
	require.Equal(t, web.ID, link.DstID)
}

func TestTunnelConfigurationDeniedIsPartialWithoutIngress(t *testing.T) {
	c, cfg := tunnelCollector(t, "origin.test", "denied", 403)
	res, err := c.Collect(t.Context(), cfg)
	require.NoError(t, err)
	require.True(t, res.Partial)
	require.NotContains(t, res.Assets[2].Metadata, "ingress")
	require.Len(t, res.Edges, 1, "only the zone membership edge")
}

func TestTunnelRecordForUninventoriedTunnelGetsNoEdge(t *testing.T) {
	c, cfg := tunnelCollector(t, tunnelC+".cfargotunnel.com", tunnelConfigBody, 200)
	res, err := c.Collect(t.Context(), cfg)
	require.NoError(t, err)
	require.Len(t, res.Edges, 1)
}

func TestTunnelListDeniedFailsTheSync(t *testing.T) {
	c, cfg, _ := fixture(t, account, page(1, 1, 1, strings.Repeat("a", 32), "CNAME", "origin.test"))
	dns := c.client.Transport
	cfg["include_tunnels"] = "true"
	c.client.Transport = transport(func(r *http.Request) (*http.Response, error) {
		if strings.HasSuffix(r.URL.Path, "/cfd_tunnel") {
			return response(403, "denied"), nil
		}
		return dns.RoundTrip(r)
	})
	_, err := c.Collect(t.Context(), cfg)
	require.Error(t, err)
}

func TestIncludeFlagsMustBeBoolean(t *testing.T) {
	c, cfg, _ := fixture(t, account, page(1, 1, 1, strings.Repeat("a", 32), "CNAME", "origin.test"))
	cfg["include_tunnels"] = "yes"
	_, err := c.Collect(t.Context(), cfg)
	require.ErrorContains(t, err, "include_tunnels must be true or false")
}

func TestTunnelIngressDropsQueryAndFragmentCredentials(t *testing.T) {
	body := strings.Replace(tunnelConfigBody, "http://user:pass@localhost:8080", "https://origin.example.test/app?token=secret#frag", 1)
	c, cfg := tunnelCollector(t, "origin.test", body, 200)
	res, err := c.Collect(t.Context(), cfg)
	require.NoError(t, err)
	require.Contains(t, res.Assets[2].Metadata["ingress"], `"service":"https://origin.example.test/app"`)
	require.NotContains(t, res.Assets[2].Metadata["ingress"], "secret")
}

func TestTunnelConfigurationUnreadShapesArePartial(t *testing.T) {
	for name, body := range map[string]string{
		"no config field":    `{"success":true,"result":{"tunnel_id":"` + tunnelA + `"}}`,
		"unparseable origin": strings.Replace(tunnelConfigBody, "http://user:pass@localhost:8080", "http://user:pa%ss@localhost", 1),
	} {
		t.Run(name, func(t *testing.T) {
			c, cfg := tunnelCollector(t, "origin.test", body, 200)
			res, err := c.Collect(t.Context(), cfg)
			require.NoError(t, err)
			require.True(t, res.Partial)
			require.NotContains(t, res.Assets[2].Metadata, "ingress")
		})
	}
}

func TestTunnelWithNullConfigurationHasObservedEmptyIngress(t *testing.T) {
	c, cfg := tunnelCollector(t, "origin.test", `{"success":true,"result":{"tunnel_id":"`+tunnelA+`","config":null}}`, 200)
	res, err := c.Collect(t.Context(), cfg)
	require.NoError(t, err)
	require.False(t, res.Partial)
	require.Equal(t, "[]", res.Assets[2].Metadata["ingress"])
}
