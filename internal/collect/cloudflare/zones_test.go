package cloudflare

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const otherZoneID = "33333333333333333333333333333333"

func zoneRow(id, name, owner string) string {
	return fmt.Sprintf(`{"id":"%s","name":"%s","account":{"id":"%s"}}`, id, name, owner)
}

func zoneList(rows ...string) string {
	return fmt.Sprintf(`{"success":true,"result":[%s],"result_info":{"count":%d,"page":1,"per_page":50,"total_count":%d,"total_pages":1}}`, strings.Join(rows, ","), len(rows), len(rows))
}

// accountCollector serves a zone list and, per zone, either a DNS page or a
// failure. dnsFail names the zones whose DNS read returns 403.
func accountCollector(t *testing.T, list string, dnsFail map[string]bool) (*Collector, map[string]string) {
	t.Helper()
	c := New()
	c.client.Transport = transport(func(r *http.Request) (*http.Response, error) {
		require.Equal(t, "Bearer secret", r.Header.Get("Authorization"))
		switch {
		case r.URL.Path == "/client/v4/zones":
			require.Equal(t, account, r.URL.Query().Get("account.id"))
			require.Equal(t, "50", r.URL.Query().Get("per_page"))
			if list == "denied" {
				return response(403, "denied"), nil
			}
			return response(200, list), nil
		case strings.HasSuffix(r.URL.Path, "/dns_records"):
			zone := strings.Split(r.URL.Path, "/")[4]
			if dnsFail[zone] {
				return response(403, "denied"), nil
			}
			return response(200, page(1, 1, 1, strings.Repeat(zone[:1], 32), "A", "192.0.2.1")), nil
		}
		t.Fatalf("unexpected request %s", r.URL)
		return nil, nil
	})
	return c, map[string]string{"account_id": account, "discovery_mode": "account", "api_token": "secret"}
}

func ids(res []string) map[string]bool {
	out := map[string]bool{}
	for _, id := range res {
		out[id] = true
	}
	return out
}

func TestAccountDiscoveryReadsEveryZone(t *testing.T) {
	c, cfg := accountCollector(t, zoneList(zoneRow(zoneID, "a.test", account), zoneRow(otherZoneID, "b.test", account)), nil)
	res, err := c.Collect(t.Context(), cfg)
	require.NoError(t, err)
	require.False(t, res.Partial)
	require.Len(t, res.Assets, 4)
	require.Len(t, res.Edges, 2)
	var got []string
	for _, a := range res.Assets {
		got = append(got, a.ID)
	}

	single, singleCfg, _ := fixture(t, account, page(1, 1, 1, strings.Repeat("2", 32), "A", "192.0.2.1"))
	one, err := single.Collect(t.Context(), singleCfg)
	require.NoError(t, err)
	for _, a := range one.Assets {
		require.True(t, ids(got)[a.ID], "single-zone asset id %s is unchanged in account discovery", a.ID)
	}
}

func TestAccountDiscoveryFailedZoneIsPartialNotFatal(t *testing.T) {
	c, cfg := accountCollector(t, zoneList(zoneRow(zoneID, "a.test", account), zoneRow(otherZoneID, "b.test", account)), map[string]bool{otherZoneID: true})
	res, err := c.Collect(t.Context(), cfg)
	require.NoError(t, err)
	require.True(t, res.Partial)
	var records, zones []string
	for _, a := range res.Assets {
		if a.Type == "dns_record" {
			records = append(records, a.ID)
		} else {
			zones = append(zones, a.ID)
		}
	}
	require.Len(t, records, 1)
	require.Contains(t, records[0], zoneID)
	require.ElementsMatch(t, []string{"cloudflare:zone:" + zoneID, "cloudflare:zone:" + otherZoneID}, zones)
	require.Len(t, res.Edges, 1)
	require.Empty(t, res.CompletedEnumerations, "a partial multi-zone sync proves no scope complete")
}

func TestAccountDiscoveryRefusals(t *testing.T) {
	for name, tc := range map[string]struct {
		list  string
		patch func(map[string]string)
	}{
		"list denied":     {"denied", nil},
		"no zones":        {zoneList(), nil},
		"foreign zone":    {zoneList(zoneRow(zoneID, "a.test", zoneID)), nil},
		"repeated zone":   {zoneList(zoneRow(zoneID, "a.test", account), zoneRow(zoneID, "a.test", account)), nil},
		"zone_id too":     {zoneList(zoneRow(zoneID, "a.test", account)), func(m map[string]string) { m["zone_id"] = zoneID }},
		"unknown mode":    {zoneList(zoneRow(zoneID, "a.test", account)), func(m map[string]string) { m["discovery_mode"] = "all" }},
		"zone mode no id": {zoneList(zoneRow(zoneID, "a.test", account)), func(m map[string]string) { m["discovery_mode"] = "zone" }},
	} {
		t.Run(name, func(t *testing.T) {
			c, cfg := accountCollector(t, tc.list, nil)
			if tc.patch != nil {
				tc.patch(cfg)
			}
			res, err := c.Collect(t.Context(), cfg)
			require.Error(t, err)
			require.NotContains(t, err.Error(), "denied")
			require.Empty(t, res.Assets)
		})
	}
}
