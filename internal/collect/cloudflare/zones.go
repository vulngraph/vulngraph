package cloudflare

import (
	"context"
	"fmt"
	"net/url"
)

// discoveryMode reports whether the connector reads every zone of the account
// ("account") or the one zone in zone_id (empty or "zone"). The two are
// mutually exclusive so a connector never reads a zone twice.
func discoveryMode(cfg map[string]string) (bool, error) {
	switch cfg["discovery_mode"] {
	case "", "zone":
		if !identifier.MatchString(cfg["zone_id"]) {
			return false, fmt.Errorf("cloudflare: zone discovery requires zone_id")
		}
		return false, nil
	case "account":
		if cfg["zone_id"] != "" {
			return false, fmt.Errorf("cloudflare: account discovery does not take zone_id")
		}
		return true, nil
	}
	return false, fmt.Errorf("cloudflare: discovery_mode must be zone or account")
}

// zonePageSize is the largest page Cloudflare's zone list accepts.
const zonePageSize = 50

// scopeZones returns the zones this sync reads. A zone outside the connector's
// account fails the sync: the token's reach must not widen the scope.
func (c *Collector) scopeZones(ctx context.Context, cfg map[string]string, account, token string, all bool) ([]zone, error) {
	if !all {
		zoneID := cfg["zone_id"]
		z, _, err := read[zone](ctx, c, "/zones/"+zoneID, token)
		if err != nil {
			return nil, err
		}
		if z.ID != zoneID || z.Account.ID != account || z.Name == "" {
			return nil, fmt.Errorf("cloudflare: zone identity differs from connector scope")
		}
		return []zone{z}, nil
	}
	zones, err := readAll[zone](ctx, c, "/zones?"+url.Values{"account.id": {account}}.Encode(), token, zonePageSize)
	if err != nil {
		return nil, fmt.Errorf("cloudflare: list zones: %w", err)
	}
	if len(zones) == 0 {
		return nil, fmt.Errorf("cloudflare: the token lists no zones in the account")
	}
	seen := map[string]bool{}
	for _, z := range zones {
		if !identifier.MatchString(z.ID) || z.Name == "" || z.Account.ID != account || seen[z.ID] {
			return nil, fmt.Errorf("cloudflare: invalid, repeated or foreign zone in the zone list")
		}
		seen[z.ID] = true
	}
	return zones, nil
}
