package cloudflare

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// Project only routing configuration. The list response may also contain IdP
// or OAuth configuration that does not belong in asset metadata.
type accessApplication struct {
	ID, Name, Type, Domain string
	SelfHostedDomains      []string `json:"self_hosted_domains"`
	Destinations           *[]publicDestination
}
type publicDestination struct {
	Type      string `json:"type"`
	URI       string `json:"uri"`
	Overrides []struct {
		Behavior    string `json:"behavior"`
		PathPattern string `json:"path_pattern"`
	} `json:"overrides,omitempty"`
}

func (c *Collector) accessApplications(ctx context.Context, account, zone, token string, now time.Time) ([]asset.Asset, error) {
	var apps []asset.Asset
	seen := map[string]bool{}
	total := -1
	for page := 1; page <= 10000; page++ {
		path := fmt.Sprintf("/zones/%s/access/apps?page=%d&per_page=100", zone, page)
		rows, info, err := read[[]accessApplication](ctx, c, path, token)
		if err != nil {
			return nil, err
		}
		if !validPage(info, page, len(rows), total) {
			return nil, fmt.Errorf("cloudflare: inconsistent Access application pagination on page %d", page)
		}
		total = *info.Total
		for _, row := range rows {
			id, err := uuid.Parse(row.ID)
			if err != nil || seen[id.String()] || row.Type == "" {
				return nil, fmt.Errorf("cloudflare: invalid or repeated Access application")
			}
			seen[id.String()] = true
			if row.Type != "self_hosted" {
				continue
			}
			if row.Name == "" {
				return nil, fmt.Errorf("cloudflare: missing self-hosted application name")
			}
			routes := []publicDestination{}
			if row.Destinations != nil {
				for _, dest := range *row.Destinations {
					if dest.Type == "public" {
						if dest.URI == "" {
							return nil, fmt.Errorf("cloudflare: public Access destination has no URI")
						}
						routes = append(routes, dest)
					}
				}
			} else {
				domains := row.SelfHostedDomains
				if len(domains) == 0 && row.Domain != "" {
					domains = []string{row.Domain}
				}
				for _, domain := range domains {
					routes = append(routes, publicDestination{Type: "public", URI: domain})
				}
			}
			raw, err := json.Marshal(routes)
			if err != nil {
				return nil, fmt.Errorf("encode public destinations: %w", err)
			}
			apps = append(apps, asset.Asset{ID: "cloudflare:access_app:" + zone + ":" + id.String(), Name: row.Name, Type: "cloudflare_access_app", Provider: asset.ProviderCloudflare, AccountID: account, Region: "global", DiscoveredAt: now, LastSeen: now, Metadata: map[string]string{"zone_id": zone, "application_id": id.String(), "public_destinations": string(raw)}})
		}
		if page >= *info.Pages {
			if len(seen) != total {
				return nil, fmt.Errorf("cloudflare: incomplete Access application list")
			}
			return apps, nil
		}
		if len(rows) == 0 {
			return nil, fmt.Errorf("cloudflare: empty intermediate Access application page")
		}
	}
	return nil, fmt.Errorf("cloudflare: Access application page limit exceeded")
}
