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
	SelfHostedDomains      *[]string `json:"self_hosted_domains"`
	Destinations           *[]publicDestination
	Policies               *[]json.RawMessage
}
type publicDestination struct {
	Type      string `json:"type"`
	URI       string `json:"uri"`
	Overrides []struct {
		Behavior    string `json:"behavior"`
		PathPattern string `json:"path_pattern"`
	} `json:"overrides,omitempty"`
}

// accessScope is where Access applications are listed: one zone, or the
// account. Applications created at account level are not in any zone's list.
type accessScope struct {
	path string // "/zones/<id>" or "/accounts/<id>"
	id   string
	zone bool
}

// accessRead is what one scope's applications list produced.
type accessRead struct {
	apps    []asset.Asset
	partial bool
	// unmodeled is set when the list holds an application of a kind that can
	// secure a hostname (ssh, vnc, rdp, ...) but is not read here, so a hostname
	// absent from every destination may still be behind it.
	unmodeled bool
}

// hostlessAppTypes secure no hostname, so skipping them loses no coverage.
var hostlessAppTypes = map[string]bool{"saas": true, "bookmark": true, "app_launcher": true, "warp": true, "dash_sso": true}

// accessApplications lists one scope's self-hosted applications. known holds
// the ids already read from other scopes. This scope's ids are added to it only
// when the whole list was read, so a failed list never hides an application from
// the next scope. An application is kept at the scope that listed it first, so
// zone-level asset ids never change.
func (c *Collector) accessApplications(ctx context.Context, scope accessScope, account, token string, now time.Time, known map[string]bool) (accessRead, error) {
	var out accessRead
	seen := map[string]bool{}
	mine := map[string]bool{}
	total := -1
	for page := 1; page <= 10000; page++ {
		path := fmt.Sprintf("%s/access/apps?page=%d&per_page=100", scope.path, page)
		rows, info, err := read[[]accessApplication](ctx, c, path, token)
		if err != nil {
			return accessRead{}, err
		}
		if !validPage(info, page, len(rows), total) {
			return accessRead{}, fmt.Errorf("cloudflare: inconsistent Access application pagination on page %d", page)
		}
		total = *info.Total
		for _, row := range rows {
			id, err := uuid.Parse(row.ID)
			if err != nil || seen[id.String()] || row.Type == "" {
				return accessRead{}, fmt.Errorf("cloudflare: invalid or repeated Access application")
			}
			seen[id.String()] = true
			if row.Type != "self_hosted" {
				out.unmodeled = out.unmodeled || !hostlessAppTypes[row.Type]
				continue
			}
			if known[id.String()] {
				continue
			}
			mine[id.String()] = true
			if row.Name == "" {
				return accessRead{}, fmt.Errorf("cloudflare: missing self-hosted application name")
			}
			routes := []publicDestination{}
			if row.Destinations != nil {
				for _, dest := range *row.Destinations {
					if dest.Type == "public" {
						if dest.URI == "" {
							return accessRead{}, fmt.Errorf("cloudflare: public Access destination has no URI")
						}
						routes = append(routes, dest)
					}
				}
			} else {
				var domains []string
				if row.SelfHostedDomains != nil {
					domains = *row.SelfHostedDomains
				}
				if len(domains) == 0 && row.Domain != "" {
					domains = []string{row.Domain}
				}
				for _, domain := range domains {
					routes = append(routes, publicDestination{Type: "public", URI: domain})
				}
			}
			routingObserved := row.Destinations != nil || row.SelfHostedDomains != nil || row.Domain != ""
			raw, err := json.Marshal(routes)
			if err != nil {
				return accessRead{}, fmt.Errorf("encode public destinations: %w", err)
			}
			meta := map[string]string{"application_id": id.String(), "public_destinations": string(raw)}
			if !routingObserved {
				meta["routing_unobserved"] = "true"
			}
			if scope.zone {
				meta["zone_id"] = scope.id
			} else {
				meta["scope"] = "account"
			}
			policies, err := c.accessPolicies(ctx, scope.path, id.String(), token, row.Policies)
			if err != nil {
				if ctx.Err() != nil {
					return accessRead{}, fmt.Errorf("cloudflare: Access policies: %w", ctx.Err())
				}
				out.partial = true
			} else {
				meta["policies"] = policies
			}
			out.apps = append(out.apps, asset.Asset{ID: "cloudflare:access_app:" + scope.id + ":" + id.String(), Name: row.Name, Type: "cloudflare_access_app", Provider: asset.ProviderCloudflare, AccountID: account, Region: "global", DiscoveredAt: now, LastSeen: now, Metadata: meta})
		}
		if page >= *info.Pages {
			if len(seen) != total {
				return accessRead{}, fmt.Errorf("cloudflare: incomplete Access application list")
			}
			for id := range mine {
				known[id] = true
			}
			return out, nil
		}
		if len(rows) == 0 {
			return accessRead{}, fmt.Errorf("cloudflare: empty intermediate Access application page")
		}
	}
	return accessRead{}, fmt.Errorf("cloudflare: Access application page limit exceeded")
}
