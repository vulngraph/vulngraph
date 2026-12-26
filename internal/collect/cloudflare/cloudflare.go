// Package cloudflare reads DNS inventory for an explicitly configured zone.
package cloudflare

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/pkg/safenet"
)

const apiOrigin = "https://api.cloudflare.com/client/v4"

var identifier = regexp.MustCompile("^[a-f0-9]{32}$")

type Collector struct{ client *http.Client }

func New() *Collector {
	c := safenet.New(30 * time.Second)
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Collector{client: c}
}

type zone struct {
	ID, Name string
	Account  struct{ ID string }
}
type record struct {
	ID, Name, Type, Content string
	Proxied                 *bool
	TTL                     int
}
type pagination struct {
	Page, Count *int
	Total       *int `json:"total_count"`
	Pages       *int `json:"total_pages"`
}

func read[T any](ctx context.Context, c *Collector, path, token string) (T, *pagination, error) {
	var empty T
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiOrigin+path, nil)
	if err != nil {
		return empty, nil, fmt.Errorf("cloudflare: request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := c.client.Do(req)
	if err != nil {
		return empty, nil, fmt.Errorf("cloudflare: API read: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return empty, nil, fmt.Errorf("cloudflare: API returned HTTP %d", resp.StatusCode)
	}
	const maxBytes = 8 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return empty, nil, fmt.Errorf("read Cloudflare response: %w", err)
	}
	if len(body) > maxBytes {
		return empty, nil, fmt.Errorf("cloudflare: response exceeds %d bytes", maxBytes)
	}
	var envelope struct {
		Success bool
		Result  *T
		Info    *pagination `json:"result_info"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return empty, nil, fmt.Errorf("decode Cloudflare response: %w", err)
	}
	if !envelope.Success || envelope.Result == nil {
		return empty, nil, fmt.Errorf("cloudflare: returned incomplete result")
	}
	return *envelope.Result, envelope.Info, nil
}

func validPage(info *pagination, page, count, total int) bool {
	if info == nil || info.Page == nil || info.Pages == nil || info.Count == nil || info.Total == nil {
		return false
	}
	return *info.Page == page && *info.Count == count && count <= 100 &&
		*info.Total >= count && *info.Pages >= 0 && (page <= *info.Pages || *info.Total == 0) &&
		(total < 0 || total == *info.Total)
}

func (c *Collector) Collect(ctx context.Context, cfg map[string]string) (collect.Result, error) {
	account, token := cfg["account_id"], cfg["api_token"]
	if !identifier.MatchString(account) || token == "" {
		return collect.Result{}, fmt.Errorf("cloudflare: requires account_id and api_token")
	}
	allZones, err := discoveryMode(cfg)
	if err != nil {
		return collect.Result{}, err
	}
	zones, err := c.scopeZones(ctx, cfg, account, token, allZones)
	if err != nil {
		return collect.Result{}, err
	}
	now := time.Now()
	res := collect.Result{}
	for _, z := range zones {
		zoneAsset := asset.Asset{ID: "cloudflare:zone:" + z.ID, Type: "dns_zone", Name: z.Name, Domain: z.Name, Provider: asset.ProviderCloudflare, AccountID: account, Region: "global", LastSeen: now, DiscoveredAt: now,
			Metadata: map[string]string{asset.MetaRecordsRead: asset.RecordsReadComplete}}
		records, edges, err := c.dnsRecords(ctx, z, account, token, now, zoneAsset.ID)
		if err != nil {
			if !allZones || ctx.Err() != nil {
				return collect.Result{}, err
			}
			// One zone's failed DNS read must not hide the others. Partial keeps
			// the sync from retiring anything absent from this sweep.
			zoneAsset.Metadata[asset.MetaRecordsRead] = asset.RecordsReadPartial
			res.Assets = append(res.Assets, zoneAsset)
			res.Partial = true
			continue
		}
		res.Assets = append(res.Assets, zoneAsset)
		res.Assets = append(res.Assets, records...)
		res.Edges = append(res.Edges, edges...)
	}
	if err := c.collectOptional(ctx, cfg, account, zones, allZones, token, now, &res); err != nil {
		return collect.Result{}, err
	}
	return res, nil
}

// dnsRecords reads every DNS record of one zone. Any inconsistency fails the
// zone: a partly read zone is never returned.
func (c *Collector) dnsRecords(ctx context.Context, z zone, account, token string, now time.Time, zoneAssetID string) ([]asset.Asset, []asset.Edge, error) {
	path := "/zones/" + z.ID
	var assets []asset.Asset
	var edges []asset.Edge
	seen := map[string]bool{}
	total := -1
	for page := 1; page <= 10000; page++ {
		args := url.Values{"page": {strconv.Itoa(page)}, "per_page": {"100"}, "order": {"name"}}
		rows, info, err := read[[]record](ctx, c, path+"/dns_records?"+args.Encode(), token)
		if err != nil {
			return nil, nil, err
		}
		if !validPage(info, page, len(rows), total) {
			return nil, nil, fmt.Errorf("inconsistent Cloudflare DNS pagination on page %d", page)
		}
		total = *info.Total
		for _, r := range rows {
			if !identifier.MatchString(r.ID) || r.Name == "" || r.Type == "" || r.TTL <= 0 || seen[r.ID] {
				return nil, nil, fmt.Errorf("invalid or duplicate Cloudflare DNS record on page %d", page)
			}
			seen[r.ID] = true
			id := "cloudflare:record:" + z.ID + ":" + r.ID
			m := map[string]string{"zone_id": z.ID, "zone_name": z.Name, "type": r.Type, "ttl": strconv.Itoa(r.TTL)}
			if r.Proxied != nil {
				m["proxied"] = strconv.FormatBool(*r.Proxied)
			}
			switch r.Type {
			case "A", "AAAA", "CNAME", "NS", "MX":
				m["values"] = r.Content
			}
			assets = append(assets, asset.Asset{ID: id, Name: r.Name, Domain: r.Name, Type: "dns_record", Provider: asset.ProviderCloudflare, AccountID: account, Region: "global", Metadata: m, LastSeen: now, DiscoveredAt: now})
			edges = append(edges, asset.Edge{SrcID: id, SrcType: "dns_record", DstID: zoneAssetID, DstType: "dns_zone", EdgeType: "member_of_zone"})
		}
		if page >= *info.Pages {
			if len(seen) != total {
				return nil, nil, fmt.Errorf("cloudflare: DNS enumeration ended after %d of %d records", len(seen), total)
			}
			return assets, edges, nil
		}
		if len(rows) == 0 {
			return nil, nil, fmt.Errorf("empty intermediate Cloudflare DNS page %d", page)
		}
	}
	return nil, nil, fmt.Errorf("cloudflare: DNS page limit exceeded")
}

func enabled(cfg map[string]string, key string) (bool, error) {
	switch cfg[key] {
	case "", "false":
		return false, nil
	case "true":
		return true, nil
	}
	return false, fmt.Errorf("cloudflare: %s must be true or false", key)
}

// collectOptional adds the Access applications and tunnels the connector
// opted into. A denied or failed list fails the sync, except that in account
// discovery one zone's failed Access list, and in every mode a failed
// account-level list, marks the sync partial. A denied read of one
// application's policies or one tunnel's configuration marks it partial.
func (c *Collector) collectOptional(ctx context.Context, cfg map[string]string, account string, zones []zone, allZones bool, token string, now time.Time, res *collect.Result) error {
	access, err := enabled(cfg, "include_access_apps")
	if err != nil {
		return err
	}
	tunnels, err := enabled(cfg, "include_tunnels")
	if err != nil {
		return err
	}
	evidence := accessEvidence{complete: true}
	if access {
		known := map[string]bool{}
		scopes := make([]accessScope, 0, len(zones)+1)
		for _, z := range zones {
			scopes = append(scopes, accessScope{path: "/zones/" + z.ID, id: z.ID, zone: true})
		}
		scopes = append(scopes, accessScope{path: "/accounts/" + account, id: account})
		zoneListFailed := false
		for _, scope := range scopes {
			if !scope.zone && zoneListFailed {
				// An application the zone list could not show must not be stored
				// under the account id: the next sync would store it again under
				// its zone id and leave two assets.
				res.Partial, evidence.complete = true, false
				continue
			}
			read, err := c.accessApplications(ctx, scope, account, token, now, known)
			if err != nil {
				// A zone list fails the sync unless account discovery can skip the
				// zone. The account list is a permission connectors configured
				// before it existed were never given, so it only marks the sync partial.
				if ctx.Err() != nil || (scope.zone && !allZones) {
					return err
				}
				res.Partial, evidence.complete = true, false
				zoneListFailed = zoneListFailed || scope.zone
				continue
			}
			res.Assets = append(res.Assets, read.apps...)
			res.Partial = res.Partial || read.partial
			evidence.complete = evidence.complete && !read.partial
			evidence.unmodeled = evidence.unmodeled || read.unmodeled
		}
	}
	if tunnels {
		found, partial, err := c.tunnels(ctx, account, token, now)
		if err != nil {
			return err
		}
		res.Assets = append(res.Assets, found...)
		res.Edges = append(res.Edges, tunnelEdges(res.Assets, found)...)
		res.Partial = res.Partial || partial
	}
	if access {
		joinAccessCoverage(res.Assets, evidence)
	}
	return nil
}
