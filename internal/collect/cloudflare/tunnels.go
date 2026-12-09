package cloudflare

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/vulngraph/vulngraph/internal/app/asset"
)

const tunnelCNAMESuffix = ".cfargotunnel.com"

var tunnelStatuses = map[string]bool{"inactive": true, "degraded": true, "healthy": true, "down": true}

// Only identity, status and configuration source are projected: the list
// response also carries connector addresses that do not belong in inventory.
type tunnel struct {
	ID, Name, Status string
	ConfigSrc        string  `json:"config_src"`
	DeletedAt        *string `json:"deleted_at"`
}

// Config stays raw so a response without the field (not observed) is told
// apart from an explicit null (a tunnel with no configuration yet).
type tunnelConfig struct {
	Config json.RawMessage `json:"config"`
}

type tunnelIngressConfig struct {
	Ingress []struct {
		Hostname string `json:"hostname"`
		Path     string `json:"path"`
		Service  string `json:"service"`
	} `json:"ingress"`
}

// AccessCoverage and AccessApplicationIDs are added by joinAccessCoverage when
// Access applications were collected.
type ingressRule struct {
	Hostname             string   `json:"hostname,omitempty"`
	Path                 string   `json:"path,omitempty"`
	Service              string   `json:"service"`
	AccessCoverage       string   `json:"access_coverage,omitempty"`
	AccessApplicationIDs []string `json:"access_application_ids,omitempty"`
}

// originService keeps the scheme, host and path of an origin URL and drops
// what can carry a credential: userinfo, query and fragment. A URL that does
// not parse is refused rather than stored as given. Services that are not
// URLs (http_status:404, hello_world, a unix socket path) are kept.
func originService(service string) (string, error) {
	if !strings.Contains(service, "://") {
		return service, nil
	}
	u, err := url.Parse(service)
	if err != nil {
		return "", fmt.Errorf("cloudflare: tunnel ingress service is not a URL")
	}
	u.User, u.RawQuery, u.ForceQuery, u.Fragment, u.RawFragment = nil, "", false, "", ""
	return u.String(), nil
}

// tunnels inventories the account's cloudflared tunnels. A remotely managed
// tunnel whose configuration cannot be read is emitted without "ingress" and
// the sync is partial; a locally managed tunnel's ingress lives in a file on
// its host and is not available from the API, so it is also left without
// "ingress" but is not a failed read.
func (c *Collector) tunnels(ctx context.Context, account, token string, now time.Time) ([]asset.Asset, bool, error) {
	rows, err := readAll[tunnel](ctx, c, "/accounts/"+account+"/cfd_tunnel?is_deleted=false", token, 100)
	if err != nil {
		return nil, false, err
	}
	var out []asset.Asset
	partial := false
	seen := map[string]bool{}
	for _, t := range rows {
		id, err := uuid.Parse(t.ID)
		if err != nil || seen[id.String()] || t.Name == "" || !tunnelStatuses[t.Status] {
			return nil, false, fmt.Errorf("cloudflare: invalid or repeated tunnel")
		}
		seen[id.String()] = true
		if t.DeletedAt != nil {
			continue
		}
		meta := map[string]string{"tunnel_id": id.String(), "status": t.Status, "config_src": t.ConfigSrc}
		if t.ConfigSrc == "cloudflare" {
			ingress, err := c.tunnelIngress(ctx, account, id.String(), token)
			switch {
			case err == nil:
				meta["ingress"] = ingress
			case ctx.Err() != nil:
				return nil, false, fmt.Errorf("cloudflare: tunnel configuration: %w", ctx.Err())
			default:
				partial = true
			}
		}
		out = append(out, asset.Asset{ID: "cloudflare:tunnel:" + account + ":" + id.String(), Name: t.Name, Type: "cloudflare_tunnel", Provider: asset.ProviderCloudflare, AccountID: account, Region: "global", Metadata: meta, DiscoveredAt: now, LastSeen: now})
	}
	return out, partial, nil
}

func (c *Collector) tunnelIngress(ctx context.Context, account, id, token string) (string, error) {
	cfg, _, err := read[tunnelConfig](ctx, c, "/accounts/"+account+"/cfd_tunnel/"+id+"/configurations", token)
	if err != nil {
		return "", err
	}
	if len(cfg.Config) == 0 {
		return "", fmt.Errorf("cloudflare: tunnel configuration response has no config")
	}
	var parsed tunnelIngressConfig
	if err := json.Unmarshal(cfg.Config, &parsed); err != nil {
		return "", fmt.Errorf("cloudflare: tunnel configuration: %w", err)
	}
	rules := []ingressRule{}
	for _, r := range parsed.Ingress {
		if r.Service == "" {
			return "", fmt.Errorf("cloudflare: tunnel ingress rule without a service")
		}
		service, err := originService(r.Service)
		if err != nil {
			return "", err
		}
		rules = append(rules, ingressRule{Hostname: r.Hostname, Path: r.Path, Service: service})
	}
	raw, err := json.Marshal(rules)
	if err != nil {
		return "", fmt.Errorf("encode tunnel ingress: %w", err)
	}
	return string(raw), nil
}

// tunnelEdges links each DNS record that CNAMEs to <tunnel-id>.cfargotunnel.com
// to the inventoried tunnel. A record naming a tunnel that was not inventoried
// gets no edge. The edge records DNS configuration only; it does not show the
// origin is reachable from the internet.
func tunnelEdges(all, tunnels []asset.Asset) []asset.Edge {
	byID := map[string]asset.Asset{}
	for _, t := range tunnels {
		byID[t.Metadata["tunnel_id"]] = t
	}
	var edges []asset.Edge
	for _, a := range all {
		if a.Type != "dns_record" || a.Metadata["type"] != "CNAME" {
			continue
		}
		target := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(a.Metadata["values"])), ".")
		id, ok := strings.CutSuffix(target, tunnelCNAMESuffix)
		if !ok {
			continue
		}
		if t, found := byID[id]; found {
			edges = append(edges, asset.Edge{SrcID: a.ID, SrcType: "dns_record", DstID: t.ID, DstType: "cloudflare_tunnel", EdgeType: "dns_points_to"})
		}
	}
	return edges
}
