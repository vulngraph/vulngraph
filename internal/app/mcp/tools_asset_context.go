package mcp

import (
	"cmp"
	"slices"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// get_asset_context's embedded lists are bounded so one asset's context fits
// under maxResultBytes: a container image reaches every package it runs.
const (
	// maxContextReachable bounds the reachable list; blast_radius counts them all.
	maxContextReachable = 25
	// maxContextLocationImages bounds the images in the locations block; its
	// truncated flag says when more exist.
	maxContextLocationImages = 20
)

// assetDetail is an asset on the get_asset_context wire: the snake_case keys of
// GET /api/assets/{id}, never the domain struct. first_discovered_at is null
// when the first observation is unknown.
type assetDetail struct {
	ID                string            `json:"id"`
	Name              string            `json:"name"`
	Type              string            `json:"type"`
	Provider          string            `json:"provider"`
	Region            string            `json:"region"`
	AccountID         string            `json:"account_id,omitempty"`
	Endpoint          string            `json:"endpoint,omitempty"`
	PublicIP          string            `json:"public_ip,omitempty"`
	PrivateIP         string            `json:"private_ip,omitempty"`
	Domain            string            `json:"domain,omitempty"`
	RiskScore         uint8             `json:"risk_score"`
	Environment       asset.Environment `json:"environment"`
	EnvironmentSource string            `json:"environment_source"`
	Tags              map[string]string `json:"tags,omitempty"`
	Metadata          map[string]string `json:"metadata,omitempty"`
	LastSeen          time.Time         `json:"last_seen"`
	FirstDiscoveredAt *time.Time        `json:"first_discovered_at"`
}

func newAssetDetail(a asset.Asset) assetDetail {
	env := asset.ClassifyEnvironment(a)
	var first *time.Time
	if !a.FirstDiscoveredAt.IsZero() && a.FirstDiscoveredAt.Year() > 2000 {
		first = &a.FirstDiscoveredAt
	}
	return assetDetail{
		ID: a.ID, Name: a.Name, Type: a.Type, Provider: string(a.Provider), Region: a.Region,
		AccountID: a.AccountID, Endpoint: a.Endpoint, PublicIP: a.PublicIP, PrivateIP: a.PrivateIP, Domain: a.Domain,
		RiskScore: a.RiskScore, Environment: env.Env, EnvironmentSource: env.Source,
		Tags: a.Tags, Metadata: a.Metadata, LastSeen: a.LastSeen, FirstDiscoveredAt: first,
	}
}

// reachableAsset is one entry of the reachable list: enough to name the asset
// and ask get_asset_context for the rest.
type reachableAsset struct {
	ID        string `json:"id"`
	Name      string `json:"name,omitempty"`
	Type      string `json:"type,omitempty"`
	Provider  string `json:"provider,omitempty"`
	AccountID string `json:"account_id,omitempty"`
	RiskScore uint8  `json:"risk_score"`
}

// boundReachable returns the highest-risk reachable assets, at most
// maxContextReachable, and whether any were left out. The walk order breaks ties.
func boundReachable(reachable []asset.Asset) ([]reachableAsset, bool) {
	sorted := slices.Clone(reachable)
	slices.SortStableFunc(sorted, func(a, b asset.Asset) int { return cmp.Compare(b.RiskScore, a.RiskScore) })
	shown := sorted[:min(len(sorted), maxContextReachable)]
	out := make([]reachableAsset, len(shown))
	for i, a := range shown {
		out[i] = reachableAsset{ID: a.ID, Name: a.Name, Type: a.Type, Provider: string(a.Provider), AccountID: a.AccountID, RiskScore: a.RiskScore}
	}
	return out, len(reachable) > len(shown)
}
