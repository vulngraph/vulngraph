package mcp

import (
	"context"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/ownerconfig"
)

type contextCoverageHonesty struct {
	ConnectorsKnown bool      `json:"connectors_known"`
	OwnershipKnown  bool      `json:"ownership_known"`
	KubernetesKnown bool      `json:"kubernetes_known"`
	KnowledgeKnown  bool      `json:"knowledge_known"`
	GraphKnown      bool      `json:"graph_known"`
	SnapshotAt      time.Time `json:"snapshot_at"`
	Warnings        []string  `json:"warnings,omitempty"`
}

type contextCoverageResult struct {
	Honesty      contextCoverageHonesty `json:"honesty"`
	Environments any                    `json:"environments"`
	Ownership    any                    `json:"ownership"`
	Kubernetes   any                    `json:"kubernetes"`
	Connectors   any                    `json:"connectors"`
	Knowledge    any                    `json:"knowledge"`
	Graph        any                    `json:"graph"`
}

type contextConnector struct {
	ID            string     `json:"id,omitempty"`
	Name          string     `json:"name,omitempty"`
	Type          string     `json:"type"`
	AccountID     string     `json:"account_id,omitempty"`
	Enabled       bool       `json:"enabled"`
	Health        string     `json:"health"`
	LastSuccessAt *time.Time `json:"last_success_at,omitempty"`
}

type coverageCluster struct {
	ClusterID string `json:"cluster_id"`
	Name      string `json:"name"`
	Type      string `json:"type"`
	AccountID string `json:"account_id"`
	Region    string `json:"region"`
	Covered   bool   `json:"covered"`
	State     string `json:"state"`
	Reason    string `json:"reason,omitempty"`
}

func coverageReason(state asset.ClusterCoverageState) string {
	switch state {
	case asset.ClusterCovered:
		return ""
	case asset.ClusterNoConnector:
		return asset.ReasonNoKubernetesConnector
	case asset.ClusterListingFailed:
		return asset.ReasonListingFailed
	case asset.ClusterConnectorDisabled:
		return asset.ReasonConnectorDisabled
	default:
		return "coverage state unknown"
	}
}

func (h *Handler) registerContextCoverage() {
	h.register(tool{
		Name: "get_context_coverage", Annotations: annRead, defaultMaxBytes: 9500,
		Description: "Report what the connector, inventory, Kubernetes, ownership, knowledge and graph sources actually measured. Read honesty first: false is unmeasured, never absent; limited accounts never receive estate-wide ownership or graph totals, connector names or IDs.",
		InputSchema: objSchema(map[string]any{"account_id": strProp("optional cloud account"), "environment": strProp("optional environment: prod, staging, dev or unknown"), "max_bytes": intProp("JSON payload cap, 2048–102400 bytes")}),
		handler:     h.contextCoverage,
	})
}

func (h *Handler) contextCoverage(ctx context.Context, args map[string]any) (any, error) {
	s, err := parseContextScope(ctx, args, false)
	if err != nil {
		return nil, err
	}
	if err = enumArg(args, "environment", []string{"prod", "staging", "dev", "unknown"}); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	out := contextCoverageResult{Honesty: contextCoverageHonesty{SnapshotAt: now}, Environments: map[string]any{"known": false}, Ownership: map[string]any{"known": false}, Kubernetes: map[string]any{"known": false}, Connectors: map[string]any{"known": false}, Knowledge: map[string]any{"known": false}, Graph: map[string]any{"known": false}}
	if h.assets != nil {
		rows, e := h.assets.List(ctx, asset.Filter{AccountID: s.AccountID, AccountIn: scopeAccounts(ctx), Limit: 100})
		if e == nil {
			counts := map[string]int{}
			for _, a := range rows {
				if !inScope(ctx, a.AccountID) || (s.AccountID != "" && a.AccountID != s.AccountID) {
					continue
				}
				env := string(asset.ClassifyEnvironment(a).Env)
				if s.Environment == "" || env == s.Environment {
					counts[env]++
				}
			}
			out.Environments = map[string]any{"known": true, "counts": counts, "lower_bound": len(rows) >= 100}
		} else {
			out.Honesty.Warnings = append(out.Honesty.Warnings, "inventory environment read failed")
		}
	}
	if h.ownerSettings != nil && scopeAccounts(ctx) == nil {
		st, e := h.ownerSettings.Get(ctx)
		if e == nil {
			v := ownerconfig.NewSettingsResponse(st, h.ownerSettings.EnvTagKeys())
			v.UpdatedBy = ""
			out.Ownership = v
			out.Honesty.OwnershipKnown = true
		}
	}
	if h.clusterCoverage != nil {
		r, e := h.clusterCoverage.ClusterCoverage(ctx)
		if e == nil {
			rows := []coverageCluster{}
			complete := !r.Truncated
			uncovered := 0
			cut := false
			for _, c := range r.Clusters {
				if !inScope(ctx, c.AccountID) || (s.AccountID != "" && c.AccountID != s.AccountID) {
					continue
				}
				if s.Environment != "" {
					if h.assets == nil {
						complete = false
						continue
					}
					a, e := h.assets.GetInventory(ctx, c.ClusterID)
					if e != nil || !inScope(ctx, a.AccountID) || a.AccountID != c.AccountID {
						complete = false
						continue
					}
					if string(asset.ClassifyEnvironment(a).Env) != s.Environment {
						continue
					}
				}
				if !c.Covered() {
					uncovered++
				}
				if len(rows) == 20 {
					cut = true
					continue
				}
				rows = append(rows, coverageCluster{ClusterID: c.ClusterID, Name: c.Name, Type: c.Type, AccountID: c.AccountID, Region: c.Region, Covered: c.Covered(), State: string(c.State), Reason: coverageReason(c.State)})
			}
			section := map[string]any{"known": true, "clusters": rows, "complete": complete && !cut, "clusters_truncated": cut, "clusters_uncovered": uncovered}
			if uncovered > 0 {
				section["guidance"] = "Review Kubernetes connector coverage and enable, connect, or repair the connector for each uncovered cluster."
			}
			out.Kubernetes = section
			out.Honesty.KubernetesKnown = true
		}
	}
	if h.connectors != nil && s.Environment == "" {
		cs, e := h.connectors.List(ctx, false)
		if e == nil {
			filtered := scopeAccounts(ctx) != nil || s.AccountID != ""
			accounts := map[string]string{}
			if filtered {
				accounts, e = h.connectors.AccountsByConnector(ctx)
			}
			if e == nil {
				rows := []contextConnector{}
				cut := false
				for _, c := range cs {
					account := accounts[c.ID]
					if filtered && (account == "" || !inScope(ctx, account) || (s.AccountID != "" && account != s.AccountID)) {
						continue
					}
					row := contextConnector{Type: string(c.Type), AccountID: account, Enabled: c.Enabled, Health: string(c.Health(now)), LastSuccessAt: c.LastSuccessAt}
					if scopeAccounts(ctx) == nil {
						row.ID = c.ID
						row.Name = c.Name
					}
					if len(rows) == 20 {
						cut = true
						continue
					}
					rows = append(rows, row)
				}
				// AccountsByConnector maps AWS only, so it cannot prove coverage
				// of all providers when selecting accounts.
				out.Connectors = map[string]any{"known": !filtered, "connectors": rows, "lower_bound": filtered || cut, "connectors_truncated": cut}
				out.Honesty.ConnectorsKnown = !filtered
			}
		}
	}
	if h.knowledge != nil {
		k, e := h.knowledge.GroundRules(ctx)
		if e == nil && k != nil {
			doc := knowledgeDocument(k)
			doc.Known = k.Known
			if scopeAccounts(ctx) != nil || s.AccountID != "" {
				filtered := doc.Claims[:0]
				for _, c := range doc.Claims {
					if c.Subject.Kind == "account" {
						if !inScope(ctx, c.Subject.ID) || (s.AccountID != "" && c.Subject.ID != s.AccountID) {
							continue
						}
					}
					if scopeAccounts(ctx) != nil && c.Subject.Kind == "repo" {
						continue
					}
					filtered = append(filtered, c)
				}
				doc.Claims = filtered
			}
			if len(doc.Claims) > 20 {
				doc.Claims = doc.Claims[:20]
				doc.Truncated = true
			}
			out.Knowledge = doc
			out.Honesty.KnowledgeKnown = k.Known
		}
	}
	if h.stats != nil && scopeAccounts(ctx) == nil && s.AccountID == "" && s.Environment == "" {
		g, e := h.stats.GraphHealth(ctx)
		if e == nil {
			out.Graph = map[string]any{"known": true, "ready": g.Ready, "node_count": g.NodeCount, "last_built_at": g.LastBuiltAt}
			out.Honesty.GraphKnown = true
		}
	}
	return out, nil
}
