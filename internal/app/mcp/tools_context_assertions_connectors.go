package mcp

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/estatescope"
)

type assertionConnectorCache struct {
	loaded   bool
	rows     []connector.Connector
	accounts map[string]string
	err      error
}

func (c *assertionConnectorCache) load(ctx context.Context, src ConnectorLister) {
	if c.loaded {
		return
	}
	c.rows, c.err = src.List(ctx, false)
	if c.err == nil {
		if mapper, ok := src.(interface {
			AssertionAccountsByConnector(context.Context) (map[string]string, error)
		}); ok {
			c.accounts, c.err = mapper.AssertionAccountsByConnector(ctx)
		} else {
			c.accounts, c.err = src.AccountsByConnector(ctx)
		}
	}
	c.loaded = true
}

func (h *Handler) applyAssertionConnectorHealth(
	ctx context.Context,
	cache *assertionConnectorCache,
	snapshotAt time.Time,
	accounts map[string]bool,
	scopedProviders map[string]bool,
	r *assertionResult,
) {
	if r.Verdict != "pass" || r.Check == "has_declared_owner" || h.connectors == nil || len(accounts) == 0 {
		return
	}
	cache.load(ctx, h.connectors)
	if cache.err != nil {
		r.CoverageGaps = append(r.CoverageGaps, "connector health or account mapping unavailable")
	} else {
		coveredAccounts := map[string]bool{}
		unmappedProviders := map[connector.Type]bool{}
		for _, c := range cache.rows {
			if !c.Enabled {
				continue
			}
			account := cache.accounts[c.ID]
			if account == "" {
				if (c.Type == connector.TypeAWS || c.Type == connector.TypeGCP || c.Type == connector.TypeAzure) &&
					(len(scopedProviders) == 0 || scopedProviders[string(c.Type)]) {
					unmappedProviders[c.Type] = true
				}
				continue
			}
			if !accounts[account] || !inScope(ctx, account) {
				continue
			}
			coveredAccounts[account] = true
			health := c.Health(snapshotAt)
			if c.LastSuccessAt == nil {
				r.CoverageGaps = append(r.CoverageGaps, fmt.Sprintf("%s connector for account %s has never succeeded", c.Type, account))
			} else if health != connector.HealthOK {
				r.CoverageGaps = append(r.CoverageGaps, fmt.Sprintf("%s connector for account %s: %s", c.Type, account, health))
			}
			if len(c.ExcludedRegions) > 0 {
				r.CoverageGaps = append(r.CoverageGaps, fmt.Sprintf("%s connector for account %s has excluded regions", c.Type, account))
			}
			if len(c.UnreachableRegions) > 0 {
				r.CoverageGaps = append(r.CoverageGaps, fmt.Sprintf("%s connector for account %s has unreachable regions", c.Type, account))
			}
		}
		_, isScoped := estatescope.From(ctx)
		sortedAccounts := make([]string, 0, len(accounts))
		for account := range accounts {
			if inScope(ctx, account) {
				sortedAccounts = append(sortedAccounts, account)
			}
		}
		slices.Sort(sortedAccounts)
		genericGapAdded := false
		for _, account := range sortedAccounts {
			if coveredAccounts[account] {
				continue
			}
			if len(unmappedProviders) > 0 {
				if isScoped {
					if !genericGapAdded {
						r.CoverageGaps = append(r.CoverageGaps, "connector coverage could not be fully established")
						genericGapAdded = true
					}
				} else if !genericGapAdded {
					types := make([]string, 0, len(unmappedProviders))
					for typ := range unmappedProviders {
						types = append(types, string(typ))
					}
					slices.Sort(types)
					for _, typ := range types {
						r.CoverageGaps = append(r.CoverageGaps, fmt.Sprintf("enabled %s connector account mapping unavailable", typ))
					}
					genericGapAdded = true
				}
				continue
			}
			r.CoverageGaps = append(r.CoverageGaps, fmt.Sprintf("no enabled connector covers account %s", account))
		}
	}
	if len(r.CoverageGaps) > 0 {
		r.Verdict = "unknown"
		r.Reason = "connector health is incomplete for scoped account(s)"
	}
}
