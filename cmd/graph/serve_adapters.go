package main

// serve_adapters.go — the narrow adapters serve wires between domains.

import (
	"context"
	"fmt"

	"github.com/vulngraph/vulngraph/internal/app/chat"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/app/govern"
	"github.com/vulngraph/vulngraph/internal/app/identity"
	"github.com/vulngraph/vulngraph/internal/app/policy"
)

// chatConnectorAdapter adapts connector.Service to chat.ConnectorLister.
type chatConnectorAdapter struct{ svc *connector.Service }

func (a chatConnectorAdapter) ListForChat(ctx context.Context) ([]chat.ConnInfo, error) {
	all, err := a.svc.List(ctx, false)
	if err != nil {
		return nil, fmt.Errorf("chatConnectorAdapter: %w", err)
	}
	out := make([]chat.ConnInfo, len(all))
	for i, c := range all {
		out[i] = chat.ConnInfo{
			ID:   c.ID,
			Name: c.Name,
			Type: string(c.Type),
			OK:   string(c.SyncStatus) == "ok",

			ExcludedRegions:    c.ExcludedRegions,
			UnreachableRegions: c.UnreachableRegions,
		}
	}
	return out, nil
}

// chatCypherAdapter adapts explore.CypherRunner to chat.CypherRunner.
// The explore interface takes explicit node/edge limits; the chat interface
// uses sensible defaults (100 nodes, 500 edges) so the AI can use it simply.
type chatCypherAdapter struct{ r explore.CypherRunner }

func (a chatCypherAdapter) RunCypher(ctx context.Context, query string) (explore.Result, error) {
	return a.r.RunCypher(ctx, query, 100, 500)
}

// governPolicyAdapter adapts policy.Service to the narrow govern.PolicyReader
// interface, translating policy.ActionMode values to their string equivalents.
type governPolicyAdapter struct{ svc *policy.Service }

func (a *governPolicyAdapter) Get(ctx context.Context) (govern.PolicySnapshot, error) {
	p, err := a.svc.Get(ctx)
	if err != nil {
		return govern.PolicySnapshot{}, fmt.Errorf("governPolicyAdapter: %w", err)
	}
	rules := make(map[string]string, len(p.ActionRules))
	for k, v := range p.ActionRules {
		rules[k] = string(v)
	}
	return govern.PolicySnapshot{SuggestThreshold: p.SuggestThreshold, ActionRules: rules}, nil
}

// identityAdminCensus adapts identity.Service to explore.AdminCensus: an
// admin answer names the principals it leaves out with the census's own
// numbers, the ones get_identity_summary reports.
type identityAdminCensus struct{ svc *identity.Service }

func (a identityAdminCensus) AdminCounts(ctx context.Context) (explore.AdminCounts, error) {
	c, err := a.svc.Census(ctx)
	if err != nil {
		return explore.AdminCounts{}, fmt.Errorf("identityAdminCensus: %w", err)
	}
	return explore.AdminCounts{Unconfirmed: c.Admins.UnconfirmedByReason, Unknown: c.Admins.UnknownByReason}, nil
}
