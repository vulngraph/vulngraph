// Package chat serves a streaming LLM chat endpoint (provider chosen via
// internal/llm). Read-only tools: list_findings (compact rows carrying each
// finding's suppression standing), get_asset, get_compliance, and, with
// WithCypher, run_cypher (graphquery.IsReadOnly-validated). WithInvestigation
// adds investigate_resource, WithAssetSearch search_assets and
// WithFindingContext get_finding_context. With WithConnectors it adds
// list_connectors, and with WithLiveCaller live_aws_describe and
// get_cloudtrail_events, which make live, read-only AWS calls with connector
// credentials; these live tools are offered only at or above the live role and
// each call is audited (see live_gate.go and internal/app/mcp/live_aws.go).
package chat

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/compliance"
	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/llm"
)

// Message is one turn in a conversation.
type Message struct {
	Role    string `json:"role"` // "user" | "assistant"
	Content string `json:"content"`
}

// Action is a navigation target derived from a successful read-only tool call.
type Action struct {
	Kind   string            `json:"kind"`
	Label  string            `json:"label"`
	Path   string            `json:"path"`
	Query  string            `json:"query,omitempty"`
	Params map[string]string `json:"params,omitempty"`
}

// ToolEvent is compact metadata about a tool call, never its raw result.
type ToolEvent struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Target     string `json:"target,omitempty"`
	OK         *bool  `json:"ok,omitempty"`
	DurationMS int64  `json:"duration_ms,omitempty"`
	Summary    string `json:"summary,omitempty"`
}

// ChatRequest is the JSON body accepted by POST /api/chat.
type ChatRequest struct {
	Messages []Message `json:"messages"`
	// Context is an optional, compact description of what the user is currently
	// looking at (a finding, an asset, a graph selection) — set when the chat is
	// opened from a detail view. It is injected as a per-request system block so
	// follow-up questions keep the context without the user re-pasting IDs.
	Context string `json:"context,omitempty"`
}

var ErrEmptyMessages = errors.New("chat: messages must not be empty")

// Tool interfaces — defined here so service.go can depend on them without
// importing concrete types from other domains.

type AssetReader interface {
	GetInventory(ctx context.Context, id string) (asset.Asset, error)
	BlastRadius(ctx context.Context, seedID string, maxDepth int) (asset.BlastRadius, error)
}

type FindingLister interface {
	List(ctx context.Context, f finding.Filter) ([]finding.Finding, error)
}

type ComplianceReader interface {
	// Coverage returns the current CIS control coverage summary.
	Coverage(ctx context.Context) (compliance.Coverage, error)
}

type CypherRunner interface {
	RunCypher(ctx context.Context, query string) (explore.Result, error)
}

// LiveCaller makes real-time API calls to cloud providers using connector credentials.
// Used as a fallback when the graph doesn't have enough context — e.g. "is this
// SG rule still there?" or "what did this role do after the alert fired?".
// mcp.LiveAWSTargeting implements this for AWS; a nil value disables live tools.
// region empty means the caller resolves it (ARN, graph, connector fallback);
// the CloudTrail lookup answers {"events", "count"}.
type LiveCaller interface {
	DescribeEC2Instance(ctx context.Context, connectorID, region, instanceID string) (map[string]any, error)
	DescribeSecurityGroup(ctx context.Context, connectorID, region, sgID string) (map[string]any, error)
	DescribeLoadBalancer(ctx context.Context, connectorID, region, lb string) (map[string]any, error)
	ListRolePolicies(ctx context.Context, connectorID, region, roleName string) (map[string]any, error)
	DescribeBucket(ctx context.Context, connectorID, region, bucketName string) (map[string]any, error)
	LookupCloudTrailEvents(ctx context.Context, connectorID, region, resourceID string, hours, limit int) (map[string]any, error)
}

// ConnInfo is a minimal connector summary for the list_connectors tool.
type ConnInfo struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Type string `json:"type"`
	OK   bool   `json:"ok"`
	// ExcludedRegions (by an admin) and UnreachableRegions (excluded as
	// unreachable) are regions the connector does not read: a known coverage
	// gap, so an answer about the connector's cloud never reads as covering
	// them.
	ExcludedRegions    []string `json:"excluded_regions,omitempty"`
	UnreachableRegions []string `json:"unreachable_regions,omitempty"`
}

// ConnectorLister lists available cloud connectors.
// connector.Service implements this via an adapter in serve.go.
type ConnectorLister interface {
	ListForChat(ctx context.Context) ([]ConnInfo, error)
}

// TriageReader offers account-scoped, read-only triage tools.
type TriageReader interface {
	ChatReadTools(context.Context) []llm.Tool
	ChatRead(context.Context, string, json.RawMessage) (string, string, bool)
}
