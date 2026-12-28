package mcp

// Read-only UI panels the summary and list tools did not carry: the KEV
// additions feed, the named-query health probe and an AWS Organization's
// accounts (the Assets page's facet counts are get_asset_summary's, in
// tools_assets.go).
// Each is the service behind the matching REST endpoint in the REST shape,
// and each spans the whole estate, so a credential limited to some accounts
// is refused.

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/app/kevwatch"
)

const toolListKEVAdditions = "list_kev_additions"

// KEVAdditionsReader reads the KEV additions feed. *kevwatch.Service implements it.
type KEVAdditionsReader interface {
	Recent(ctx context.Context, limit int) ([]kevwatch.Addition, error)
	FeedStatus(ctx context.Context) kevwatch.RefreshStatus
}

// WithKEVAdditions registers the read-only list_kev_additions tool.
func (h *Handler) WithKEVAdditions(r KEVAdditionsReader) *Handler {
	h.register(tool{
		Name:        toolListKEVAdditions,
		Annotations: annRead,
		Description: "The CISA Known Exploited Vulnerabilities newly added to the catalogue, newest first, as GET /api/kev/additions (Home's KEV signal): " +
			"kev_known false means the feed is disabled, unrecorded, stale or its refresh did not complete (kev_unknown_reason); kev_refreshed_at is the last successful refresh. " +
			"each CVE with its name, the date CISA added it (null when CISA's value did not parse), when Vulngraph saw it, and how many open findings it had then " +
			"(open_findings_at_detection, a count at that moment: list_findings check_id=<cve_id> reads them now).",
		InputSchema: objSchema(map[string]any{
			"limit": intProp(fmt.Sprintf("max additions (1-%d, default %d)", kevwatch.MaxListLimit, kevwatch.DefaultListLimit)),
		}),
		handler: func(ctx context.Context, args map[string]any) (any, error) {
			limit, err := optionalInt(args, "limit")
			if err != nil {
				return nil, fmt.Errorf("%s: %w", toolListKEVAdditions, err)
			}
			if args["limit"] != nil && (limit < 1 || limit > kevwatch.MaxListLimit) { // absent is the service default
				return nil, fmt.Errorf("%s: %w: limit must be between 1 and %d", toolListKEVAdditions, errInvalidParams, kevwatch.MaxListLimit)
			}
			adds, err := r.Recent(ctx, limit)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", toolListKEVAdditions, err)
			}
			return kevwatch.NewAdditionsResponse(adds).WithStatus(r.FeedStatus(ctx)), nil
		},
	})
	return h
}

// QueryHealthReader probes the named query catalog. *explore.Handler implements it.
type QueryHealthReader interface {
	QueryHealthReport(ctx context.Context) ([]explore.QueryHealth, error)
}

// WithQueryHealth sets the probe get_graph_stats query_health reads. Without
// it the argument is refused.
func (h *Handler) WithQueryHealth(r QueryHealthReader) *Handler {
	h.queryHealth = r
	return h
}

// queryHealthDescription is what get_graph_stats query_health adds.
const queryHealthDescription = " query_health true adds query_health, GET /api/graph/queries/health: per named query healthy, probed and empty " +
	"(empty true: it ran and returned nothing on this graph, so do not read its emptiness as a finding about one asset); " +
	"a query that takes params is not probed (probed false, healthy false: unmeasured; not_probed_reason takes_params). " +
	"It lists only the named queries run_cypher example_id runs; query_health_omitted counts the others, answered from the inventory or by a Go walk rather than as Cypher. " +
	"A probe is reused for a minute."

// addQueryHealth sets query_health on out: the probes of the named queries an
// agent can run with run_cypher example_id. The inventory-backed and Go-walk
// queries have no example to run, so their probe rows are left out and
// counted.
func (h *Handler) addQueryHealth(ctx context.Context, out map[string]any) error {
	if h.queryHealth == nil {
		return fmt.Errorf("%w: query_health is not served here", errInvalidParams)
	}
	report, err := h.queryHealth.QueryHealthReport(ctx)
	if err != nil {
		return fmt.Errorf("query health: %w", err)
	}
	runnable := make([]explore.QueryHealth, 0, len(report))
	for _, q := range report {
		if _, ok := h.exampleByID(q.Name); ok {
			runnable = append(runnable, q)
		}
	}
	out["query_health"] = runnable
	if omitted := len(report) - len(runnable); omitted > 0 {
		out["query_health_omitted"] = omitted
	}
	return nil
}

// ConnectorDetailReader reads an AWS Organization's accounts, as the
// connectors page's Organizations panel shows them. *connector.Service
// implements it.
type ConnectorDetailReader interface {
	OrgAccountsListing(ctx context.Context, orgID string) (connector.OrgAccountListing, error)
}

// WithConnectorDetails sets the reader of list_connectors' org_connector_id.
// Without it the argument is refused.
func (h *Handler) WithConnectorDetails(r ConnectorDetailReader) *Handler {
	h.connDetails = r
	return h
}

// connectorDetailDescription is what list_connectors' org_connector_id adds.
const connectorDetailDescription = " org_connector_id (an aws_org connector's id) adds org_accounts and org_accounts_known, org_accounts_discovered_at and org_accounts_reason, GET /api/connectors/{id}/org-accounts: each member account's " +
	"name, OU path, status and the health of its child connector, as the AWS Organizations panel shows (account emails are left out)."

// orgAccounts reads an aws_org connector's accounts, without their emails.
func (h *Handler) orgAccounts(ctx context.Context, orgID string) (map[string]any, error) {
	if h.connDetails == nil {
		return nil, fmt.Errorf("%w: org_connector_id is not served here", errInvalidParams)
	}
	listing, err := h.connDetails.OrgAccountsListing(ctx, orgID)
	switch {
	case errors.Is(err, connector.ErrNotFound):
		return nil, errNotFound("connector", orgID)
	case errors.Is(err, connector.ErrNotOrgConnector):
		return nil, fmt.Errorf("%w: connector %s is not an aws_org connector", errInvalidParams, orgID)
	case err != nil:
		return nil, fmt.Errorf("org accounts: %w", err)
	}
	out := connector.NewOrgAccountsResponse(listing.Accounts, time.Now())
	for i := range out {
		out[i].Email = ""
	}
	return map[string]any{"org_accounts": out, "org_accounts_known": listing.DiscoveryKnown,
		"org_accounts_discovered_at": listing.DiscoveredAt, "org_accounts_reason": listing.Reason}, nil
}
