package mcp

// Read-only UI panels the summary and list tools did not carry: the KEV
// additions feed, the named-query health probe, an AWS Organization's
// accounts and the Assets page's facet counts.
// Each is the service behind the matching REST endpoint in the REST shape,
// and each spans the whole estate, so a credential limited to some accounts
// is refused.

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/app/kevwatch"
)

const toolListKEVAdditions = "list_kev_additions"

// KEVAdditionsReader reads the KEV additions feed. *kevwatch.Service implements it.
type KEVAdditionsReader interface {
	Recent(ctx context.Context, limit int) ([]kevwatch.Addition, error)
}

// WithKEVAdditions registers the read-only list_kev_additions tool.
func (h *Handler) WithKEVAdditions(r KEVAdditionsReader) *Handler {
	h.register(tool{
		Name:        toolListKEVAdditions,
		Annotations: annRead,
		Description: "The CISA Known Exploited Vulnerabilities newly added to the catalogue, newest first, as GET /api/kev/additions (Home's KEV signal): " +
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
			if limit < 0 || limit > kevwatch.MaxListLimit {
				return nil, fmt.Errorf("%s: %w: limit must be between 1 and %d", toolListKEVAdditions, errInvalidParams, kevwatch.MaxListLimit)
			}
			adds, err := r.Recent(ctx, limit)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", toolListKEVAdditions, err)
			}
			return kevwatch.NewAdditionsResponse(adds), nil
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
	"a query that takes params is not probed (probed false, healthy false: unmeasured). A probe is reused for 10 minutes."

// addQueryHealth sets query_health on out.
func (h *Handler) addQueryHealth(ctx context.Context, out map[string]any) error {
	if h.queryHealth == nil {
		return fmt.Errorf("%w: query_health is not served here", errInvalidParams)
	}
	report, err := h.queryHealth.QueryHealthReport(ctx)
	if err != nil {
		return fmt.Errorf("query health: %w", err)
	}
	out["query_health"] = report
	return nil
}

// ConnectorDetailReader reads an AWS Organization's accounts, as the
// connectors page's Organizations panel shows them. *connector.Service
// implements it.
type ConnectorDetailReader interface {
	OrgAccounts(ctx context.Context, orgID string) ([]connector.OrgAccount, error)
}

// WithConnectorDetails sets the reader of list_connectors' org_connector_id.
// Without it the argument is refused.
func (h *Handler) WithConnectorDetails(r ConnectorDetailReader) *Handler {
	h.connDetails = r
	return h
}

// connectorDetailDescription is what list_connectors' org_connector_id adds.
const connectorDetailDescription = " org_connector_id (an aws_org connector's id) adds org_accounts, GET /api/connectors/{id}/org-accounts: each member account's " +
	"name, OU path, status and the health of its child connector, as the AWS Organizations panel shows (account emails are left out)."

// orgAccounts reads an aws_org connector's accounts, without their emails.
func (h *Handler) orgAccounts(ctx context.Context, orgID string) ([]connector.OrgAccountResponse, error) {
	if h.connDetails == nil {
		return nil, fmt.Errorf("%w: org_connector_id is not served here", errInvalidParams)
	}
	accts, err := h.connDetails.OrgAccounts(ctx, orgID)
	switch {
	case errors.Is(err, connector.ErrNotFound):
		return nil, errNotFound("connector", orgID)
	case errors.Is(err, connector.ErrNotOrgConnector):
		return nil, fmt.Errorf("%w: connector %s is not an aws_org connector", errInvalidParams, orgID)
	case err != nil:
		return nil, fmt.Errorf("org accounts: %w", err)
	}
	out := connector.NewOrgAccountsResponse(accts, time.Now())
	for i := range out {
		out[i].Email = ""
	}
	return out, nil
}

// AssetFacetReader counts the Assets page's filter values. *asset.Lister implements it.
type AssetFacetReader interface {
	Facets(ctx context.Context) (asset.Facets, error)
}

// WithAssetFacets sets the reader of get_asset_summary facets. Without it the
// argument is refused.
func (h *Handler) WithAssetFacets(r AssetFacetReader) *Handler {
	h.assetFacets = r
	return h
}
