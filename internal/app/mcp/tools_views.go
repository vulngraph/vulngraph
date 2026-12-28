package mcp

// Read-only views the UI shows and MCP could not see: the grouped Findings
// view, the adjudicator's belief on a finding, the saved Cypher queries and
// the autonomy policy. Each tool calls the service behind the matching REST
// endpoint and returns the REST shape. None is in accountScopedTools: the
// clusters, the saved queries and the policy span the whole estate, and a
// belief is not filtered by account, so a credential limited to some accounts
// is refused.

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/belief"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/policy"
	"github.com/vulngraph/vulngraph/internal/app/savedquery"
)

// FindingClusterReader groups findings by check. *finding.Service implements it.
type FindingClusterReader interface {
	Clusters(ctx context.Context, f finding.Filter, page finding.ClusterPage) ([]finding.Cluster, int, error)
}

// clustersResult is finding.ClustersResponse with the counts first, so a cut
// of an oversize result never takes them, in the list envelope: total is
// total_checks under the name every paged tool uses.
type clustersResult struct {
	TotalChecks int                       `json:"total_checks"`
	Total       int                       `json:"total"`
	Truncated   bool                      `json:"truncated"`
	NextCursor  string                    `json:"next_cursor,omitempty"`
	Items       []finding.ClusterResponse `json:"items"`
}

// clusterArgs are list_finding_clusters' string filters, read as the query
// GET /api/findings/clusters takes; checks is a list, joined apart.
var clusterArgs = listArgs{strs: []string{"source", "band", "q", "provider", "category"}}

// WithFindingClusters registers the read-only list_finding_clusters tool.
func (h *Handler) WithFindingClusters(r FindingClusterReader) *Handler {
	h.register(tool{
		Name:        "list_finding_clusters",
		Annotations: annRead,
		pages:       "items",
		Description: "Findings grouped by check and source, worst score first, as GET /api/findings/clusters (the grouped Findings view; " +
			"an IaC declaration of a check is a group of its own, so a check can appear once per source): " +
			"per group its title, severity, source, remediation (only when every instance shares one fix; remediation_differs is true when they differ), top_finding_id (the highest-scored instance), worst score and band, how many findings (instances) on how many resources, " +
			"max_score_known false means at least one instance has no current score; unscored_count counts them. " +
			"whether it is known exploited, and when it was last detected. total_checks (and total) is the true number of cluster rows (a privilege-escalation check is split per granting policy statement, granted_by, so it counts once per grant); " +
			"truncated true means more checks exist than items: page on with cursor (next_cursor of the previous page, present while more remain). The counts come first. " +
			"Optional source narrows it. Optional band (page, high, pipeline or monitor) keeps only the findings of that score band, as the Findings page's band=monitor link from Home does: its groups' instances add up to get_findings_summary's by_band count of the band. " +
			"Optional q, provider, category and checks narrow the groups as the grouped Findings view's search, provider, type and check-set filters do, on the server before the cap, with the same rules as GET /api/findings/clusters. " +
			"Not available to a credential limited to some accounts: the groups cover the whole estate.",
		InputSchema: objSchema(map[string]any{
			"source":   strProp("only checks of this source (cspm, supply_chain; nuclei is historical); an unknown source is refused with the known ones"),
			"band":     strProp("only the findings of this score band: page, high, pipeline or monitor"),
			"q":        strProp("the grouped Findings view's search: text in the title, check or resource (2-200 characters)"),
			"provider": strProp("only findings of this provider, as the Findings page provider filter (aws, azure, cloudflare, gcp, github, google, kubernetes, oci, okta or unknown)"),
			"category": strProp("only findings of this type, the Findings page's type filter: privesc, k8s, exposure, dns, cert, vulnerability, network or audit"),
			"checks":   strListProp("only these exact check ids (at most 200), as a Findings link that names its checks"),
			"limit":    intProp(fmt.Sprintf("max checks returned (1-%d, default %d)", maxRowLimit, defaultRowLimit)),
			"cursor":   strProp("next_cursor of the previous page"),
		}),
		handler: func(ctx context.Context, args map[string]any) (any, error) {
			if err := enumArg(args, "source", finding.KnownSources()); err != nil {
				return nil, fmt.Errorf("list_finding_clusters: %w", err)
			}
			if err := enumArg(args, "band", finding.ClusterBands()); err != nil {
				return nil, fmt.Errorf("list_finding_clusters: %w", err)
			}
			// The filters go through the REST endpoint's own parser, so the
			// tool narrows exactly as the grouped view does.
			q, err := clusterArgs.query(args)
			if err != nil {
				return nil, fmt.Errorf("list_finding_clusters: %w", err)
			}
			if raw, present := args["checks"]; present && raw != nil {
				checks, err := stringList(args, "checks")
				if err != nil {
					return nil, fmt.Errorf("list_finding_clusters: %w: %s", errInvalidParams, err)
				}
				q.Set("checks", strings.Join(checks, ","))
			}
			f, page, err := finding.ParseClusterFilter(q)
			if err != nil {
				return nil, fmt.Errorf("list_finding_clusters: %w: %s", errInvalidParams, err)
			}
			limit, err := rowLimit(args)
			if err != nil {
				return nil, fmt.Errorf("list_finding_clusters: %w", err)
			}
			cursor, err := optionalString(args, "cursor")
			if err != nil {
				return nil, fmt.Errorf("list_finding_clusters: %w", err)
			}
			offset, err := offsetCursor(cursor)
			if err != nil {
				return nil, fmt.Errorf("list_finding_clusters: %w", err)
			}
			f.Limit = limit
			clusters, total, err := r.Clusters(ctx, f, finding.ClusterPage{Offset: offset, Band: page.Band})
			if err != nil {
				return nil, fmt.Errorf("list_finding_clusters: %w", err)
			}
			if len(clusters) == 0 && offset > 0 {
				// The total rides on the rows, so a page past the end has
				// none: read it from the first row instead of reporting 0.
				first := f
				first.Limit = 1
				_, total, err = r.Clusters(ctx, first, finding.ClusterPage{Band: page.Band})
				if err != nil {
					return nil, fmt.Errorf("list_finding_clusters: %w", err)
				}
			}
			items := finding.NewClustersResponse(clusters, total).Items
			items = items[:min(limit, len(items))]
			out := clustersResult{TotalChecks: total, Total: total, Truncated: offset+len(items) < total, Items: items}
			if out.Truncated && len(items) > 0 {
				out.NextCursor = strconv.Itoa(offset + len(items))
			}
			return out, nil
		},
	})
	return h
}

// offsetCursor reads an offset cursor ("" is the start).
func offsetCursor(cursor string) (int, error) {
	if cursor == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(cursor)
	if err != nil || n < 1 {
		return 0, fmt.Errorf("%w: cursor is not one this server issued", errInvalidParams)
	}
	return n, nil
}

// BeliefReader reads the current belief on a finding, with whether the
// finding is still open. *belief.Service implements it.
type BeliefReader interface {
	Current(ctx context.Context, findingID string) (belief.Current, error)
}

// WithBeliefs registers the read-only get_finding_belief tool. It is a tool of
// its own rather than a field of get_finding_context, so that tool keeps the
// shape of GET /api/findings/{id}/context.
func (h *Handler) WithBeliefs(r BeliefReader) *Handler {
	h.register(tool{
		Name:        "get_finding_belief",
		Annotations: annRead,
		Description: "The adjudicator's current belief on one finding, as GET /api/beliefs/{finding_id}: its claim, the severity and confidence it reached, " +
			"its status and provenance, and the evidence it cites. A belief is a judgement with its grounds, not a fact: weigh the evidence. " +
			"A finding with no belief yet is an error (not adjudicated), never a clean verdict. " +
			"finding_state says whether the finding is still open: resolved means it was closed after the belief was formed (finding_resolved_at, resolution_reason), " +
			"so superseded is true and the claim and evidence describe the finding as it was, not now (an \"active path\" there is no longer a current claim); " +
			"unknown means the finding could not be read, never that it is open.",
		InputSchema: objSchema(map[string]any{"finding_id": strProp("the finding id")}, "finding_id"),
		handler: func(ctx context.Context, args map[string]any) (any, error) {
			id, err := optionalString(args, "finding_id")
			if err != nil {
				return nil, fmt.Errorf("get_finding_belief: %w", err)
			}
			if id == "" {
				return nil, fmt.Errorf("get_finding_belief: %w: finding_id is required", errInvalidParams)
			}
			b, err := r.Current(ctx, id)
			if errors.Is(err, belief.ErrNotFound) {
				return nil, errNotFound("belief for finding", id)
			}
			if err != nil {
				return nil, fmt.Errorf("get_finding_belief: %w", err)
			}
			return belief.NewResponse(b), nil
		},
	})
	return h
}

// SavedQueryReader lists the saved Cypher queries. *savedquery.Service implements it.
type SavedQueryReader interface {
	List(ctx context.Context) ([]savedquery.SavedQuery, error)
	ListRuns(ctx context.Context, id string, limit int) ([]savedquery.Run, error)
}

// maxSavedQueryRuns is the run history GET /api/saved-queries/{id}/runs serves.
const maxSavedQueryRuns = 50

// WithSavedQueries registers the read-only list_saved_queries tool. It lists;
// running one is run_cypher with its text, under that tool's own guard.
func (h *Handler) WithSavedQueries(r SavedQueryReader) *Handler {
	h.register(tool{
		Name:        "list_saved_queries",
		Annotations: annRead,
		Description: "The saved Cypher queries, as GET /api/saved-queries: name, description, the Cypher text, its schedule and alerting, and the outcome of its newest run " +
			"(schedule_error set means the stored schedule can never fire, so the detection is not running). " +
			"This only lists them: to run one, pass its cypher to run_cypher. " +
			"id adds runs, that query's run history newest first (GET /api/saved-queries/{id}/runs, at most 50): when it ran, node and edge counts, trigger, status and error.",
		InputSchema: objSchema(map[string]any{
			"id": strProp("optional: a saved query's id, to also return its run history"),
		}),
		handler: func(ctx context.Context, args map[string]any) (any, error) {
			id, err := optionalString(args, "id")
			if err != nil {
				return nil, fmt.Errorf("list_saved_queries: %w", err)
			}
			qs, err := r.List(ctx)
			if err != nil {
				return nil, fmt.Errorf("list_saved_queries: %w", err)
			}
			if id == "" {
				return savedquery.NewListResponse(qs), nil
			}
			if !slices.ContainsFunc(qs, func(q savedquery.SavedQuery) bool { return q.ID == id }) {
				return nil, errNotFound("saved query", id)
			}
			runs, err := r.ListRuns(ctx, id, maxSavedQueryRuns)
			if err != nil {
				return nil, fmt.Errorf("list_saved_queries: runs: %w", err)
			}
			return map[string]any{"queries": savedquery.NewListResponse(qs), "id": id, "runs": savedquery.NewRunsResponse(runs)}, nil
		},
	})
	return h
}

// PolicyReader reads the autonomy policy. *policy.Service implements it.
type PolicyReader interface {
	Get(ctx context.Context) (policy.Policy, error)
}

// WithPolicy registers the read-only get_policy tool. Like GET /api/policy it
// is open to any signed-in caller; changing the policy is a person's, through
// the admin-only PUT.
func (h *Handler) WithPolicy(r PolicyReader) *Handler {
	h.register(tool{
		Name:        "get_policy",
		Annotations: annRead,
		Description: "The autonomy policy, as GET /api/policy: the score at or above which a fix is suggested and the mode of each action class. " +
			"Read only: it cannot be changed here, and only read-only observe actions ever run without a person's approval, whatever the policy says.",
		InputSchema: objSchema(nil),
		handler: func(ctx context.Context, _ map[string]any) (any, error) {
			p, err := r.Get(ctx)
			if err != nil {
				return nil, fmt.Errorf("get_policy: %w", err)
			}
			return policy.NewResponse(p), nil
		},
	})
	return h
}
