package mcp

// Read-only summaries of data the UI shows and MCP could not see: the identity
// census, the data-security (DSPM) tiles, cost, and LLM spend. Each tool calls
// the service behind the matching REST endpoint and returns the REST shape. All
// are estate-wide, so none is in accountScopedTools: a credential limited to
// some accounts is refused.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/app/costdata"
	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/identity"
	"github.com/vulngraph/vulngraph/internal/app/llmusage"
)

// IdentityCensus reads the identity census. *identity.Service implements it.
type IdentityCensus interface {
	Census(ctx context.Context) (identity.Census, error)
}

// WithIdentitySummary registers the read-only get_identity_summary tool.
func (h *Handler) WithIdentitySummary(c IdentityCensus) *Handler {
	h.register(tool{
		Name:        "get_identity_summary",
		Annotations: annRead,
		Description: "The identity census, as GET /api/identity/summary: distinct people (deduplicated across accounts, not raw principal rows), " +
			"workload identities, roles split by purpose, and staleness, with the populations each figure excludes. " +
			"humans.distinct_known false means the people count was NOT MEASURED: either no IAM user's console access was read and no directory identity is collected, " +
			"or people sign in through SSO/SAML federation and the directory behind that door (Identity Center users for SSO; for a SAML provider, the directory IDENTITY_SAML_DIRECTORIES maps it to) is not collected (humans.unknown_reason says which). " +
			"distinct is then only the people the read sources named, a lower bound, never the headcount and never 'no people'. " +
			"admins.confirmed counts principals decided admin from fully read evidence; admins.unconfirmed counts principals whose own policies grant admin but whose verdict is unknown " +
			"(admins.unconfirmed_by_reason: scps_unread, grant_unresolved, not_evaluated), with admins.summary, unknown_reason, remedy and the first 50 in admins.principals (principals_truncated when more). " +
			"admins.unknown counts principals with no admin grant seen whose status is still unknown (admins.unknown_by_reason: policies_unread, unevaluable, not_evaluated). " +
			"Zero confirmed admins with nonzero unconfirmed or unknown means admin is NOT KNOWN, never 'no admins'. " +
			"roles.by_class: workload (an executes_as, has_role or federated_access edge proves it), workload_trust_only (trusts an EKS cluster's OIDC provider, no edge names the service account: the cluster is not connected; counted in workloads.trust_only_roles with workloads.trust_only_unknown_reason, not in workloads.total), human_federation, platform, unattributed. " +
			"roles.roles_known false means either some swept AWS account's IAM role listing was not read in full (roles.accounts_unread names them) or an enabled AWS connector has an unknown account ID (roles.roles_unknown_reason says why): " +
			"roles.total, roles.by_class and the workload counts are then a lower bound, never 'no roles' in those accounts. " +
			"staleness.stale_accounts lists the 20 largest stale accounts; staleness.stale_accounts_total counts them all and stale_accounts_truncated says the list is cut. " +
			"Use it for headline identity numbers instead of counting asset rows.",
		InputSchema: objSchema(nil),
		handler: func(ctx context.Context, _ map[string]any) (any, error) {
			census, err := c.Census(ctx)
			if err != nil {
				return nil, fmt.Errorf("get_identity_summary: %w", err)
			}
			return census, nil
		},
	})
	return h
}

// WithDSPMSummary registers the read-only get_dspm_summary tool over the graph
// engine. It is not registered without one, as the REST route answers 500 then.
func (h *Handler) WithDSPMSummary(runner GraphCypher) *Handler {
	if runner == nil {
		return h
	}
	h.register(tool{
		Name:        "get_dspm_summary",
		Annotations: annRead,
		Description: "The data-security tiles, as GET /api/dspm/summary: classified stores (total, sensitive, secret vaults, internal), " +
			"how sensitivity was reached for the sensitive stores only (confidence: asserted by a tag or resource type versus inferred from a name, " +
			"each store once at its strongest class, summing to stores.sensitive; credential vaults are not counted there, unlike classes[], " +
			"which counts a store once per class), exposure " +
			"(public_confirmed, public_possible, public_unobserved, network_exposed), per-class counts, and encryption at rest. " +
			"Read every figure with its denominator: encryption.unencrypted and encryption.encrypted are counts over the sensitive stores whose encryption is " +
			"observed, encryption.unknown were never observed (neither an alarm nor a pass), encryption.coverage_pct is the observed share of sensitive stores, " +
			"and encryption.observed_types lists the only store types whose encryption is collected, so '100% encrypted' with a low coverage_pct " +
			"means most stores were not measured. Classification is a heuristic (see method and caveat in the result), not a content scan. " +
			"lens adds the Data page's store table for that lens (GET /api/dspm/stores, without addresses), the same ranking of at most 500 stores, most sensitive first, " +
			"handed over limit stores at a time: stores (the store nodes of this page, in rank order), classes (the DataClass nodes they carry), edges (their ContainsData edges), " +
			"store_count (stores on this page), ranked_stores (stores in the whole ranking), and next_cursor while more of the ranking remains (pass it back as cursor; the ranking is read again on each call, so a sweep in between can shift it). " +
			"truncated true means more stores exist past the 500 the ranking holds, as the Data page shows.",
		InputSchema: objSchema(map[string]any{
			"lens":   map[string]any{"type": "string", "enum": dspmLenses(), "description": "optional: also return the stores of this Data page lens"},
			"limit":  intProp(fmt.Sprintf("with lens: stores per page (1-%d, default %d)", maxDSPMStoreLimit, defaultDSPMStoreLimit)),
			"cursor": strProp("with lens: next_cursor of the previous page"),
		}),
		limit: limitCypher,
		pagesFor: func(args map[string]any) string {
			if lens, _ := args["lens"].(string); lens != "" {
				return "stores"
			}
			return ""
		},
		pageCount: "store_count",
		handler: func(ctx context.Context, args map[string]any) (any, error) {
			lens, err := optionalString(args, "lens")
			if err != nil {
				return nil, fmt.Errorf("get_dspm_summary: %w", err)
			}
			if lens == "" && (args["limit"] != nil || args["cursor"] != nil) {
				return nil, fmt.Errorf("get_dspm_summary: %w: limit and cursor page a lens's stores; pass lens", errInvalidParams)
			}
			limit, err := limitArg(args, defaultDSPMStoreLimit, maxDSPMStoreLimit)
			if err != nil {
				return nil, fmt.Errorf("get_dspm_summary: %w", err)
			}
			offset, err := dspmOffset(args)
			if err != nil {
				return nil, fmt.Errorf("get_dspm_summary: %w", err)
			}
			sum, err := explore.DSPMSummaryFrom(ctx, runner)
			if err != nil {
				return nil, fmt.Errorf("get_dspm_summary: %w", err)
			}
			if lens == "" {
				return sum, nil
			}
			stores, err := explore.DSPMStoresFrom(ctx, runner, explore.DSPMLens(lens))
			if errors.Is(err, explore.ErrUnknownDSPMLens) {
				return nil, fmt.Errorf("get_dspm_summary: %w: lens must be one of %s", errInvalidParams, strings.Join(dspmLenses(), ", "))
			}
			if err != nil {
				return nil, fmt.Errorf("get_dspm_summary: stores: %w", err)
			}
			page := explore.SliceDSPMStores(stores, offset, limit)
			// Cut the page here, store by store, so next_cursor names the first
			// store left out and no class or edge of a cut store remains: the
			// response cap would drop the cursor and keep the cut stores' edges.
			if n := fitDSPMStores(sum, page); n < len(page.Stores) {
				page = explore.SliceDSPMStores(stores, offset, n)
			}
			out := map[string]any{
				"summary": sum, "lens": lens, "stores": page.Stores, "classes": page.Classes, "edges": page.Edges,
				"store_count": len(page.Stores), "ranked_stores": page.Ranked, "truncated": stores.Truncated,
			}
			if next := offset + len(page.Stores); len(page.Stores) > 0 && next < page.Ranked {
				out["next_cursor"] = strconv.Itoa(next)
			}
			return out, nil
		},
	})
	return h
}

// get_dspm_summary's store page size: the whole 500-store ranking was over
// maxResultBytes, and with no way to ask for less the cap showed nothing.
const (
	defaultDSPMStoreLimit = 50
	maxDSPMStoreLimit     = 100
)

// dspmPageSlack is room left under maxResultBytes for the page's counts,
// keys and the summary's framing.
const dspmPageSlack = 4 << 10

// fitDSPMStores is how many of the page's stores, in rank order, fit under
// maxResultBytes beside the summary, each with its edges and the classes it
// is the first to carry. At least one is kept, so a page always advances; a
// single store over the cap is then the response cap's to report.
func fitDSPMStores(sum any, page explore.DSPMStorePage) int {
	size := jsonSize(sum) + dspmPageSlack
	edgesOf := map[string][]explore.Edge{}
	for _, e := range page.Edges {
		edgesOf[e.SrcID] = append(edgesOf[e.SrcID], e)
	}
	classes := map[string]explore.Node{}
	for _, c := range page.Classes {
		classes[c.ID] = c
	}
	counted := map[string]bool{}
	for i, n := range page.Stores {
		size += jsonSize(n) + 1
		for _, e := range edgesOf[n.ID] {
			size += jsonSize(e) + 1
			if c, ok := classes[e.DstID]; ok && !counted[e.DstID] {
				counted[e.DstID] = true
				size += jsonSize(c) + 1
			}
		}
		if size > maxResultBytes && i > 0 {
			return i
		}
	}
	return len(page.Stores)
}

// jsonSize is the length of v marshalled; 0 when it does not marshal.
func jsonSize(v any) int {
	b, err := json.Marshal(v)
	if err != nil {
		return 0
	}
	return len(b)
}

// dspmOffset reads get_dspm_summary's cursor, the rank of the page's first
// store. A cursor that is not one is invalid params, never the first page.
func dspmOffset(args map[string]any) (int, error) {
	raw, err := optionalString(args, "cursor")
	if err != nil || raw == "" {
		return 0, err
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("%w: invalid cursor", errInvalidParams)
	}
	return n, nil
}

// dspmLenses are get_dspm_summary's lens values.
func dspmLenses() []string {
	out := make([]string, len(explore.DSPMLenses))
	for i, l := range explore.DSPMLenses {
		out[i] = string(l)
	}
	return out
}

// CostStatusReader reads the cost collection outcomes and one connector's
// daily spend and anomalies. *costdata.Service implements it.
type CostStatusReader interface {
	Report(ctx context.Context) (costdata.StatusReport, error)
	GetSnapshots(ctx context.Context, connectorID string, days int) ([]costdata.CostSnapshot, error)
	GetAnomalies(ctx context.Context, connectorID string) ([]costdata.CostAnomaly, error)
}

// Cost snapshot window bounds, the same as GET /api/cost/snapshots.
const (
	defaultCostDays = 30
	maxCostDays     = 365
)

// CostAtRiskReader reads the cost-bearing resources carrying findings.
// *finding.Service implements it.
type CostAtRiskReader interface {
	CostAtRisk(ctx context.Context, minScore, limit int) (finding.CostAtRisk, error)
}

// get_cost_summary's savings page size. The idle list runs to hundreds of
// rows: whole, it alone was over maxResultBytes, so the cap showed nothing at
// all. A page of the maximum still fits beside the other parts.
const (
	defaultSavingsLimit = 50
	maxSavingsLimit     = 100
)

// costSavings is GET /api/cost/opportunities with its items paged apart as
// the result's savings_items and its cursor as the result's next_cursor. The
// Items and NextCursor fields shadow the embedded ones and are never set.
type costSavings struct {
	costdata.OpportunitiesResponse
	Items      any `json:"items,omitempty"`
	NextCursor any `json:"next_cursor,omitempty"`
}

// WithCostSummary registers the read-only get_cost_summary tool.
//
// It reads exactly what the Cost page reads, through the same service calls
// and response builders, so an agent and the page cannot disagree.
func (h *Handler) WithCostSummary(status CostStatusReader, atRisk CostAtRiskReader, spend costdata.SpendReader, savings costdata.OpportunityReader) *Handler {
	h.register(tool{
		Name:        "get_cost_summary",
		Annotations: annRead,
		pages:       "savings_items",
		Description: "Everything the Cost page shows, in four parts, with the savings list paged apart so the answer always fits the response cap. " +
			"spend is GET /api/cost/summary: ACTUAL AWS spend from Cost Explorer (kind actual; basis states the metric: amortized cost without credits, refunds and tax, USD) over the last 30 stored days, " +
			"by day, service and AWS account (each account counted once, whichever connector read it), with window_start/window_end and last_collected_at. " +
			"A daily row with provisional true is some connector's newest day, which Cost Explorer may still revise. " +
			"total_usd is absent when collected is false: unknown, never $0. totals_complete is false if nothing is collected or any connector is unpriced or stale; partial_reason explains why. connectors lists every enabled AWS connector; connectors_not_priced counts those with no stored spend in the window, whose accounts' spend is unknown unless another connector read them; connectors_stale counts those holding spend whose latest collection did not complete (it failed, or the run ran out of time before it: each connector's outcome says which), so their spend is from an older collection, and connectors_reporting excludes both. " +
			"daily rows with accounts_reporting 0 have no data, not $0 spend. week compares the last 7 complete days with the 7 before only when known is true. " +
			"savings is GET /api/cost/opportunities without its items: idle resources seen in the last 48 hours, category hygiene (orphaned or forgotten, billed while unused), by reason: " +
			"unattached_volume (EBS volume attached to nothing; priced per GB-month), unassociated_ip (Elastic IP; priced per hour), " +
			"orphaned_snapshot (completed EBS snapshot over 90 days old whose source volume is gone, backing no AMI and not made by AWS Backup or Data Lifecycle Manager; NOT priced: its stored bytes are not collected, and the source volume size is only a ceiling), " +
			"unused_ami (owned, available AMI no instance in the inventory runs; NOT priced: it bills only through its snapshots; launch templates and Auto Scaling groups are not checked), " +
			"idle_load_balancer (active ALB or NLB with no listener, or whose listeners forward only to target groups with no registered target, and no listener answering with a fixed response or a redirect to another host; priced at the hourly base charge, a floor: capacity units are extra; target health is not collected), " +
			"stopped_instance (EC2 instance stopped over 30 days by its reported stop time, outside any Auto Scaling group; it may be a deliberate standby; priced from its root volume only, a floor: attached data volumes are not collected). " +
			"Priced items are ESTIMATED monthly savings (kind estimated) at the list prices in pricing_basis. " +
			"Each item has dns_known, dns_records, dns_records_truncated, dns_findings_known and dns_note: the DNS records that still resolve to it (correlated dns_points_to edges; each with record_id, record_path, name, record_type, matched_value, and finding_id, finding_path and check_id when a subdomain-takeover finding is open on the record). " +
			"A record that still points at a resource about to be released or deleted is a dangling record, a subdomain takeover risk. dns_known false (dns_unknown_reason says why) means the link is unknown, never \"no records\". " +
			"The takeover check joins each record to the inventory and fires only once its target is gone, so a record pointing at a still-existing idle resource has no finding_id until the resource is released or deleted. " +
			"The Cost page's filters narrow it: category, reason, account_id, region, type (exact match), dns_dangling (true: items DNS still points at; false: items no record in the collected DNS zones points at; an item whose link is unknown matches neither); sort saving_desc (default) or saving_asc (unpriced items always last); " +
			"group_by category, account, region, type or reason adds savings.groups, each group's count, priced, not_priced, monthly_usd (absent when none is priced) and monthly_is_floor, over every matching item. " +
			"savings.monthly_usd is the grand total over every idle resource whatever the filter; savings.items_total counts the matching ones and savings.matched_monthly_usd sums their priced ones (matched_monthly_is_floor true: it can only be higher). " +
			"The read stops at read_limit (500, shared across the reasons), and savings.truncated true means more exist, so every count and total is then a floor; savings_items is one page of the matching items in sort order " +
			fmt.Sprintf("(limit, default %d, at most %d; next_cursor, present while more remain, passed back as cursor reads the next page), ", defaultSavingsLimit, maxSavingsLimit) +
			"each with evidence, the action, monthly_usd (absent when not priced, with not_priced_reason), owner, environment and asset_path (the UI link). " +
			"savings.monthly_usd sums every priced item, not only this page, and is absent when no figure can be given; monthly_is_floor true means the real figure can only be higher " +
			"(not_priced, stale = resources idle by the same rule last seen over 48h ago, unassessed = resources whose idleness could not be decided: the volumes, instances or AMIs of their account and region, a balancer's listeners or target registrations, a snapshot's source volume id, or an instance's stop time were not read, truncated, or unread_types = idle types whose inventory is not being collected). " +
			"NAT gateways, ECR repositories and S3 buckets are not assessed: NAT gateways are not collected, and image and object sizes are not. " +
			"collection is GET /api/cost/status: per-connector collection outcome and the IAM permission collection needs. " +
			"cost_at_risk is GET /api/findings/cost-at-risk at its defaults (min_score in the result, the high band floor): billed resource types carrying serious findings, " +
			"a count with no dollar figure. total is the population; returned is only the page size. " +
			"With connector_id (a connector from collection) it adds that connector's Cost page panels: anomalies (GET /api/cost/anomalies: a service whose latest daily cost departs from its rolling average, with delta_usd) " +
			"and snapshots (GET /api/cost/snapshots: daily cost per account and service over days, default 30). anomalies_collection_known false and anomalies_uncovered_connectors identify missing or failed collection; old anomalies cannot establish a clean current result.",
		InputSchema: objSchema(map[string]any{
			"connector_id": strProp("optional: also return this connector's anomalies and daily snapshots"),
			"days":         intProp(fmt.Sprintf("with connector_id: snapshot window in days (1-%d, default %d)", maxCostDays, defaultCostDays)),
			"limit":        intProp(fmt.Sprintf("savings_items page size (1-%d, default %d)", maxSavingsLimit, defaultSavingsLimit)),
			"cursor":       strProp("next_cursor of the previous page, to read the next page of savings_items"),
			"category":     strProp("savings filter: category (hygiene)"),
			"reason":       strProp("savings filter: idle reason (unattached_volume, unassociated_ip, orphaned_snapshot, unused_ami, idle_load_balancer, stopped_instance)"),
			"account_id":   strProp("savings filter: AWS account id"),
			"region":       strProp("savings filter: region"),
			"type":         strProp("savings filter: asset type (ebs_volume, elastic_ip, ebs_snapshot, ami, load_balancer, ec2_instance)"),
			"dns_dangling": boolProp("savings filter: true keeps the items DNS still points at, false those no record in the collected DNS zones points at (an unknown link matches neither)"),
			"sort":         strProp("savings order: saving_desc (default) or saving_asc"),
			"group_by":     strProp("savings grouping: category, account, region, type or reason"),
		}),
		handler: func(ctx context.Context, args map[string]any) (any, error) {
			connectorID, err := optionalString(args, "connector_id")
			if err != nil {
				return nil, fmt.Errorf("get_cost_summary: %w", err)
			}
			days, err := optionalInt(args, "days")
			if err != nil {
				return nil, fmt.Errorf("get_cost_summary: %w", err)
			}
			switch {
			case days != 0 && connectorID == "":
				return nil, fmt.Errorf("get_cost_summary: %w: days goes with connector_id", errInvalidParams)
			case days < 0 || days > maxCostDays:
				return nil, fmt.Errorf("get_cost_summary: %w: days must be between 1 and %d", errInvalidParams, maxCostDays)
			case days == 0:
				days = defaultCostDays
			}
			limit, err := optionalInt(args, "limit")
			if err != nil {
				return nil, fmt.Errorf("get_cost_summary: %w", err)
			}
			if limit < 0 || limit > maxSavingsLimit {
				return nil, fmt.Errorf("get_cost_summary: %w: limit must be between 1 and %d", errInvalidParams, maxSavingsLimit)
			}
			if limit == 0 {
				limit = defaultSavingsLimit
			}
			q, err := savingsQuery(args)
			if err != nil {
				return nil, fmt.Errorf("get_cost_summary: %w", err)
			}
			q.Limit = limit
			report, err := status.Report(ctx)
			if err != nil {
				return nil, fmt.Errorf("get_cost_summary: %w", err)
			}
			risk, err := atRisk.CostAtRisk(ctx, finding.CostAtRiskDefaultMinScore, finding.CostAtRiskDefaultLimit)
			if err != nil {
				return nil, fmt.Errorf("get_cost_summary: %w", err)
			}
			billed, err := spend.Spend(ctx)
			if err != nil {
				return nil, fmt.Errorf("get_cost_summary: %w", err)
			}
			idle, err := savings.Opportunities(ctx)
			if err != nil {
				return nil, fmt.Errorf("get_cost_summary: %w", err)
			}
			// A cursor past the end (the list shrank since) is an empty page
			// beside items_total.
			savingsResp := costdata.NewOpportunitiesResponse(idle, q)
			out := map[string]any{
				"spend":         costdata.NewSpendResponse(billed),
				"savings":       costSavings{OpportunitiesResponse: savingsResp},
				"savings_items": savingsResp.Items,
				"collection":    costdata.NewStatusResponse(report),
				"cost_at_risk":  finding.NewCostAtRiskResponse(risk),
			}
			if savingsResp.NextCursor != "" {
				out["next_cursor"] = savingsResp.NextCursor
			}
			if connectorID == "" {
				return out, nil
			}
			anomalies, err := status.GetAnomalies(ctx, connectorID)
			if err != nil {
				return nil, fmt.Errorf("get_cost_summary: anomalies: %w", err)
			}
			snaps, err := status.GetSnapshots(ctx, connectorID, days)
			if err != nil {
				return nil, fmt.Errorf("get_cost_summary: snapshots: %w", err)
			}
			coverage := costdata.NewAnomaliesPage(anomalies, report, connectorID)
			out["anomalies"], out["snapshots"] = coverage.Items, costdata.NewSnapshotsResponse(snaps)
			out["anomalies_collection_known"], out["anomalies_uncovered_connectors"] = coverage.CollectionKnown, coverage.UncoveredConnectors
			return out, nil
		},
	})
	return h
}

// savingsQuery reads get_cost_summary's savings filters, sort, grouping and
// cursor, validated as GET /api/cost/opportunities validates them.
func savingsQuery(args map[string]any) (costdata.OpportunityQuery, error) {
	var q costdata.OpportunityQuery
	fields := []struct {
		name string
		dst  *string
	}{
		{"category", &q.Category}, {"reason", &q.Reason}, {"account_id", &q.AccountID},
		{"region", &q.Region}, {"type", &q.Type}, {"sort", &q.Sort}, {"group_by", &q.GroupBy},
	}
	for _, f := range fields {
		v, err := optionalString(args, f.name)
		if err != nil {
			return costdata.OpportunityQuery{}, err
		}
		*f.dst = v
	}
	if _, ok := args["dns_dangling"]; ok {
		b, err := optionalBool(args, "dns_dangling")
		if err != nil {
			return costdata.OpportunityQuery{}, err
		}
		q.DNSDangling = &b
	}
	cursor, err := optionalString(args, "cursor")
	if err != nil {
		return costdata.OpportunityQuery{}, err
	}
	if q.Offset, err = offsetCursor(cursor); err != nil {
		return costdata.OpportunityQuery{}, err
	}
	if err := q.Validate(); err != nil {
		return costdata.OpportunityQuery{}, fmt.Errorf("%w: %w", errInvalidParams, err)
	}
	return q, nil
}

// LLMUsageReader reads the LLM spend summary. *llmusage.Service implements it.
type LLMUsageReader interface {
	Summary(ctx context.Context, month string) (llmusage.Summary, error)
}

// llmUsageResult is GET /api/llm/usage plus, with no monthly budget set, a
// note for the agent that 0 means unlimited (monthly_budget_configured on the
// response says so for every reader).
type llmUsageResult struct {
	llmusage.SummaryResponse
	BudgetNote string `json:"budget_note,omitempty"`
}

const noLLMBudgetNote = "No monthly LLM budget is configured: monthly_budget_usd 0 means unlimited, not exhausted. Spend is still recorded."

// WithLLMUsage registers the read-only get_llm_usage tool. Like the REST route
// it is admin only.
func (h *Handler) WithLLMUsage(r LLMUsageReader) *Handler {
	h.register(tool{
		Name:        "get_llm_usage",
		Annotations: annRead,
		Description: "This month's LLM spend and budgets, as GET /api/llm/usage (admin only): spend by purpose and model, the interactive/background split, " +
			"the monthly, interactive and per-user budgets, and unrecorded spend. A budget of 0 means unlimited; monthly_budget_configured says whether one is set. " +
			"unrecorded_known is false: unrecorded_usd is process-local and may miss other processes or earlier failures; recorded spend totals are lower bounds. " +
			"default_price_used_for_models lists the models whose recorded calls were charged at the high fallback price, from what each call stored; " +
			"price_source_known false means some calls were recorded before that was stored, so the list is partial (unknown for earlier calls), never complete. " +
			"unpriced_models lists the models the current LLM_PRICES leaves at the fallback.",
		InputSchema: objSchema(nil),
		handler: func(ctx context.Context, _ map[string]any) (any, error) {
			if u, ok := auth.UserFromContext(ctx); !ok || u.Role != auth.RoleAdmin {
				return nil, errForbidden
			}
			sum, err := r.Summary(ctx, "")
			if err != nil {
				return nil, fmt.Errorf("get_llm_usage: %w", err)
			}
			out := llmUsageResult{SummaryResponse: llmusage.NewSummaryResponse(sum)}
			if !out.MonthlyBudgetConfigured {
				out.BudgetNote = noLLMBudgetNote
			}
			return out, nil
		},
	})
	return h
}
