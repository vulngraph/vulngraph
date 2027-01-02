package mcp

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	"github.com/vulngraph/vulngraph/internal/app/assetctx"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// FindingSummarizer counts the open findings. *finding.Service implements it.
type FindingSummarizer interface {
	Summary(ctx context.Context, f finding.Filter) (finding.Summary, error)
}

// list_findings' page size: the default is small enough that a page of rows
// fits under maxResultBytes, and the maximum is what still fits at all.
const (
	defaultFindingsLimit = 50
	maxFindingsLimit     = 100
)

// scoreOrderMovedHint is what a sort=score page says when findings were
// re-scored after its walk began.
const scoreOrderMovedHint = "findings were re-scored after this walk's first page, so rows may have been skipped or repeated and these pages do not add up to the set; " +
	"to enumerate it, page again with sort=detected (first-seen order, which re-scoring does not move)"

var listFindingsArgs = listArgs{
	strs:  []string{"source", "provider", "resource_id", "check_id", "ids", "cluster", "owner", "environment", "must_fix_class", "category", "q", "sort", "cursor"},
	bools: []string{"must_fix", "safe", "include_resolved", "live_only"},
	ints:  []string{"limit", "min_score"},
}

func (h *Handler) registerListFindings(findings FindingLister) {
	h.register(tool{
		Name:        "list_findings",
		Annotations: annRead,
		pages:       "findings",
		pageCount:   "count",
		Description: "List security findings with the filters of the Findings page, one page at a time: " +
			"pass next_cursor back as cursor for the next page (absent on the last page). " +
			"Each row carries its suppression standing: is_suppressed / exception_expired are only present when suppression_known is true; " +
			"suppression_known false means NOT MEASURED, never 'not suppressed'. " +
			"Resolved findings are left out unless include_resolved is true. " +
			"To enumerate a whole set (for example every must-fix finding, as the Findings Urgent tab shows), page with sort=detected and cursor until next_cursor is absent and the result has no response_truncated: " +
			"scores are rewritten while findings are re-scored, so a sort=score walk can skip or repeat rows, and a page that says score_order_moved true means this walk's pages do not add up to the set. " +
			"count is the rows on this page, never the size of the set. " +
			"A page over the response cap is shortened: response_truncated says how many rows were kept, count is then those rows, and next_cursor is left out (next_cursor_dropped) because it would skip the dropped rows, so follow its how_to_page rather than stopping. " +
			"dependents is present only when dependents_known is true: false means NOT MEASURED (the read failed, or the graph does not model what depends on that type), never 'nothing depends on it'; dependents_lower_bound true means at least that many. " +
			"For repo, repo_complete false and repo_truncated true mean the graph lookup was bounded or its row count was unknown; even a complete graph lookup covers only modelled lineage, not the entire estate. " +
			"Rows leave out the long free text (description, remediation, metadata): get_finding_context returns them for one finding.",
		InputSchema: objSchema(map[string]any{
			"source":           strProp("filter by source (cspm, supply_chain, iac, aws_guardduty, ...; nuclei is historical); an unknown source is refused with the known ones"),
			"provider":         strProp("filter by provider, as the Findings page provider filter: aws, azure, cloudflare, gcp, github, google, kubernetes, oci, okta or unknown (every provider the inventory carries). A finding belongs to the provider its source names (aws_guardduty, gcp_scc, azure_defender, ghas_*, ci_access), else to the provider of the asset it is on, and a package finding to the provider of every image, host or repository that ships it; unknown is the findings that resolve to no provider"),
			"severity":         strProp("filter by severity: critical, high, medium, low or info"),
			"resource_id":      strProp("only findings on this resource id"),
			"repo":             strProp("only findings on this repository or on assets the graph links to it via defined_in / deployment lineage (org/name); refused to account-limited credentials"),
			"check_id":         strProp("only findings of this check"),
			"ids":              strProp("only these exact finding ids, comma-separated (at most 500): a review-queue cluster's finding_ids, the set the UI's cluster link opens"),
			"cluster":          strProp("only the findings of the review-queue cluster with this cluster_key (from get_review_queue), read again from a queue scan of its action class, whatever its size, as the UI's cluster link opens; it may differ from an earlier get_review_queue answer when decisions changed since or that answer's scan was cut. Not with ids; refused to a credential limited to some accounts. cluster_complete false means the queue scan was cut, so the cluster may hold more"),
			"live_only":        boolProp("with check_id, only that check's live evidence as get_compliance counts it: no IaC declaration and no verified-gone resource (the UI's compliance 'View findings' link)"),
			"owner":            strProp("only findings of this resolved owner team, matched across the team's alias group (Settings → Ownership) and without an email domain, or 'unowned' for findings whose owner resolved to nobody"),
			"environment":      strProp("only findings on assets of this environment: prod, staging, dev or unknown"),
			"min_score":        intProp("only findings with an enriched score of at least this, 0 to 100"),
			"must_fix":         boolProp("true: only findings classed must-fix, the UI's Urgent tab (the same as must_fix_class must_fix). false is refused, never 'not must-fix': omit it, or pass must_fix_class"),
			"must_fix_class":   strProp("only findings of this urgency class: must_fix (the Urgent tab), elevated, unproven (a privilege-escalation path whose escalation was not measured, ranked below elevated), contained, controlled, routine, or unknown (no class: never enriched, or its evidence was missing); an empty value is an error"),
			"category":         strProp("only findings of this type, the Findings page's type filter: privesc, k8s, exposure, dns, cert, vulnerability, network or audit"),
			"q":                strProp("the Findings page's search: text in the title, check or resource (2-200 characters)"),
			"safe":             boolProp("true: only findings classed safe to fix; with min_score 50 it is the UI's Quick wins tab. false is refused, never 'not safe': omit it"),
			"include_resolved": boolProp("also return findings that have been resolved (default false)"),
			"sort":             strProp("score (highest enriched score first, the default) or detected (newest first: by first_detected_at, when the finding first appeared, not by the last re-observation)"),
			"limit":            intProp(fmt.Sprintf("page size (1-%d, default %d)", maxFindingsLimit, defaultFindingsLimit)),
			"cursor":           strProp("next_cursor of the previous page"),
		}),
		handler: func(ctx context.Context, args map[string]any) (any, error) {
			q, err := listFindingsArgs.query(args)
			if err != nil {
				return nil, fmt.Errorf("list_findings: %w", err)
			}
			if err := enumArg(args, "source", finding.KnownSources()); err != nil {
				return nil, fmt.Errorf("list_findings: %w", err)
			}
			if !q.Has("limit") {
				q.Set("limit", strconv.Itoa(defaultFindingsLimit))
			}
			if n, _ := strconv.Atoi(q.Get("limit")); n < 1 || n > maxFindingsLimit {
				return nil, fmt.Errorf("list_findings: %w: limit must be between 1 and %d", errInvalidParams, maxFindingsLimit)
			}
			if raw := args["severity"]; raw != nil {
				s, _ := raw.(string)
				if s == "" {
					return nil, fmt.Errorf("list_findings: %w: severity must be one of critical, high, medium, low, info", errInvalidParams)
				}
				q.Set("severity", s)
			}
			if sort := q.Get("sort"); sort != "" && sort != "score" && sort != "detected" {
				return nil, fmt.Errorf("list_findings: %w: sort must be score or detected", errInvalidParams)
			}
			if q.Get("live_only") == "true" && q.Get("check_id") == "" {
				// The REST list also takes checks; this tool names only check_id.
				return nil, fmt.Errorf("list_findings: %w: live_only needs check_id", errInvalidParams)
			}
			f, err := finding.ParseListFilter(q)
			if err != nil {
				return nil, fmt.Errorf("list_findings: %w: %s", errInvalidParams, err)
			}
			complete, err := h.applyCluster(ctx, args, &f)
			if err != nil {
				return nil, fmt.Errorf("list_findings: %w", err)
			}
			f.ResourceAccountIn = scopeAccounts(ctx)
			var fs []finding.Finding
			var repoComplete *bool
			if _, present := args["repo"]; present {
				fs, repoComplete, err = h.listRepoFindings(ctx, findings, args, f)
			} else {
				fs, err = findings.List(ctx, f)
			}
			if errors.Is(err, finding.ErrBadCursor) {
				return nil, fmt.Errorf("list_findings: %w: invalid cursor", errInvalidParams)
			}
			if err != nil {
				return nil, fmt.Errorf("list_findings: %w", err)
			}
			rows := h.findingRows(ctx, fs)
			for i := range rows {
				rows[i].Description, rows[i].Remediation, rows[i].Metadata = "", "", nil
			}
			out := map[string]any{"findings": rows, "count": len(fs)}
			if repoComplete != nil {
				out["repo_complete"] = *repoComplete
				out["repo_truncated"] = !*repoComplete
			}
			if complete != nil {
				out["cluster_complete"] = *complete
			}
			if next := finding.NextCursor(fs, f); next != "" {
				out["next_cursor"] = next
			}
			moved, err := findings.ScoreOrderMoved(ctx, f)
			if err != nil {
				// As GET /api/findings: unchecked is not unmoved.
				log.FromContext(ctx).Warn().Err(err).Msg("list_findings: score order check failed")
				moved = true
			}
			if moved {
				out["score_order_moved"] = true
				out["how_to_enumerate"] = scoreOrderMovedHint
			}
			return out, nil
		},
	})
}

// WithQueueClusters lets list_findings take cluster, resolved as
// GET /api/findings?cluster= resolves it.
func (h *Handler) WithQueueClusters(c finding.QueueClusters) *Handler {
	h.queueClusters = c
	return h
}

// applyCluster narrows f to the queue cluster the cluster argument names and
// returns whether the queue read all of it (nil without the argument). An
// unknown cluster is invalid params, never every finding.
func (h *Handler) applyCluster(ctx context.Context, args map[string]any, f *finding.Filter) (*bool, error) {
	key, _ := args["cluster"].(string)
	if key == "" {
		return nil, nil
	}
	switch {
	case scopeAccounts(ctx) != nil:
		// The review queue spans every account, as get_review_queue does: a
		// credential limited to some is refused, never told another account's
		// cluster through its size or cluster_complete.
		return nil, fmt.Errorf("%w: cluster reads the estate-wide review queue, which a credential limited to some accounts cannot read", errInvalidParams)
	case len(f.IDIn) > 0:
		return nil, fmt.Errorf("%w: pass cluster or ids, not both", errInvalidParams)
	case h.queueClusters == nil:
		return nil, fmt.Errorf("%w: cluster is not available on this server", errInvalidParams)
	}
	ids, complete, err := h.queueClusters.ClusterFindingIDs(ctx, key)
	if err != nil {
		return nil, fmt.Errorf("queue cluster: %w", err)
	}
	if len(ids) == 0 {
		return nil, fmt.Errorf("%w: no pending queue cluster %q", errInvalidParams, key)
	}
	f.IDIn = ids
	return &complete, nil
}

// findingRows shapes findings for the wire, with their suppression standing
// when a source for it is attached and unmeasured otherwise.
func (h *Handler) findingRows(ctx context.Context, fs []finding.Finding) []assetctx.FindingView {
	if h.annotate == nil {
		return assetctx.Unmeasured(fs)
	}
	return h.annotate.Annotate(ctx, fs)
}

// WithFindingSummary registers the read-only get_findings_summary tool.
func (h *Handler) WithFindingSummary(s FindingSummarizer) *Handler {
	h.findingSummary = s
	h.register(tool{
		Name:        "get_findings_summary",
		Annotations: annRead,
		Description: "The counts the Findings and Home pages show: open findings in total, by severity, by score band, by owner team, by environment (in both, the \"" + finding.SummaryNotEnrichedKey + "\" key is findings enrichment has not stamped yet, not a filter value) and by must-fix class (the \"" + finding.MustFixClassUnknown + "\" key is findings with no class: never enriched, or their evidence was missing, the value list_findings must_fix_class takes for them; must_fix is the Urgent tab's count), quick_wins (the Quick wins tab's count: safe to fix, pipeline band or above), " +
			"and unenriched (findings with no score yet: a score of 0 there is not a measurement). runtime_alerts are counted apart and are not in total. " +
			"The counts are a snapshot read at computed_at, at most a few minutes old. Optional source narrows it. " +
			"Not available to a credential limited to some accounts: the counts cover the whole estate.",
		InputSchema: objSchema(map[string]any{"source": strProp("count only findings of this source; an unknown source is refused with the known ones")}),
		handler: func(ctx context.Context, args map[string]any) (any, error) {
			src, ok := args["source"].(string)
			if args["source"] != nil && !ok {
				return nil, fmt.Errorf("get_findings_summary: %w: source must be a string", errInvalidParams)
			}
			if err := enumArg(args, "source", finding.KnownSources()); err != nil {
				return nil, fmt.Errorf("get_findings_summary: %w", err)
			}
			sum, err := s.Summary(ctx, finding.Filter{Source: src})
			if err != nil {
				return nil, fmt.Errorf("get_findings_summary: %w", err)
			}
			return finding.NewSummaryResponse(sum), nil
		},
	})
	return h
}
