package costdata

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/pkg/errs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// SpendReader and OpportunityReader are the two reads behind the Cost page.
// MCP get_cost_summary calls the same methods and shapes them with the same
// New*Response functions, so the page and an agent cannot disagree.
type SpendReader interface {
	Spend(ctx context.Context) (SpendSummary, error)
}

// OpportunityReader reads the idle-resource savings; see SpendReader.
type OpportunityReader interface {
	Opportunities(ctx context.Context) (OpportunityReport, error)
}

// Spend source labels: what kind of number each section is.
const (
	KindActual    = "actual"
	KindEstimated = "estimated"

	SpendSource  = "AWS Cost Explorer (GetCostAndUsage)"
	SavingSource = "Vulngraph inventory (resources seen in the last 48 hours) priced at list prices"
)

type dailySpendResponse struct {
	Date        string  `json:"date"`
	CostUSD     float64 `json:"cost_usd"`
	Accounts    int     `json:"accounts_reporting"`
	Provisional bool    `json:"provisional"`
}

type serviceSpendResponse struct {
	Service   string  `json:"service"`
	CostUSD   float64 `json:"cost_usd"`
	Last7USD  float64 `json:"last_7d_usd"`
	Prior7USD float64 `json:"prior_7d_usd"`
}

type accountSpendResponse struct {
	AccountID    string   `json:"account_id"`
	AccountKnown bool     `json:"account_known"`
	CostUSD      float64  `json:"cost_usd"`
	DaysReported int      `json:"days_reported"`
	LatestDate   string   `json:"latest_date"`
	ConnectorIDs []string `json:"connector_ids"`
}

type connectorCoverageResponse struct {
	ConnectorID  string `json:"connector_id"`
	Name         string `json:"name"`
	AccountID    string `json:"account_id,omitempty"`
	AccountKnown bool   `json:"account_known"`
	Outcome      string `json:"outcome"`
	Priced       bool   `json:"priced"`
	Accounts     int    `json:"accounts"`
	LatestDate   string `json:"latest_date,omitempty"`
}

type weekChangeResponse struct {
	Known       bool    `json:"known"`
	Reason      string  `json:"reason,omitempty"`
	Last7Start  string  `json:"last_7d_start,omitempty"`
	Last7End    string  `json:"last_7d_end,omitempty"`
	Prior7Start string  `json:"prior_7d_start,omitempty"`
	Prior7End   string  `json:"prior_7d_end,omitempty"`
	Last7USD    float64 `json:"last_7d_usd"`
	Prior7USD   float64 `json:"prior_7d_usd"`
}

// SpendResponse is GET /api/cost/summary and the spend half of MCP
// get_cost_summary. total_usd is absent when collected is false: unknown,
// not $0.
type SpendResponse struct {
	Kind                string                      `json:"kind"`
	Source              string                      `json:"source"`
	Basis               string                      `json:"basis"`
	Currency            string                      `json:"currency"`
	Collected           bool                        `json:"collected"`
	TotalsComplete      bool                        `json:"totals_complete"`
	PartialReason       string                      `json:"partial_reason,omitempty"`
	WindowDays          int                         `json:"window_days"`
	WindowStart         string                      `json:"window_start,omitempty"`
	WindowEnd           string                      `json:"window_end,omitempty"`
	LastCollectedAt     string                      `json:"last_collected_at,omitempty"`
	TotalUSD            *float64                    `json:"total_usd,omitempty"`
	AccountsBilled      int                         `json:"accounts_billed"`
	ConnectorsTotal     int                         `json:"connectors_total"`
	ConnectorsReporting int                         `json:"connectors_reporting"`
	ConnectorsUnpriced  int                         `json:"connectors_not_priced"`
	ConnectorsStale     int                         `json:"connectors_stale"`
	Daily               []dailySpendResponse        `json:"daily"`
	Services            []serviceSpendResponse      `json:"services"`
	Accounts            []accountSpendResponse      `json:"accounts"`
	Connectors          []connectorCoverageResponse `json:"connectors"`
	Week                weekChangeResponse          `json:"week"`
}

func date(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Format(time.DateOnly)
}

// NewSpendResponse shapes a SpendSummary for the wire.
func NewSpendResponse(s SpendSummary) SpendResponse {
	out := SpendResponse{
		Kind:            KindActual,
		Source:          SpendSource,
		Basis:           CostBasis,
		Currency:        "USD",
		Collected:       s.Collected,
		WindowDays:      s.WindowDays,
		AccountsBilled:  len(s.Accounts),
		ConnectorsTotal: len(s.Connectors),
		Daily:           make([]dailySpendResponse, len(s.Daily)),
		Services:        make([]serviceSpendResponse, len(s.Services)),
		Accounts:        make([]accountSpendResponse, len(s.Accounts)),
		Connectors:      make([]connectorCoverageResponse, len(s.Connectors)),
		Week: weekChangeResponse{
			Known: s.Week.Known, Reason: s.Week.Reason,
			Last7Start: date(s.Week.Last7Start), Last7End: date(s.Week.Last7End),
			Prior7Start: date(s.Week.Prior7Start), Prior7End: date(s.Week.Prior7End),
			Last7USD: s.Week.Last7USD, Prior7USD: s.Week.Prior7USD,
		},
	}
	if s.Collected {
		total := s.TotalUSD
		out.TotalUSD = &total
		out.WindowStart, out.WindowEnd = date(s.WindowStart), date(s.WindowEnd)
	} else {
		out.Week = weekChangeResponse{Reason: "no spend is stored"}
	}
	if !s.LastCollectedAt.IsZero() {
		out.LastCollectedAt = s.LastCollectedAt.UTC().Format(time.RFC3339)
	}
	for i, d := range s.Daily {
		out.Daily[i] = dailySpendResponse{Date: date(d.Date), CostUSD: d.CostUSD, Accounts: d.Accounts, Provisional: d.Provisional}
	}
	for i, v := range s.Services {
		out.Services[i] = serviceSpendResponse(v)
	}
	for i, a := range s.Accounts {
		out.Accounts[i] = accountSpendResponse{
			AccountID: a.AccountID, AccountKnown: a.AccountKnown, CostUSD: a.CostUSD,
			DaysReported: a.DaysReported, LatestDate: date(a.LatestDate), ConnectorIDs: a.Connectors,
		}
	}
	for i, c := range s.Connectors {
		out.Connectors[i] = connectorCoverageResponse{
			ConnectorID: c.ConnectorID, Name: c.Name, AccountID: c.AccountID, AccountKnown: c.AccountKnown,
			Outcome: c.Outcome, Priced: c.Priced, Accounts: c.Accounts, LatestDate: date(c.LatestDate),
		}
		// A connector whose latest collection did not complete (a failure,
		// store_error included, or not_attempted when the run ran out of
		// time) is not reporting: the spend it holds is from an older run.
		// One with no recorded attempt keeps what it stored.
		switch {
		case !c.Priced:
			out.ConnectorsUnpriced++
		case c.Outcome == "" || c.Outcome == OutcomeOK || c.Outcome == OutcomeEmpty:
			out.ConnectorsReporting++
		default:
			out.ConnectorsStale++
		}
	}
	var reasons []string
	if !s.Collected {
		reasons = append(reasons, "no spend is stored")
	}
	if out.ConnectorsUnpriced > 0 {
		reasons = append(reasons, "some connectors have no stored spend")
	}
	if out.ConnectorsStale > 0 {
		reasons = append(reasons, "some connectors have stale spend")
	}
	out.TotalsComplete = len(reasons) == 0
	out.PartialReason = strings.Join(reasons, "; ")
	return out
}

type opportunityResponse struct {
	AssetID         string   `json:"asset_id"`
	AssetPath       string   `json:"asset_path"`
	Name            string   `json:"name"`
	Type            string   `json:"type"`
	Region          string   `json:"region"`
	AccountID       string   `json:"account_id"`
	Reason          string   `json:"reason"`
	Category        string   `json:"category"`
	Evidence        string   `json:"evidence"`
	Action          string   `json:"action"`
	Priced          bool     `json:"priced"`
	MonthlyUSD      *float64 `json:"monthly_usd,omitempty"`
	PriceBasis      string   `json:"price_basis,omitempty"`
	NotPricedReason string   `json:"not_priced_reason,omitempty"`
	Owner           string   `json:"owner,omitempty"`
	OwnerKnown      bool     `json:"owner_known"`
	Environment     string   `json:"environment"`
	LastSeen        string   `json:"last_seen,omitempty"`
	// dns_known false: whether DNS still resolves here is unknown
	// (dns_unknown_reason), never "no records".
	DNSKnown            bool                `json:"dns_known"`
	DNSUnknownReason    string              `json:"dns_unknown_reason,omitempty"`
	DNSRecords          []dnsRecordResponse `json:"dns_records"`
	DNSRecordsTruncated bool                `json:"dns_records_truncated"`
	DNSFindingsKnown    bool                `json:"dns_findings_known"`
	DNSNote             string              `json:"dns_note,omitempty"`
}

// dnsRecordResponse is one DNS record that still resolves to an idle
// resource, with its open subdomain-takeover finding when one exists.
type dnsRecordResponse struct {
	RecordID     string `json:"record_id"`
	RecordPath   string `json:"record_path"`
	Name         string `json:"name,omitempty"`
	RecordType   string `json:"record_type,omitempty"`
	MatchedValue string `json:"matched_value,omitempty"`
	FindingID    string `json:"finding_id,omitempty"`
	FindingPath  string `json:"finding_path,omitempty"`
	CheckID      string `json:"check_id,omitempty"`
}

type opportunityGroupResponse struct {
	Key            string   `json:"key"`
	Count          int      `json:"count"`
	Priced         int      `json:"priced"`
	NotPriced      int      `json:"not_priced"`
	MonthlyUSD     *float64 `json:"monthly_usd,omitempty"`
	MonthlyIsFloor bool     `json:"monthly_is_floor"`
}

// OpportunitiesResponse is GET /api/cost/opportunities and the savings half
// of MCP get_cost_summary. Every dollar in it is an estimate. monthly_usd is
// the grand total over every idle resource read, whatever the filter, and is
// absent when no figure can be given; monthly_is_floor says the real figure
// can only be higher. items_total and matched_monthly_usd are the count and
// total of the items matching the filter (all of them, not only this page),
// and groups their totals by group_by.
type OpportunitiesResponse struct {
	Kind                  string                     `json:"kind"`
	Source                string                     `json:"source"`
	PricingBasis          string                     `json:"pricing_basis"`
	Currency              string                     `json:"currency"`
	Period                string                     `json:"period"`
	MonthlyUSD            *float64                   `json:"monthly_usd,omitempty"`
	MonthlyIsFloor        bool                       `json:"monthly_is_floor"`
	Priced                int                        `json:"priced"`
	NotPriced             int                        `json:"not_priced"`
	Stale                 int                        `json:"stale"`
	Unassessed            int                        `json:"unassessed"`
	Truncated             bool                       `json:"truncated"`
	ReadLimit             int                        `json:"read_limit"`
	UnreadTypes           []string                   `json:"unread_types"`
	Sort                  string                     `json:"sort"`
	GroupBy               string                     `json:"group_by,omitempty"`
	ItemsTotal            int                        `json:"items_total"`
	MatchedMonthlyUSD     *float64                   `json:"matched_monthly_usd,omitempty"`
	MatchedMonthlyIsFloor bool                       `json:"matched_monthly_is_floor"`
	Groups                []opportunityGroupResponse `json:"groups,omitempty"`
	NextCursor            string                     `json:"next_cursor,omitempty"`
	Items                 []opportunityResponse      `json:"items"`
}

// ParseOpportunityQuery reads the savings filters, sort, grouping and page
// from a query string. No limit means every matching item.
func ParseOpportunityQuery(v url.Values) (OpportunityQuery, error) {
	q := OpportunityQuery{
		Category: v.Get("category"), Reason: v.Get("reason"), AccountID: v.Get("account_id"),
		Region: v.Get("region"), Type: v.Get("type"), Sort: v.Get("sort"), GroupBy: v.Get("group_by"),
	}
	if raw := v.Get("dns_dangling"); raw != "" {
		b, err := strconv.ParseBool(raw)
		if err != nil {
			return OpportunityQuery{}, fmt.Errorf("%w: dns_dangling must be true or false", ErrInvalidQuery)
		}
		q.DNSDangling = &b
	}
	if raw := v.Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			return OpportunityQuery{}, fmt.Errorf("%w: limit must be between 1 and %d", ErrInvalidQuery, MaxSavingsPage)
		}
		q.Limit = n
	}
	if raw := v.Get("cursor"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			return OpportunityQuery{}, fmt.Errorf("%w: cursor is not one this server issued", ErrInvalidQuery)
		}
		q.Offset = n
	}
	if err := q.Validate(); err != nil {
		return OpportunityQuery{}, err
	}
	return q, nil
}

// NewOpportunitiesResponse shapes an OpportunityReport, narrowed and paged by
// q (see SelectOpportunities), for the wire.
func NewOpportunitiesResponse(r OpportunityReport, q OpportunityQuery) OpportunitiesResponse {
	v := SelectOpportunities(r, q)
	out := OpportunitiesResponse{
		Kind: KindEstimated, Source: SavingSource, PricingBasis: r.PricingBasis,
		Currency: "USD", Period: "month",
		MonthlyIsFloor: r.MonthlyIsFloor, Priced: r.Priced, NotPriced: r.NotPriced, Stale: r.Stale,
		Unassessed:            r.Unassessed,
		Truncated:             r.Truncated,
		ReadLimit:             MaxSavingsPage,
		UnreadTypes:           append([]string{}, r.Unread...),
		Sort:                  cmp.Or(q.Sort, SortSavingDesc),
		GroupBy:               q.GroupBy,
		ItemsTotal:            v.Matched,
		MatchedMonthlyIsFloor: v.MatchedIsFloor,
		Items:                 make([]opportunityResponse, len(v.Items)),
	}
	if r.MonthlyKnown {
		total := r.MonthlyUSD
		out.MonthlyUSD = &total
	}
	if v.MatchedKnown {
		matched := v.MatchedUSD
		out.MatchedMonthlyUSD = &matched
	}
	if v.NextOffset >= 0 {
		out.NextCursor = strconv.Itoa(v.NextOffset)
	}
	for _, g := range v.Groups {
		row := opportunityGroupResponse{Key: g.Key, Count: g.Count, Priced: g.Priced, NotPriced: g.NotPriced, MonthlyIsFloor: g.MonthlyIsFloor}
		// A group with nothing priced has no figure, not $0.
		if g.Priced > 0 || g.NotPriced == 0 {
			usd := g.MonthlyUSD
			row.MonthlyUSD = &usd
		}
		out.Groups = append(out.Groups, row)
	}
	for i, o := range v.Items {
		row := opportunityResponse{
			AssetID: o.AssetID, AssetPath: "/investigate/assets/" + url.PathEscape(o.AssetID),
			Name: o.Name, Type: o.Type, Region: o.Region, AccountID: o.AccountID,
			Reason: o.Reason, Category: o.Category, Evidence: o.Evidence, Action: o.Action,
			Priced: o.Priced, PriceBasis: o.PriceBasis, NotPricedReason: o.NotPricedReason,
			Owner: o.Owner, OwnerKnown: o.OwnerKnown, Environment: o.Environment,
			DNSKnown: o.DNSKnown, DNSUnknownReason: o.DNSUnknownReason, DNSRecords: []dnsRecordResponse{},
			DNSRecordsTruncated: o.DNSRecordsTruncated, DNSFindingsKnown: o.DNSFindingsKnown, DNSNote: o.DNSNote,
		}
		for _, d := range o.DNSRecords {
			rec := dnsRecordResponse{
				RecordID: d.RecordID, RecordPath: "/investigate/assets/" + url.PathEscape(d.RecordID),
				Name: d.Name, RecordType: d.RecordType, MatchedValue: d.MatchedValue, FindingID: d.FindingID, CheckID: d.CheckID,
			}
			if d.FindingID != "" {
				rec.FindingPath = "/investigate/findings/" + url.PathEscape(d.FindingID)
			}
			row.DNSRecords = append(row.DNSRecords, rec)
		}
		if o.Priced {
			usd := o.MonthlyUSD
			row.MonthlyUSD = &usd
		}
		if !o.LastSeen.IsZero() {
			row.LastSeen = o.LastSeen.UTC().Format(time.RFC3339)
		}
		out.Items[i] = row
	}
	return out
}

// Summary handles GET /api/cost/summary: billed spend over the last 30
// stored days, by day, service and account.
func (h *Handler) Summary(w http.ResponseWriter, r *http.Request) {
	s, err := h.svc.Spend(r.Context())
	if err != nil {
		log.FromContext(r.Context()).Error().Err(err).Msg("cost spend summary failed")
		errs.WriteHTTPError(w, errs.Internal("failed to read billed spend"))
		return
	}
	writeJSON(r.Context(), w, http.StatusOK, NewSpendResponse(s))
}

// OpportunitiesList handles GET /api/cost/opportunities: idle resources
// priced as estimated monthly savings, filtered by category, reason,
// account_id, region, type and dns_dangling, sorted by sort, grouped by group_by and paged
// by limit and cursor.
func (h *Handler) OpportunitiesList(w http.ResponseWriter, r *http.Request) {
	q, err := ParseOpportunityQuery(r.URL.Query())
	if err != nil {
		errs.WriteHTTPError(w, errs.InvalidInput(err.Error()))
		return
	}
	rep, err := h.svc.Opportunities(r.Context())
	if err != nil {
		log.FromContext(r.Context()).Error().Err(err).Msg("cost savings opportunities failed")
		if errors.Is(err, ErrOpportunitiesUnavailable) {
			errs.WriteHTTPError(w, errs.Unavailable("savings opportunities need the asset inventory"))
			return
		}
		errs.WriteHTTPError(w, errs.Internal("failed to read savings opportunities"))
		return
	}
	writeJSON(r.Context(), w, http.StatusOK, NewOpportunitiesResponse(rep, q))
}
