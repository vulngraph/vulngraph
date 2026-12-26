package costdata

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/vulngraph/vulngraph/pkg/errs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// SecurityFindingSource is the finding source the worker records security
// spend anomalies under, so a client can open them on the Findings page.
const SecurityFindingSource = "aws_cost_anomaly"

// NotCoveredSustainedCPU names the compromise sign cost data cannot show.
const NotCoveredSustainedCPU = "Sustained high CPU on one instance is not covered: Cost Explorer reports spend per account and usage type, not per-instance utilization. It would need CloudWatch per-instance metrics (cloudwatch:GetMetricData)."

// SecurityReader runs the security spend rules. *Service implements it.
type SecurityReader interface {
	SecurityAnomalies(ctx context.Context) (SecurityReport, error)
}

// SecurityHandler serves GET /api/cost/security-anomalies.
type SecurityHandler struct {
	svc SecurityReader
}

func NewSecurityHandler(svc SecurityReader) *SecurityHandler { return &SecurityHandler{svc: svc} }

type securityThresholdsResponse struct {
	MinDailyUSD     float64  `json:"min_daily_usd"`
	SpikeMultiple   float64  `json:"spike_multiple"`
	MinBaselineDays int      `json:"min_baseline_days"`
	EvalDays        int      `json:"eval_days"`
	InstanceClasses []string `json:"instance_classes"`
	AllowedRegions  []string `json:"allowed_regions"`
}

type securityConnectorResponse struct {
	ConnectorID string `json:"connector_id"`
	Name        string `json:"name"`
	Status      string `json:"status"`
	Reason      string `json:"reason,omitempty"`
	WindowStart string `json:"window_start,omitempty"`
	WindowEnd   string `json:"window_end,omitempty"`
}

// securityRegionRulesResponse says whether the unusual-region rules ran.
type securityRegionRulesResponse struct {
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
}

type securityAccountResponse struct {
	AccountID   string `json:"account_id"`
	Status      string `json:"status"`
	Reason      string `json:"reason"`
	HistoryDays int    `json:"history_days"`
}

// SecurityAnomalyResponse is one rule fired on one subject. baseline_usd is
// absent when baseline_known is false: the subject had no baseline spend,
// which is not a $0 mean.
type SecurityAnomalyResponse struct {
	Rule          string   `json:"rule"`
	Threat        string   `json:"threat"`
	Family        string   `json:"family"`
	Subject       string   `json:"subject,omitempty"`
	AccountID     string   `json:"account_id"`
	Region        string   `json:"region,omitempty"`
	RegionKnown   bool     `json:"region_known"`
	RegionCode    string   `json:"region_code,omitempty"`
	UsageTypes    []string `json:"usage_types"`
	Reason        string   `json:"reason"`
	AmountUSD     float64  `json:"amount_usd"`
	UsageQty      float64  `json:"usage_qty"`
	BaselineKnown bool     `json:"baseline_known"`
	BaselineUSD   *float64 `json:"baseline_usd,omitempty"`
	BaselineDays  int      `json:"baseline_days"`
	BaselineStart string   `json:"baseline_start"`
	BaselineEnd   string   `json:"baseline_end"`
	ObservedDate  string   `json:"observed_date"`
	EvalStart     string   `json:"eval_start"`
	EvalEnd       string   `json:"eval_end"`
	Provisional   bool     `json:"provisional"`
}

// SecurityResponse is GET /api/cost/security-anomalies. An empty anomalies
// list means nothing was found only when status is evaluated.
type SecurityResponse struct {
	Status                string                      `json:"status"`
	Reason                string                      `json:"reason,omitempty"`
	FindingSource         string                      `json:"finding_source"`
	RequiredIAMPermission string                      `json:"required_iam_permission"`
	NotCovered            []string                    `json:"not_covered"`
	Thresholds            securityThresholdsResponse  `json:"thresholds"`
	AccountsEvaluated     int                         `json:"accounts_evaluated"`
	OrgRegions            []string                    `json:"org_regions"`
	RegionRules           securityRegionRulesResponse `json:"region_rules"`
	Connectors            []securityConnectorResponse `json:"connectors"`
	Accounts              []securityAccountResponse   `json:"accounts"`
	Anomalies             []SecurityAnomalyResponse   `json:"anomalies"`
}

// SecurityAnomalies handles GET /api/cost/security-anomalies.
func (h *SecurityHandler) SecurityAnomalies(w http.ResponseWriter, r *http.Request) {
	rep, err := h.svc.SecurityAnomalies(r.Context())
	switch {
	case errors.Is(err, ErrSecurityUnavailable):
		errs.WriteHTTPError(w, errs.Unavailable("security spend rules are not wired on this server"))
		return
	case err != nil:
		log.FromContext(r.Context()).Error().Err(err).Msg("security spend anomalies failed")
		errs.WriteHTTPError(w, errs.Internal("failed to evaluate security spend anomalies"))
		return
	}
	writeJSON(r.Context(), w, http.StatusOK, NewSecurityResponse(rep))
}

func dateOrEmpty(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Format(time.DateOnly)
}

// NewSecurityResponse shapes the detector's report for the API and MCP.
func NewSecurityResponse(rep SecurityReport) SecurityResponse {
	th := rep.Thresholds
	out := SecurityResponse{
		Status: rep.Status, Reason: rep.Reason,
		FindingSource:         SecurityFindingSource,
		RequiredIAMPermission: RequiredIAMPermission,
		NotCovered:            []string{NotCoveredSustainedCPU},
		Thresholds: securityThresholdsResponse{
			MinDailyUSD: th.MinDailyUSD, SpikeMultiple: th.SpikeMultiple, MinBaselineDays: th.MinBaselineDays, EvalDays: th.EvalDays,
			InstanceClasses: nonNil(th.InstanceClasses), AllowedRegions: nonNil(th.AllowedRegions),
		},
		AccountsEvaluated: rep.AccountsEvaluated,
		OrgRegions:        nonNil(rep.OrgRegions),
		RegionRules:       securityRegionRulesResponse{Status: cmp.Or(rep.RegionRulesStatus, SecurityUnknown), Reason: rep.RegionRulesReason},
		Connectors:        make([]securityConnectorResponse, 0, len(rep.Connectors)),
		Accounts:          make([]securityAccountResponse, 0, len(rep.Accounts)),
		Anomalies:         make([]SecurityAnomalyResponse, 0, len(rep.Anomalies)),
	}
	for _, c := range rep.Connectors {
		out.Connectors = append(out.Connectors, securityConnectorResponse{
			ConnectorID: c.ConnectorID, Name: c.Name, Status: c.Status, Reason: c.Reason,
			WindowStart: dateOrEmpty(c.WindowStart), WindowEnd: dateOrEmpty(c.WindowEnd),
		})
	}
	for _, a := range rep.Accounts {
		out.Accounts = append(out.Accounts, securityAccountResponse{AccountID: a.AccountID, Status: a.Status, Reason: a.Reason, HistoryDays: a.HistoryDays})
	}
	for _, a := range rep.Anomalies {
		row := SecurityAnomalyResponse{
			Rule: a.Rule, Threat: a.Threat, Family: a.Family, Subject: a.Subject, AccountID: a.AccountID,
			Region: a.Region, RegionKnown: a.RegionKnown, RegionCode: a.RegionCode, UsageTypes: nonNil(a.UsageTypes),
			Reason: a.Reason, AmountUSD: a.AmountUSD, UsageQty: a.UsageQty,
			BaselineKnown: a.BaselineKnown, BaselineDays: a.BaselineDays,
			BaselineStart: dateOrEmpty(a.BaselineStart), BaselineEnd: dateOrEmpty(a.BaselineEnd),
			ObservedDate: dateOrEmpty(a.ObservedDate), EvalStart: dateOrEmpty(a.EvalStart), EvalEnd: dateOrEmpty(a.EvalEnd),
			Provisional: a.Provisional,
		}
		if a.BaselineKnown {
			v := a.BaselineUSD
			row.BaselineUSD = &v
		}
		out.Anomalies = append(out.Anomalies, row)
	}
	return out
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
