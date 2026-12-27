package compliance

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/pkg/errs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

type Handler struct {
	svc *Service
}

func NewHandler(svc *Service) *Handler { return &Handler{svc: svc} }

// Get returns CIS coverage. Route: GET /api/compliance.
func (h *Handler) Get(w http.ResponseWriter, r *http.Request) {
	cov, err := h.svc.Compute(r.Context())
	if err != nil {
		log.FromContext(r.Context()).Error().Err(err).Msg("compute compliance failed")
		errs.WriteHTTPError(w, errs.Internal("failed to compute compliance"))
		return
	}
	writeJSON(w, r, NewCoverageResponse(cov, showCreators(r.Context())))
}

// ControlResponse is one control and the checks that evidence it.
type ControlResponse struct {
	ID         string   `json:"id"`
	Title      string   `json:"title"`
	CheckIDs   []string `json:"check_ids"`
	Frameworks []string `json:"frameworks"`
}

// ControlStatusResponse is one control's coverage state.
type ControlStatusResponse struct {
	Control ControlResponse `json:"control"`
	State   string          `json:"state"`
	Passing bool            `json:"passing"`
	// StaleClouds: providers whose stale evidence kept some of the control's
	// checks from counting as evaluated.
	StaleClouds []string `json:"stale_clouds"`
	// DeclaredChecks: checks with an open IaC finding — declared in code, no
	// live evidence. Never a failure; State is decided by live evidence.
	DeclaredChecks []string `json:"declared_checks"`
	// FailingChecks: what fails the control and its fix. FailingResources is
	// null when a failing check's findings name no resource (unknown, never 0).
	FailingChecks    []FailingCheckResponse `json:"failing_checks"`
	FailingResources *int                   `json:"failing_resources"`
	// Exceptions: the control's unexpired intended exceptions.
	// IntendedResources: resources its live checks fail on that an exception
	// sets aside.
	Exceptions        []ExceptionResponse `json:"exceptions"`
	IntendedResources int                 `json:"intended_resources"`
	// UnassessedChecks: for a control not assessed or partial, each in-scope
	// check that cannot vouch for it and why.
	UnassessedChecks []UnassessedCheckResponse `json:"unassessed_checks"`
}

// UnassessedCheckResponse is one check that cannot vouch for its control.
type UnassessedCheckResponse struct {
	CheckID      string   `json:"check_id"`
	Reason       string   `json:"reason"`
	Cloud        string   `json:"cloud"`
	ResourceType string   `json:"resource_type"`
	EvidenceKeys []string `json:"evidence_keys"`
	// Assets and AssetIDs, for missing_evidence: how many live assets lack
	// the evidence, and up to MaxUnassessedAssetIDs of them; for
	// unread_regions, the unread assets the check grades.
	Assets   int      `json:"assets"`
	AssetIDs []string `json:"asset_ids"`
	// Regions, for unread_regions: the unread regions those assets sit in.
	Regions []string `json:"regions"`
}

// FailingCheckResponse is one check failing a control. Resources is null when
// its findings name no resource. CatalogSeverity is the check's default
// severity; Graded is how its findings were actually graded, null when not
// measured.
type FailingCheckResponse struct {
	CheckID         string `json:"check_id"`
	Title           string `json:"title"`
	CatalogSeverity string `json:"catalog_severity"`
	// Severity is CatalogSeverity under its old name, kept one release for
	// callers that read it. Deprecated: read catalog_severity, and graded for
	// how the findings were graded.
	Severity    string                  `json:"severity"`
	Graded      *GradedFindingsResponse `json:"graded"`
	Remediation string                  `json:"remediation"`
	Resources   *int                    `json:"resources"`
	// Intended: resources the check fails on that an exception sets aside;
	// resources leaves them out.
	Intended int `json:"intended"`
}

// GradedFindingsResponse is how a failing check's open live findings were
// graded: counts by graded severity and by score band, the findings not yet
// scored, and the worst graded severity.
type GradedFindingsResponse struct {
	Findings    int            `json:"findings"`
	BySeverity  map[string]int `json:"by_severity"`
	ByScoreBand map[string]int `json:"by_score_band"`
	Unscored    int            `json:"unscored"`
	MaxSeverity string         `json:"max_severity"`
}

// FrameworkCoverageResponse is the per-state rollup for one framework.
type FrameworkCoverageResponse struct {
	Framework   string `json:"framework"`
	Total       int    `json:"total"`
	Passing     int    `json:"passing"`
	Failing     int    `json:"failing"`
	Partial     int    `json:"partial"`
	NotAssessed int    `json:"not_assessed"`
	OutOfScope  int    `json:"out_of_scope"`
}

// CoverageResponse is the overall control coverage summary.
type CoverageResponse struct {
	Total       int                         `json:"total"`
	Passing     int                         `json:"passing"`
	Failing     int                         `json:"failing"`
	Partial     int                         `json:"partial"`
	NotAssessed int                         `json:"not_assessed"`
	OutOfScope  int                         `json:"out_of_scope"`
	Controls    []ControlStatusResponse     `json:"controls"`
	Frameworks  []FrameworkCoverageResponse `json:"frameworks"`
	Clouds      []CloudResponse             `json:"clouds"`
}

// NewCoverageResponse shapes coverage as GET /api/compliance returns it.
// showCreators fills who made each exception, for a signed-in session only.
func NewCoverageResponse(c Coverage, showCreators bool) CoverageResponse {
	resp := CoverageResponse{
		Total: c.Total, Passing: c.Passing, Failing: c.Failing, Partial: c.Partial, NotAssessed: c.NotAssessed,
		OutOfScope: c.OutOfScope,
		Controls:   make([]ControlStatusResponse, 0, len(c.Controls)),
		Frameworks: make([]FrameworkCoverageResponse, 0, len(c.Frameworks)),
		Clouds:     cloudResponses(c.Clouds),
	}
	for _, st := range c.Controls {
		resp.Controls = append(resp.Controls, ControlStatusResponse{
			Control: ControlResponse{ID: st.Control.ID, Title: st.Control.Title,
				CheckIDs: orEmpty(st.Control.CheckIDs), Frameworks: orEmpty(st.Control.Frameworks)},
			State: st.State, Passing: st.Passing, StaleClouds: orEmpty(st.StaleClouds),
			DeclaredChecks:   orEmpty(st.DeclaredChecks),
			FailingChecks:    failingCheckResponses(st.FailingChecks),
			FailingResources: countOrNil(st.FailingResources, st.FailingResourcesKnown),
			Exceptions:       exceptionResponses(st.Exceptions, showCreators), IntendedResources: st.IntendedResources,
			UnassessedChecks: unassessedResponses(st.UnassessedChecks),
		})
	}
	for _, f := range c.Frameworks {
		resp.Frameworks = append(resp.Frameworks, FrameworkCoverageResponse(f))
	}
	return resp
}

func failingCheckResponses(fcs []FailingCheck) []FailingCheckResponse {
	out := make([]FailingCheckResponse, 0, len(fcs))
	for _, fc := range fcs {
		out = append(out, FailingCheckResponse{CheckID: fc.CheckID, Title: fc.Title, CatalogSeverity: fc.CatalogSeverity, Severity: fc.CatalogSeverity,
			Graded: gradedResponse(fc.Graded), Remediation: fc.Remediation, Resources: countOrNil(fc.Resources, fc.ResourcesKnown),
			Intended: fc.Intended})
	}
	return out
}

// gradedResponse keeps an unmeasured distribution null, never an empty one.
func gradedResponse(g *GradedFindings) *GradedFindingsResponse {
	if g == nil {
		return nil
	}
	r := GradedFindingsResponse(*g)
	return &r
}

func unassessedResponses(us []UnassessedCheck) []UnassessedCheckResponse {
	out := make([]UnassessedCheckResponse, 0, len(us))
	for _, u := range us {
		out = append(out, UnassessedCheckResponse{CheckID: u.CheckID, Reason: u.Reason, Cloud: u.Cloud,
			ResourceType: u.ResourceType, EvidenceKeys: orEmpty(u.EvidenceKeys), Assets: u.Assets, AssetIDs: orEmpty(u.AssetIDs),
			Regions: orEmpty(u.Regions)})
	}
	return out
}

func exceptionResponses(es []Exception, showCreators bool) []ExceptionResponse {
	out := make([]ExceptionResponse, 0, len(es))
	for _, e := range es {
		out = append(out, exceptionResponse(e, showCreators))
	}
	return out
}

// countOrNil maps an unmeasured count to null, never 0.
func countOrNil(n int, known bool) *int {
	if !known {
		return nil
	}
	return &n
}

func cloudResponses(clouds []CloudEvidence) []CloudResponse {
	out := make([]CloudResponse, 0, len(clouds))
	for _, c := range clouds {
		stale := make([]StaleConnectorResponse, 0, len(c.StaleConnectors))
		for _, sc := range c.StaleConnectors {
			stale = append(stale, StaleConnectorResponse{ID: sc.ID, Name: sc.Name, Reason: sc.Reason,
				PartialStreak: sc.PartialStreak, LastSuccessAt: timeOrNil(sc.LastSuccessAt),
				LatestSyncFailed: sc.LatestFailed, LastAttemptAt: timeOrNil(sc.LastAttemptAt), Note: sc.Note})
		}
		excluded := make([]ExcludedRegionResponse, 0, len(c.ExcludedRegions))
		for _, e := range c.ExcludedRegions {
			excluded = append(excluded, ExcludedRegionResponse(e))
		}
		out = append(out, CloudResponse{Provider: c.Provider, Connectors: c.Connectors,
			HasInventory: c.HasInventory, EvidenceAsOf: timeOrNil(c.EvidenceAsOf), Stale: c.Stale,
			StaleConnectors: stale, StaleReason: c.StaleReason, ExcludedRegions: excluded})
	}
	return out
}

// FrameworkSummaryResponse is one framework's requirement counts.
type FrameworkSummaryResponse struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Version string `json:"version"`
	Source  string `json:"source"`
	Total   int    `json:"total"`
	Passing int    `json:"passing"`
	Failing int    `json:"failing"`
	Unknown int    `json:"unknown"`
	Manual  int    `json:"manual"`
}

// FrameworkListResponse lists every requirement-level framework.
type FrameworkListResponse struct {
	Frameworks []FrameworkSummaryResponse `json:"frameworks"`
}

// RequirementResponse is one requirement's live state and its evidence.
type RequirementResponse struct {
	ID            string   `json:"id"`
	Title         string   `json:"title"`
	State         string   `json:"state"`
	Controls      []string `json:"controls"`
	CheckIDs      []string `json:"check_ids"`
	FailingChecks []string `json:"failing_checks"`
	// DeclaredChecks: checks with an open IaC finding — declared in code, no
	// live evidence. Never a failure.
	DeclaredChecks    []string `json:"declared_checks"`
	UnevaluatedChecks []string `json:"unevaluated_checks"`
	Gaps              []string `json:"gaps"`
	OutOfScope        []string `json:"out_of_scope"`
	// UnjoinedSourceChecks: source mappings with no Vulngraph control (a partial
	// mapping; never passing). PartialMapping words it for people.
	UnjoinedSourceChecks int    `json:"unjoined_source_checks"`
	PartialMapping       string `json:"partial_mapping"`
	// EvidenceGaps: in-scope controls whose cloud cannot vouch for its
	// inventory. EvidenceAsOf: oldest last successful sync behind the
	// requirement, null when unknown.
	EvidenceGaps []string   `json:"evidence_gaps"`
	EvidenceAsOf *time.Time `json:"evidence_as_of"`
}

// CloudResponse is one provider's evidence health.
type CloudResponse struct {
	Provider     string     `json:"provider"`
	Connectors   int        `json:"connectors"`
	HasInventory bool       `json:"has_inventory"`
	EvidenceAsOf *time.Time `json:"evidence_as_of"`
	Stale        bool       `json:"stale"`
	// StaleConnectors names each connector that makes the cloud stale, and why.
	StaleConnectors []StaleConnectorResponse `json:"stale_connectors"`
	StaleReason     string                   `json:"stale_reason,omitempty"`
	// ExcludedRegions are the regions left out of the assessment as a known
	// coverage gap (CloudEvidence.ExcludedRegions).
	ExcludedRegions []ExcludedRegionResponse `json:"excluded_regions"`
}

// ExcludedRegionResponse is one region a connector leaves out.
type ExcludedRegionResponse struct {
	ConnectorID   string `json:"connector_id"`
	ConnectorName string `json:"connector_name"`
	Region        string `json:"region"`
	Reason        string `json:"reason"`
}

// StaleConnectorResponse is one connector behind a stale cloud.
type StaleConnectorResponse struct {
	ID            string     `json:"id"`
	Name          string     `json:"name"`
	Reason        string     `json:"reason"`
	PartialStreak int32      `json:"partial_streak"`
	LastSuccessAt *time.Time `json:"last_success_at"`
	// LatestSyncFailed says the latest sync failed; note is then its error.
	LatestSyncFailed bool       `json:"latest_sync_failed"`
	LastAttemptAt    *time.Time `json:"last_attempt_at"`
	// Note is the connector's last sync note: what it could not read.
	Note string `json:"note"`
}

// FrameworkResponse is one framework with every requirement.
type FrameworkResponse struct {
	FrameworkSummaryResponse
	Clouds       []CloudResponse       `json:"clouds"`
	Requirements []RequirementResponse `json:"requirements"`
}

// timeOrNil maps the unknown (zero) time to null, never 0001-01-01.
func timeOrNil(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

func summaryResponse(s FrameworkSummary) FrameworkSummaryResponse {
	return FrameworkSummaryResponse(s)
}

// orEmpty keeps a JSON list a list: the contract types these as arrays.
func orEmpty(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// ListFrameworks returns each framework's summary. Route:
// GET /api/compliance/frameworks.
func (h *Handler) ListFrameworks(w http.ResponseWriter, r *http.Request) {
	fws, err := h.svc.Frameworks(r.Context())
	if err != nil {
		log.FromContext(r.Context()).Error().Err(err).Msg("compute compliance frameworks failed")
		errs.WriteHTTPError(w, errs.Internal("failed to compute compliance frameworks"))
		return
	}
	writeJSON(w, r, NewFrameworkListResponse(fws))
}

// NewFrameworkListResponse shapes the framework summaries as
// GET /api/compliance/frameworks returns them.
func NewFrameworkListResponse(fws []FrameworkSummary) FrameworkListResponse {
	resp := FrameworkListResponse{Frameworks: make([]FrameworkSummaryResponse, 0, len(fws))}
	for _, f := range fws {
		resp.Frameworks = append(resp.Frameworks, summaryResponse(f))
	}
	return resp
}

// GetFramework returns one framework's requirement-level status. Route:
// GET /api/compliance/frameworks/{id}.
//
// limit (1-500), cursor and order=failing_first page the requirements
// (PageRequirements); without limit every requirement is returned. The counts
// are always the whole framework's.
func (h *Handler) GetFramework(w http.ResponseWriter, r *http.Request) {
	order, cursor, limit, err := pageParams(r)
	if writePageError(w, err) {
		return
	}
	fs, err := h.svc.Framework(r.Context(), r.PathValue("id"))
	if err != nil {
		writeFrameworkError(w, r, err)
		return
	}
	page, err := PageRequirements(NewFrameworkResponse(fs), order, cursor, limit)
	if writePageError(w, err) {
		return
	}
	writeJSON(w, r, page)
}

// NewFrameworkResponse shapes one framework as GET /api/compliance/frameworks/{id}
// returns it.
func NewFrameworkResponse(fs FrameworkStatus) FrameworkResponse {
	resp := FrameworkResponse{FrameworkSummaryResponse: summaryResponse(fs.FrameworkSummary),
		Clouds:       cloudResponses(fs.Clouds),
		Requirements: make([]RequirementResponse, 0, len(fs.Requirements))}
	for _, q := range fs.Requirements {
		resp.Requirements = append(resp.Requirements, RequirementResponse{
			ID: q.ID, Title: q.Title, State: q.State, Controls: orEmpty(q.Controls), CheckIDs: orEmpty(q.CheckIDs),
			FailingChecks: orEmpty(q.FailingChecks), DeclaredChecks: orEmpty(q.DeclaredChecks), UnevaluatedChecks: orEmpty(q.UnevaluatedChecks),
			Gaps: orEmpty(q.Gaps), OutOfScope: orEmpty(q.OutOfScope),
			UnjoinedSourceChecks: q.UnjoinedSourceChecks, PartialMapping: partialMapping(q.UnjoinedSourceChecks),
			EvidenceGaps: orEmpty(q.EvidenceGaps), EvidenceAsOf: timeOrNil(q.EvidenceAsOf),
		})
	}
	return resp
}

// exportHeader is the auditor CSV's columns.
var exportHeader = []string{"framework", "framework_version", "requirement", "title", "status",
	"mapped_controls", "mapped_checks", "failing_checks", "unevaluated_checks", "gaps", "partial_mapping", "evidence_gaps", "evidence_as_of", "failing_resources",
	"declared_in_code_checks", "excluded_regions"}

// ExportFramework writes one framework as CSV for auditors: per requirement,
// its status, mapped controls and checks, how many distinct resources fail
// it, and, last, the checks only IaC declares (no live evidence). Route: GET /api/compliance/frameworks/{id}/export (analyst and above).
func (h *Handler) ExportFramework(w http.ResponseWriter, r *http.Request) {
	fs, err := h.svc.ExportFramework(r.Context(), r.PathValue("id"))
	if err != nil {
		writeFrameworkError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+fs.ID+`-requirements.csv"`)
	w.WriteHeader(http.StatusOK)
	cw := csv.NewWriter(w)
	rows := [][]string{exportHeader}
	for _, q := range fs.Requirements {
		rows = append(rows, []string{fs.Name, fs.Version, q.ID, q.Title, q.State,
			join(q.Controls), join(q.CheckIDs), join(q.FailingChecks), join(q.UnevaluatedChecks), join(q.Gaps), partialMapping(q.UnjoinedSourceChecks),
			join(q.EvidenceGaps), asOfCell(q.EvidenceAsOf), resourcesCell(q), join(q.DeclaredChecks), join(q.ExcludedRegions)})
	}
	for _, row := range rows {
		for i := range row {
			row[i] = csvSafe(row[i])
		}
	}
	if err := cw.WriteAll(rows); err != nil {
		log.FromContext(r.Context()).Error().Err(err).Msg("write compliance export failed")
	}
}

func join(s []string) string { return strings.Join(s, "; ") }

func asOfCell(t time.Time) string {
	if t.IsZero() {
		return "unknown"
	}
	return t.UTC().Format(time.RFC3339)
}

// resourcesCell is "n/a" when a failing check's findings name no resource:
// a zero there would read as "fails on nothing".
func resourcesCell(q RequirementStatus) string {
	if !q.FailingResourcesKnown {
		return "n/a"
	}
	return strconv.Itoa(q.FailingResources)
}

// partialMapping words an unjoined count for people ("" when the mapping is
// complete).
func partialMapping(unjoined int) string {
	if unjoined == 0 {
		return ""
	}
	noun := "checks"
	if unjoined == 1 {
		noun = "check"
	}
	return fmt.Sprintf("partial mapping: %d source %s without a graph control", unjoined, noun)
}

// csvSafe defuses spreadsheet formula injection: a cell a spreadsheet would
// evaluate (leading = + - @, tab or CR) is prefixed with an apostrophe.
func csvSafe(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

func writeFrameworkError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, ErrFrameworkNotFound):
		errs.WriteHTTPError(w, errs.NotFound("compliance framework not found"))
	default:
		log.FromContext(r.Context()).Error().Err(err).Msg("compute compliance framework failed")
		errs.WriteHTTPError(w, errs.Internal("failed to compute compliance framework"))
	}
}

func writeJSON(w http.ResponseWriter, r *http.Request, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.FromContext(r.Context()).Error().Err(err).Msg("write response failed")
	}
}
