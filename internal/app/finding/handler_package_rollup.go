package finding

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/estatescope"
	"github.com/vulngraph/vulngraph/pkg/errs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// PackageRollupReader reads the findings on the packages of an image or host.
// PackageRollupService implements it.
type PackageRollupReader interface {
	OnPackagesOf(ctx context.Context, assetID string, accountIn []string, top int) (PackageRollup, error)
}

// PackageRollupResponse is the wire shape of GET /api/assets/{id}/package-findings,
// shared with the MCP tools. count_at_least true means the counts are a lower
// bound: the package list was cut short or is not a complete inventory, so
// total 0 is then not "no findings".
type PackageRollupResponse struct {
	AssetID           string `json:"asset_id"`
	AssetType         string `json:"asset_type"`
	PackagesCount     int    `json:"packages_count"`
	PackagesTruncated bool   `json:"packages_truncated"`
	InventoryKnown    bool   `json:"inventory_known"`
	CVEMatchable      bool   `json:"cve_matchable"`
	// CVEGap names why cve_matchable is false (asset.CVEGap*), so the
	// lower-bound reason can name the real gap; absent when none was recorded.
	CVEGap       string `json:"cve_gap,omitempty"`
	CountAtLeast bool   `json:"count_at_least"`
	// LowerBoundReasons says why count_at_least is true: packages_truncated,
	// inventory_unknown, cve_not_matchable or coverage_gap (the image has an
	// open coverage finding: some of its packages were not matched or
	// inventoried). A total of 0 with any reason is unmeasured, not clean.
	LowerBoundReasons []string       `json:"lower_bound_reasons"`
	Total             int            `json:"total"`
	BySeverity        map[string]int `json:"by_severity"`
	KnownExploited    int            `json:"known_exploited_count"`
	// KEVKnown false means the KEV flags' coverage is unknown.
	KEVKnown         bool       `json:"kev_known"`
	KEVUnknownReason string     `json:"kev_unknown_reason,omitempty"`
	KEVRefreshedAt   *time.Time `json:"kev_refreshed_at"`
	// TopSuppressedCount counts the suppressed findings among top, measured
	// only when SuppressedKnown: a failed or unwired suppression read leaves
	// it 0. Totals include suppressed findings.
	TopSuppressedCount int                  `json:"top_suppressed_count"`
	SuppressedKnown    bool                 `json:"suppressed_known"`
	Unscored           int                  `json:"unscored_count"`
	MaxScore           int                  `json:"max_score"`
	MaxScoreBand       string               `json:"max_score_band,omitempty"`
	Top                []packageRollupEntry `json:"top"`
}

type packageRollupEntry struct {
	ID           string `json:"id"`
	Title        string `json:"title"`
	PackageID    string `json:"package_id"`
	Package      string `json:"package,omitempty"`
	Version      string `json:"version,omitempty"`
	FixedVersion string `json:"fixed_version,omitempty"`
	Severity     string `json:"severity"`
	Score        int    `json:"score"`
	// ScoreKnown false means the score is stale or was never measured.
	ScoreKnown     bool   `json:"score_known"`
	ScoreBand      string `json:"score_band,omitempty"`
	KnownExploited bool   `json:"known_exploited"`
	// SuppressionKnown false means the suppression lookup failed or is not
	// wired: is_suppressed and exception_expired are then unmeasured.
	SuppressionKnown bool `json:"suppression_known"`
	IsSuppressed     bool `json:"is_suppressed"`
	ExceptionExpired bool `json:"exception_expired"`
}

// ToPackageRollupResponse shapes a rollup for the wire.
func ToPackageRollupResponse(r PackageRollup) PackageRollupResponse {
	resp := PackageRollupResponse{
		AssetID: r.AssetID, AssetType: r.AssetType, PackagesCount: r.PackagesRead,
		PackagesTruncated: r.PackagesTruncated, InventoryKnown: r.InventoryKnown, CVEMatchable: r.CVEMatchable, CVEGap: r.CVEGap,
		CountAtLeast: r.AtLeast(), LowerBoundReasons: append([]string{}, r.LowerBounds()...),
		Total: r.Total, BySeverity: make(map[string]int, len(r.BySeverity)), KnownExploited: r.KEV,
		KEVKnown: r.KEVKnown, KEVUnknownReason: r.KEVUnknownReason, KEVRefreshedAt: r.KEVRefreshedAt,
		// An empty top has no standing to read: its count of 0 is exact.
		SuppressedKnown: r.StandingKnown || len(r.Top) == 0,
		Unscored:        r.Unscored, MaxScore: int(r.MaxScore), MaxScoreBand: r.MaxScoreBand,
		Top: make([]packageRollupEntry, 0, len(r.Top)),
	}
	for sev, n := range r.BySeverity {
		resp.BySeverity[string(sev)] = n
	}
	for _, f := range r.Top {
		st := r.Standing[f.ID]
		if r.StandingKnown && st.Suppressed {
			resp.TopSuppressedCount++
		}
		resp.Top = append(resp.Top, packageRollupEntry{
			ID: f.ID, Title: f.Title, PackageID: f.ResourceID, Package: f.Metadata["package"],
			Version: f.Metadata["version"], FixedVersion: f.Metadata["fixed_version"],
			Severity: string(f.Severity), Score: int(f.Score), ScoreKnown: ScoreKnown(f), ScoreBand: f.ScoreBand, KnownExploited: f.KnownExploited,
			SuppressionKnown: r.StandingKnown, IsSuppressed: st.Suppressed, ExceptionExpired: st.ExceptionExpired,
		})
	}
	return resp
}

// PackageRollupHandler serves the package-findings rollup.
type PackageRollupHandler struct {
	svc PackageRollupReader
}

func NewPackageRollupHandler(svc PackageRollupReader) *PackageRollupHandler {
	return &PackageRollupHandler{svc: svc}
}

// PackageFindings returns the open findings on the packages of a container image
// or VM. Route: GET /api/assets/{id}/package-findings?top=N. A read that fails is
// a 503, never a zero count; an account-limited caller is counted only the
// findings of an image or host in its accounts.
func (h *PackageRollupHandler) PackageFindings(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	top := 0
	if raw := r.URL.Query().Get("top"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			errs.WriteHTTPError(w, errs.InvalidInput("top must be a positive integer"))
			return
		}
		top = n
	}
	var accountIn []string
	if scope, ok := estatescope.From(r.Context()); ok {
		accountIn = scope.Accounts()
		if len(accountIn) == 0 {
			// A filter of no accounts would read as no filter at all.
			errs.WriteHTTPError(w, errs.NotFound("asset not found"))
			return
		}
	}
	rollup, err := h.svc.OnPackagesOf(r.Context(), id, accountIn, top)
	switch {
	case errors.Is(err, asset.ErrNotFound):
		errs.WriteHTTPError(w, errs.NotFound("asset not found"))
		return
	case errors.Is(err, asset.ErrNoPackages):
		errs.WriteHTTPError(w, errs.InvalidInput("package findings are defined for container images and virtual machines only"))
		return
	case err != nil:
		log.FromContext(r.Context()).Error().Err(err).Str("asset_id", id).Msg("package findings rollup failed")
		errs.WriteHTTPError(w, errs.Unavailable("the findings on this asset's packages could not be read"))
		return
	}
	writeJSON(r.Context(), w, http.StatusOK, ToPackageRollupResponse(rollup))
}
