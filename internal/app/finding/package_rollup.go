package finding

import (
	"sort"
	"time"
)

const (
	// DefaultRollupTop and MaxRollupTop bound how many findings a rollup lists.
	DefaultRollupTop = 5
	MaxRollupTop     = 20
)

// PackageRollup summarises the open findings on the packages a container image
// or VM runs. Findings are keyed to the shared package asset, so no view of the
// image or host counts them until they are rolled up through its runs_package
// edges. A failed read is an error, never a rollup with Total 0.
type PackageRollup struct {
	AssetID   string
	AssetType string
	// PackagesRead is how many packages were looked up; PackagesTruncated means
	// the asset runs more, so every count is a lower bound.
	PackagesRead      int
	PackagesTruncated bool
	// InventoryKnown is false when the package list is not a complete
	// observation (a VM without inventory, an image with no recorded packages):
	// Total 0 is then not "clean", and any count is a lower bound.
	InventoryKnown bool
	// CVEMatchable is false for a VM on an OS no advisory feed fully covers.
	CVEMatchable bool
	// CVEGap is why CVEMatchable is false (asset.MetaPackageCVEGap): binary
	// package names against a feed keyed by source package, an end-of-life
	// release, no feed at all. "" when no reason was recorded.
	CVEGap string
	// CoverageGaps are the check ids of the open coverage findings on the asset
	// (an image whose OS or language packages were not matched or inventoried in
	// full): packages it does run were not judged, so its counts are lower bounds.
	CoverageGaps []string

	RollupCounts
	MaxScoreBand string
	// Top is the highest-scoring findings, KEV first on a tie, at most the
	// requested count.
	Top []Finding
	// Standing is the suppression standing of each Top finding by id, valid
	// only when StandingKnown; the counts include suppressed findings.
	Standing      map[string]Standing
	StandingKnown bool
	// KEVKnown is false when catalog or finding coverage is unknown.
	KEVKnown         bool
	KEVUnknownReason string
	KEVRefreshedAt   *time.Time
}

// KEVStateNotWired is the KEV unknown reason of a rollup with no feed state.
const KEVStateNotWired = "kev_state_not_wired"

// Standing is whether a finding is currently suppressed, or had a suppression
// that expired.
type Standing struct{ Suppressed, ExceptionExpired bool }

// Reasons the counts of a rollup are only a lower bound.
const (
	BoundPackagesTruncated = "packages_truncated"
	BoundInventoryUnknown  = "inventory_unknown"
	BoundCVENotMatchable   = "cve_not_matchable"
	BoundCoverageGap       = "coverage_gap"
)

// Check ids of the image coverage findings the image scanner raises when an
// image's packages were not matched or inventoried in full. They are
// internal/scanner/imagevuln's osCoverageCheckID and languageCoverageCheckID;
// TestCoverageCheckIDsMatchTheScanner pins them.
const (
	OSCoverageCheckID       = "imagevuln-os-packages-unmatchable"
	LanguageCoverageCheckID = "imagevuln-language-packages-incomplete"
)

// LowerBounds says why the counts are a lower bound, if they are. A zero total
// with any reason is unknown, never "clean".
func (r PackageRollup) LowerBounds() []string {
	var out []string
	if r.PackagesTruncated {
		out = append(out, BoundPackagesTruncated)
	}
	if !r.InventoryKnown {
		out = append(out, BoundInventoryUnknown)
	}
	if !r.CVEMatchable {
		out = append(out, BoundCVENotMatchable)
	}
	if len(r.CoverageGaps) > 0 {
		out = append(out, BoundCoverageGap)
	}
	return out
}

// AtLeast reports that the counts are a lower bound.
func (r PackageRollup) AtLeast() bool { return len(r.LowerBounds()) > 0 }

// Unmeasured reports that nothing was found but the asset could not be judged,
// so the zero is not a measurement.
func (r PackageRollup) Unmeasured() bool { return r.Total == 0 && r.AtLeast() }

// RollupCounts are the open findings on a set of packages, aggregated in
// storage so the findings themselves never travel.
type RollupCounts struct {
	Total      int
	BySeverity map[Severity]int
	KEV        int
	// Unscored counts open findings with missing or stale scores. MaxScore
	// remains the highest stored score and is not a complete current maximum.
	Unscored int
	MaxScore uint8
	// TopRefs are the best findings by rollupRefLess, at most the requested count.
	TopRefs []RollupRef
}

// RollupRef names one of the top findings.
type RollupRef struct {
	ID             string
	Score          uint8
	KnownExploited bool
}

// rollupRefLess orders findings by score, then known-exploited, then id.
func rollupRefLess(a, b RollupRef) bool {
	if a.Score != b.Score {
		return a.Score > b.Score
	}
	if a.KnownExploited != b.KnownExploited {
		return a.KnownExploited
	}
	return a.ID < b.ID
}

// merge adds a chunk's counts to c, keeping the best top refs.
func (c *RollupCounts) merge(o RollupCounts, top int) {
	c.Total += o.Total
	c.KEV += o.KEV
	c.Unscored += o.Unscored
	c.MaxScore = max(c.MaxScore, o.MaxScore)
	if c.BySeverity == nil {
		c.BySeverity = map[Severity]int{}
	}
	for sev, n := range o.BySeverity {
		c.BySeverity[sev] += n
	}
	c.TopRefs = append(c.TopRefs, o.TopRefs...)
	sort.Slice(c.TopRefs, func(i, j int) bool { return rollupRefLess(c.TopRefs[i], c.TopRefs[j]) })
	c.TopRefs = c.TopRefs[:min(len(c.TopRefs), top)]
}
