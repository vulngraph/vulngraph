package finding

import "sort"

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

	RollupCounts
	MaxScoreBand string
	// Top is the highest-scoring findings, KEV first on a tie, at most the
	// requested count.
	Top []Finding
}

// AtLeast reports that the counts are a lower bound.
func (r PackageRollup) AtLeast() bool { return r.PackagesTruncated || !r.InventoryKnown }

// RollupCounts are the open findings on a set of packages, aggregated in
// storage so the findings themselves never travel.
type RollupCounts struct {
	Total      int
	BySeverity map[Severity]int
	KEV        int
	// Unscored counts open findings enrichment has not scored yet: MaxScore
	// ignores them.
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
