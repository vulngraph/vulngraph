package asset

import (
	"context"
	"slices"

	"github.com/vulngraph/vulngraph/pkg/log"
)

// ExcludedRegions lists, per connector id, the regions an admin excluded from
// its collection. cmd/graph adapts connector.Service to it.
type ExcludedRegions interface {
	ExcludedRegions(ctx context.Context) (map[string][]string, error)
}

// ExcludedRegionsFunc adapts a closure to ExcludedRegions.
type ExcludedRegionsFunc func(ctx context.Context) (map[string][]string, error)

func (f ExcludedRegionsFunc) ExcludedRegions(ctx context.Context) (map[string][]string, error) {
	return f(ctx)
}

// WithExcludedRegions marks the rows whose region their collecting connector
// no longer reads. Call once at construction.
func (l *Lister) WithExcludedRegions(e ExcludedRegions) *Lister { l.excluded = e; return l }

// markExcluded flags each row collected by a connector (metadata
// prov_connector_id) from a region that connector's admin excluded: its row is
// last known, not re-read, and not retired. A failed read marks nothing and
// says so in the log; the scope statements still name the region.
func (l *Lister) markExcluded(ctx context.Context, page *Page) {
	if l.excluded == nil || len(page.Items) == 0 {
		return
	}
	byConnector, err := l.excluded.ExcludedRegions(ctx)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("asset list: excluded regions unreadable; rows in them are not marked")
		return
	}
	for i := range page.Items {
		it := &page.Items[i]
		it.ExcludedRegion = slices.Contains(byConnector[it.Metadata[metaProvConnectorID]], it.Region)
	}
}

// metaProvConnectorID is the metadata key the sync stamps with the collecting
// connector's id (jobs.stampProvenance).
const metaProvConnectorID = "prov_connector_id"
