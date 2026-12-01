package jobs

import (
	"context"
	"strconv"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// The load-set keys of the writers that re-write a stable row set on every
// run. Each declares, per asset.WithLoadSet, that the write under the returned
// context is the key's complete current set, so that an identical one is
// recognised as a restamp and does not make the graph worker reload.

// connectorLoadSet keys one connector's collected assets and edges. A sync
// hands all of them to one Ingest whether or not anything changed.
// verify_ci_role writes a single role row of the connector's account under the
// same key, on purpose: see there.
func connectorLoadSet(ctx context.Context, connectorID string) context.Context {
	return asset.WithLoadSet(ctx, "connector:"+connectorID)
}

// ciemLoadSet keys the can_escalate_to edges one connector's sync derives. They
// are a second write of the same sync, so they get their own key.
func ciemLoadSet(ctx context.Context, connectorID string) context.Context {
	return asset.WithLoadSet(ctx, "connector-ciem:"+connectorID)
}

// imageRestampLoadSet keys one batch of the package edges the image sweep reads
// back and re-writes unchanged for running images it could not scan. The batch
// index is the key because the rows are whatever ClickHouse returned: a
// different batch membership or a changed edge yields a different digest.
func imageRestampLoadSet(ctx context.Context, batch int) context.Context {
	return asset.WithLoadSet(ctx, "imagevuln-restamp:"+strconv.Itoa(batch))
}
