package mcp

import (
	"context"
	"fmt"

	"github.com/vulngraph/vulngraph/internal/app/overview"
)

// EstateOverview assembles the estate overview. *overview.Service implements it.
type EstateOverview interface {
	Get(ctx context.Context) (overview.Overview, error)
}

// WithEstateOverview registers the read-only get_estate_overview tool.
func (h *Handler) WithEstateOverview(o EstateOverview) *Handler {
	h.register(tool{
		Name:        "get_estate_overview",
		Annotations: annRead,
		Description: "A small precomputed picture of the estate for orientation: open findings (by severity, score band, top owners and environments). unbanded counts findings without a score band; by_band_complete is false when any remain unbanded. " +
			"graph size and readiness, connectors and their last sync (one bucket per health of an enabled connector: sync_ok counts only complete, fresh syncs; in_progress (partial only because a time or rate budget ran out, or an AWS region was unreachable: the next sync continues), partial (anything else left unread), stale, pending, error and interrupted (a worker restart cut the last sync off; the next sweep retries it, and a second interruption in a row is error) are counted apart, as the UI does, and the buckets sum to enabled), " +
			"inventory changes in the last 24 hours (each with its asset_id and the changed field, old_value and new_value; field image_tag is a container image whose tag moved, its digest unchanged), and suppressions. " +
			"Each section has its own known flag: known false means NOT MEASURED, never zero or none, and its values must be ignored. " +
			"The snapshot is normally under a minute old, and up to five minutes old when a refresh is failing or slow (see generated_at); verify specifics with the other tools.",
		InputSchema: objSchema(nil),
		handler: func(ctx context.Context, _ map[string]any) (any, error) {
			ov, err := o.Get(ctx)
			if err != nil {
				return nil, fmt.Errorf("get_estate_overview: %w", err)
			}
			return ov, nil
		},
	})
	return h
}
