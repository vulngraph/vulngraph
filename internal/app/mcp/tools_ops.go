package mcp

// Read-only operational views: inventory drift events and suppressions.

import (
	"context"
	"fmt"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/suppress"
)

// Drift event bounds, the same as GET /api/drift/events.
const (
	defaultDriftEventsSince = 24 * time.Hour
	maxDriftEventsSince     = 30 * 24 * time.Hour
	defaultDriftEventsLimit = 200
	maxDriftEventsLimit     = 500
)

// DriftEventReader reads inventory drift events. *asset.DriftSource implements it.
type DriftEventReader interface {
	EventsRead(ctx context.Context, since time.Duration, limit int) (asset.DriftRead, error)
}

// SuppressionLister lists suppressions, expired ones included. *suppress.Service implements it.
type SuppressionLister interface {
	List(ctx context.Context) ([]suppress.Suppression, error)
	ExpiredNow(s suppress.Suppression) bool
}

// WithDriftEvents registers the read-only list_drift_events tool.
func (h *Handler) WithDriftEvents(r DriftEventReader) *Handler {
	h.register(tool{
		Name:        "list_drift_events",
		Annotations: annRead,
		Description: "Inventory changes (new assets, new exposures, changed assets) within a lookback window, newest first, as GET /api/drift/events, " +
			"each with its open-finding count (findings_known false means the findings were not read, not that there are none). " +
			"returned is the number of events in this list, never the number of changes in the window; truncated (and count_at_least) true means the limit cut the read, " +
			"so more changes exist than are shown and returned is a lower bound: narrow since or raise limit. For a credential limited to some accounts, only events of those accounts are returned.",
		InputSchema: objSchema(map[string]any{
			"since": strProp("lookback as a Go duration, e.g. 24h or 168h (no d unit; default 24h, max 720h)"),
			"limit": intProp(fmt.Sprintf("max events (1-%d, default %d)", maxDriftEventsLimit, defaultDriftEventsLimit)),
		}),
		handler: func(ctx context.Context, args map[string]any) (any, error) {
			since := defaultDriftEventsSince
			raw, err := optionalString(args, "since")
			if err != nil {
				return nil, fmt.Errorf("list_drift_events: %w", err)
			}
			if raw != "" {
				d, perr := time.ParseDuration(raw)
				if perr != nil || d <= 0 || d > maxDriftEventsSince {
					return nil, fmt.Errorf("list_drift_events: %w: since must be a positive Go duration up to 720h", errInvalidParams)
				}
				since = d
			}
			limit, err := optionalInt(args, "limit")
			if err != nil {
				return nil, fmt.Errorf("list_drift_events: %w", err)
			}
			if limit < 0 || limit > maxDriftEventsLimit {
				return nil, fmt.Errorf("list_drift_events: %w: limit must be between 1 and %d", errInvalidParams, maxDriftEventsLimit)
			}
			if limit == 0 {
				limit = defaultDriftEventsLimit
			}
			read, err := r.EventsRead(ctx, since, limit)
			if err != nil {
				return nil, fmt.Errorf("list_drift_events: %w", err)
			}
			events := make([]asset.DriftEvent, 0, len(read.Events))
			for _, e := range read.Events {
				if inScope(ctx, e.AccountID) {
					events = append(events, e)
				}
			}
			// The read's limit cuts it before scoping, so a cut read has no
			// total: returned counts what is shown, and count_at_least says more exist.
			return map[string]any{"events": events, "returned": len(events), "count_at_least": read.Truncated, "truncated": read.Truncated}, nil
		},
	})
	return h
}

// Suppression statuses list_suppressions filters by.
const (
	suppressionActive   = "active"
	suppressionExpiring = "expiring"
	suppressionExpired  = "expired"
)

// WithSuppressionList registers the read-only list_suppressions tool.
func (h *Handler) WithSuppressionList(l SuppressionLister) *Handler {
	h.register(tool{
		Name:        "list_suppressions",
		Annotations: annRead,
		Description: "Suppressions (findings silenced until an expiry), as GET /api/suppressions, each with who suppressed it, why, when it expires and whether it has expired. " +
			"status filters: active (not yet expired), expiring (active and expiring within " + fmt.Sprint(int(suppress.ExpiryNoticeWindow/(24*time.Hour))) +
			" days; a subset of active) or expired (the finding is back in triage). Omit it for all. Read only.",
		InputSchema: objSchema(map[string]any{
			"status": strProp("optional: active, expiring or expired"),
		}),
		handler: func(ctx context.Context, args map[string]any) (any, error) {
			status, err := optionalString(args, "status")
			if err != nil {
				return nil, fmt.Errorf("list_suppressions: %w", err)
			}
			switch status {
			case "", suppressionActive, suppressionExpiring, suppressionExpired:
			default:
				return nil, fmt.Errorf("list_suppressions: %w: status must be one of active, expiring, expired", errInvalidParams)
			}
			all, err := l.List(ctx)
			if err != nil {
				return nil, fmt.Errorf("list_suppressions: %w", err)
			}
			soon := time.Now().Add(suppress.ExpiryNoticeWindow)
			out := make([]suppress.Response, 0, len(all))
			for _, s := range all {
				expired := l.ExpiredNow(s)
				if !suppressionHasStatus(status, expired, s.ExpiresAt.Before(soon)) {
					continue
				}
				out = append(out, suppress.NewResponse(s, expired))
			}
			return map[string]any{"suppressions": out, "count": len(out)}, nil
		},
	})
	return h
}

// suppressionHasStatus reports whether a suppression with the given expiry
// standing is in the requested status ("" matches every one).
func suppressionHasStatus(status string, expired, endsSoon bool) bool {
	switch status {
	case suppressionActive:
		return !expired
	case suppressionExpiring:
		return !expired && endsSoon
	case suppressionExpired:
		return expired
	}
	return true
}
