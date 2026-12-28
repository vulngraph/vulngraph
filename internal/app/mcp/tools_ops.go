package mcp

// Read-only operational views: inventory drift events and suppressions.

import (
	"context"
	"fmt"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/suppress"
	"github.com/vulngraph/vulngraph/internal/estatescope"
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
	Read(ctx context.Context, q asset.DriftQuery) (asset.DriftRead, error)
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
		pages:       "events",
		pageCount:   "returned",
		Description: "Inventory changes (new assets, new exposures, removed exposures, changed assets) within a lookback window, newest first, as GET /api/drift/events, " +
			"each with its open-finding count (findings_known false means the findings were not read, not that there are none: on a container image always, since its findings sit on the packages it ships, as findings_unknown_reason says) and worst score (score_known false means max_score measures nothing: unread, or every open finding is unscored yet). " +
			"One page at a time: pass next_cursor back as cursor for the next page, present while the window holds more; until ends the window at a time, and kind narrows the read itself, so the limit applies to that kind alone. " +
			"A changed event with first_recorded true is a name read for the first time (it replaced a collector placeholder: no name, the bare id an AWS EC2-family resource is named by until it has a Name tag, the fs- id an EFS or FSx file system is named by, or an AWS account aws:<number> named by its number), not a rename. A changed event with field image_tag is a container image whose tag moved, its digest unchanged, as get_estate_overview names it. " +
			"returned is the number of events in this list, never the number of changes in the window; truncated (and count_at_least) true means more changes exist than are shown: page on with next_cursor. " +
			"A page over the response cap is shortened: returned is then the events kept, and next_cursor is left out (response_truncated.next_cursor_dropped) because it would skip the dropped events, so follow its how_to_page rather than stopping. " +
			"For a credential limited to some accounts, only events of those accounts are returned, and unknown_account counts the changes with no account (a GitHub repository's) it was not shown: 0 with no events means none, not that they were hidden. 0 for any other caller.",
		InputSchema: objSchema(map[string]any{
			"since":  strProp("lookback as a Go duration, e.g. 24h or 168h (no d unit; default 24h, max 720h)"),
			"until":  strProp("optional: only events detected before this RFC 3339 time (e.g. 2026-12-24T08:00:00Z)"),
			"kind":   strProp("optional: new_asset, new_exposure, removed_exposure or changed"),
			"limit":  intProp(fmt.Sprintf("max events (1-%d, default %d)", maxDriftEventsLimit, defaultDriftEventsLimit)),
			"cursor": strProp("next_cursor of the previous page"),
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
			limit, err := limitArg(args, defaultDriftEventsLimit, maxDriftEventsLimit)
			if err != nil {
				return nil, fmt.Errorf("list_drift_events: %w", err)
			}
			q, err := driftQuery(args, since, limit)
			if err != nil {
				return nil, fmt.Errorf("list_drift_events: %w", err)
			}
			read, err := r.Read(ctx, q)
			if err != nil {
				return nil, fmt.Errorf("list_drift_events: %w", err)
			}
			if read.ContextFailed {
				return nil, fmt.Errorf("list_drift_events: drift context query failed")
			}
			events := make([]asset.DriftEvent, 0, len(read.Events))
			_, scoped := estatescope.From(ctx)
			unknownAccount := 0
			for _, e := range read.Events {
				switch {
				case inScope(ctx, e.AccountID):
					events = append(events, e)
				case scoped && e.AccountID == "":
					// A change with no account (a GitHub repository's) is not
					// shown to an account-limited caller, but it is told of,
					// as summarize_drift tells of it.
					unknownAccount++
				}
			}
			// The read's limit cuts it before scoping, so a cut read has no
			// total: returned counts what is shown, and count_at_least says more exist.
			out := map[string]any{"events": events, "returned": len(events), "count_at_least": read.Truncated, "truncated": read.Truncated,
				"unknown_account": unknownAccount}
			if !read.Next.IsZero() {
				out["next_cursor"] = asset.EncodeDriftCursor(read.Next)
			}
			return out, nil
		},
	})
	return h
}

// driftQuery reads list_drift_events' kind, until and cursor into one read;
// until and cursor together keep the tighter of the two.
func driftQuery(args map[string]any, since time.Duration, limit int) (asset.DriftQuery, error) {
	q := asset.DriftQuery{Since: since, Limit: limit, WithFindings: true}
	kind, err := optionalString(args, "kind")
	if err != nil {
		return q, err
	}
	var ok bool
	if q.Kind, ok = asset.ParseDriftKind(kind); !ok {
		return q, fmt.Errorf("%w: kind must be new_asset, new_exposure, removed_exposure or changed", errInvalidParams)
	}
	until, err := optionalString(args, "until")
	if err != nil {
		return q, err
	}
	if until != "" {
		t, perr := time.Parse(time.RFC3339, until)
		if perr != nil {
			return q, fmt.Errorf("%w: until must be an RFC 3339 time, e.g. 2026-12-24T08:00:00Z", errInvalidParams)
		}
		q.After = asset.UntilKey(t)
	}
	cursor, err := optionalString(args, "cursor")
	if err != nil {
		return q, err
	}
	if cursor != "" {
		k, perr := asset.ParseDriftCursor(cursor)
		if perr != nil {
			return q, fmt.Errorf("%w: cursor is not one this server issued", errInvalidParams)
		}
		q.After = asset.TighterBound(q.After, k)
	}
	return q, nil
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
