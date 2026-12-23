package finding

import (
	"errors"
	"net/url"
	"strconv"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// validEnvironments are the values ?environment= accepts — the classifier's
// closed set (asset.Environment).
var validEnvironments = map[string]bool{"prod": true, "staging": true, "dev": true, "unknown": true}

// ParseListFilter validates the query of GET /api/findings and builds the list
// Filter. The REST handler and the MCP list_findings tool both call it, so the
// two accept the same parameters with the same bounds and defaults. A
// malformed value is an error, never an ignored parameter.
func ParseListFilter(q url.Values) (Filter, error) {
	f := Filter{
		Source:          q.Get("source"),
		ResourceID:      q.Get("resource_id"),
		CheckID:         q.Get("check_id"),
		SortByScore:     q.Get("sort") != "detected",
		SafeOnly:        q.Get("safe") == "true",
		MustFixOnly:     q.Get("must_fix") == "true",
		IncludeResolved: q.Get("include_resolved") == "true",
		Cursor:          q.Get("cursor"),
		// Owners are stored normalised, so "@acme/Payments" and "payments"
		// select the same team.
		Owner:       asset.NormalizeOwner(q.Get("owner")),
		Environment: q.Get("environment"),
	}
	if raw := q.Get("severity"); raw != "" {
		sev, ok := ParseSeverity(raw)
		if !ok {
			return Filter{}, errors.New("severity must be one of critical, high, medium, low, info")
		}
		f.Severity = sev
	}
	if f.Environment != "" && !validEnvironments[f.Environment] {
		return Filter{}, errors.New("environment must be one of prod, staging, dev, unknown")
	}
	if raw := q.Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			return Filter{}, errors.New("limit must be a non-negative integer")
		}
		f.Limit = n
	}
	if raw := q.Get("min_score"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 || n > 100 {
			return Filter{}, errors.New("min_score must be between 0 and 100")
		}
		f.MinScore = uint8(n)
	}
	return f, nil
}

// NextCursor is the resume token for the page just read, or "" on the last
// page: a full page may have more behind it, a short one is the end.
func NextCursor(page []Finding, f Filter) string {
	if len(page) == 0 || len(page) != effectiveLimit(f.Limit) {
		return ""
	}
	return EncodeCursor(page[len(page)-1], f.SortByScore)
}
