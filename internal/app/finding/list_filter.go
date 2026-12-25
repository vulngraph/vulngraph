package finding

import (
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// validEnvironments are the values ?environment= accepts — the classifier's
// closed set (asset.Environment).
var validEnvironments = map[string]bool{"prod": true, "staging": true, "dev": true, "unknown": true}

// MustFixClasses are the urgency classes ?must_fix_class= accepts: the
// classifier's verdicts (enrich.MustFix and its siblings), and
// MustFixClassUnknown for the findings it gave none.
var MustFixClasses = []string{"must_fix", "elevated", "unproven", "contained", "controlled", "routine", MustFixClassUnknown}

// MustFixClassUnknown names the findings with no must-fix class (never
// enriched, or the classifier failed open on missing evidence): stored as "",
// served and filtered as "unknown", so the bucket can be asked for by name.
const MustFixClassUnknown = "unknown"

// storedMustFixClass is the stored value a class filter selects.
func storedMustFixClass(c string) string {
	if c == MustFixClassUnknown {
		return ""
	}
	return c
}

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
		NewestFirstSeen: q.Get("sort") == "detected",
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
	if c := q.Get("must_fix_class"); q.Has("must_fix_class") {
		// An empty value is no class at all: ignoring it returned every finding.
		if !slices.Contains(MustFixClasses, c) {
			return Filter{}, errors.New("must_fix_class must be one of must_fix, elevated, unproven, contained, controlled, routine, unknown")
		}
		if f.MustFixOnly && c != "must_fix" {
			return Filter{}, errors.New("must_fix=true selects must_fix_class must_fix; do not combine it with another class")
		}
		f.MustFixClass = c
	}
	if err := parseCheckFilters(q, &f); err != nil {
		return Filter{}, err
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
	for _, id := range strings.Split(q.Get("ids"), ",") {
		if id = strings.TrimSpace(id); id != "" {
			f.IDIn = append(f.IDIn, id)
		}
	}
	if len(f.IDIn) > MaxFindingIDs {
		return Filter{}, fmt.Errorf("ids names at most %d finding ids", MaxFindingIDs)
	}
	if q.Get("live_only") == "true" {
		// The evidence a compliance control counts: one check, no IaC
		// declaration, no verified-gone resource.
		if f.CheckID == "" && len(f.CheckIDIn) == 1 {
			f.CheckID, f.CheckIDIn = f.CheckIDIn[0], nil
		}
		if f.CheckID == "" || len(f.CheckIDIn) > 0 {
			return Filter{}, errors.New("live_only needs exactly one check (check_id, or checks naming one)")
		}
		f.LiveOnly = true
	}
	return f, nil
}

// MaxFindingIDs bounds ?ids=: a link names a cluster's findings, and a
// larger set links by its check instead.
const MaxFindingIDs = 500

// ParseClusterFilter validates the query of GET /api/findings/clusters: the
// source plus the check filters the list takes, under the same rules, and an
// optional ?limit= of 1 to clusterLimit worst clusters (a reader that shows the
// top few need not download hundreds).
func ParseClusterFilter(q url.Values) (Filter, error) {
	f := Filter{Source: q.Get("source")}
	if err := parseCheckFilters(q, &f); err != nil {
		return Filter{}, err
	}
	if raw := q.Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > clusterLimit {
			return Filter{}, fmt.Errorf("limit must be between 1 and %d", clusterLimit)
		}
		f.Limit = n
	}
	return f, nil
}

// minSearchLen, maxSearchLen and maxCheckIDs bound a request's search text and
// check set. A one-character search matches nearly every finding, so its
// candidate id set would be the whole table.
const (
	minSearchLen = 2
	maxSearchLen = 200
	maxCheckIDs  = 200
)

// parseCheckFilters reads ?category=, ?provider=, ?q= and ?checks= (exact
// check ids, comma-separated) into f.
func parseCheckFilters(q url.Values, f *Filter) error {
	if c := q.Get("category"); c != "" {
		if _, ok := checkCategories[c]; !ok {
			return errors.New("category must be one of " + strings.Join(slices.Sorted(maps.Keys(checkCategories)), ", "))
		}
		f.Category = c
	}
	if p := q.Get("provider"); p != "" {
		if _, ok := findingProviders[p]; !ok {
			return errors.New("provider must be one of " + strings.Join(slices.Sorted(maps.Keys(findingProviders)), ", "))
		}
		f.Provider = p
	}
	f.Search = strings.TrimSpace(q.Get("q"))
	if len(f.Search) > maxSearchLen {
		return fmt.Errorf("q must be at most %d characters", maxSearchLen)
	}
	if f.Search != "" && utf8.RuneCountInString(f.Search) < minSearchLen {
		return fmt.Errorf("q must be at least %d characters", minSearchLen)
	}
	for _, id := range strings.Split(q.Get("checks"), ",") {
		if id = strings.TrimSpace(id); id != "" {
			f.CheckIDIn = append(f.CheckIDIn, id)
		}
	}
	if len(f.CheckIDIn) > maxCheckIDs {
		return fmt.Errorf("checks names at most %d check ids", maxCheckIDs)
	}
	return nil
}

// NextCursor is the resume token for the page just read, or "" on the last
// page: a full page may have more behind it, a short one is the end.
func NextCursor(page []Finding, f Filter) string {
	if len(page) == 0 || len(page) != effectiveLimit(f.Limit) {
		return ""
	}
	if f.NewestFirstSeen && !f.SortByScore {
		return EncodeFirstSeenCursor(page[len(page)-1])
	}
	return EncodeCursor(page[len(page)-1], f.SortByScore)
}
