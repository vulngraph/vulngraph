package finding

import (
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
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
	// safe and must_fix select a class; only true does. A false would read as
	// "not this class" yet return every finding, so it is refused.
	for _, k := range []string{"safe", "must_fix"} {
		if q.Has(k) && q.Get(k) != "true" {
			return Filter{}, fmt.Errorf("%s takes only true; omit it for no filter (must_fix_class selects another class)", k)
		}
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
	switch {
	case f.SortByScore && f.Cursor != "":
		c, err := decodeCursor(f.Cursor, true)
		if err != nil {
			return Filter{}, ErrBadCursor
		}
		f.WalkStart = c.walkStart // zero for a token that predates it
	case f.SortByScore:
		f.WalkStart = time.Now().UTC()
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
	f.IDIn = splitIDs(q.Get("ids"))
	if q.Has("ids") && len(f.IDIn) == 0 {
		// "," or " , " names no finding: dropping the filter would return every one.
		return Filter{}, errors.New("ids names no finding id; omit it to apply no ids filter")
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

// MaxFindingIDs bounds ?ids=, a short hand-picked set (an escalation
// hotspot's finding); a queue cluster links by its key (?cluster=) instead.
const MaxFindingIDs = 500

// clusterBands are the score bands ?band= takes on the cluster view: the
// enrich.Band values, which a finding stores as score_band.
var clusterBands = []string{"page", "high", "pipeline", "monitor"}

// ClusterBands are the values ?band= takes on the cluster view.
func ClusterBands() []string { return slices.Clone(clusterBands) }

// ParseClusterFilter validates the query of GET /api/findings/clusters: the
// source plus the check filters the list takes, under the same rules, an
// optional ?band= (only the findings of that score band, so the clusters
// count what the summary's by_band counts; on the page, as no list read
// takes it), and an optional ?limit= of 1 to clusterLimit worst clusters (a
// reader that shows the top few need not download hundreds).
func ParseClusterFilter(q url.Values) (Filter, ClusterPage, error) {
	f := Filter{Source: q.Get("source")}
	if err := parseCheckFilters(q, &f); err != nil {
		return Filter{}, ClusterPage{}, err
	}
	var page ClusterPage
	if b := q.Get("band"); b != "" {
		if !slices.Contains(clusterBands, b) {
			return Filter{}, ClusterPage{}, errors.New("band must be one of " + strings.Join(clusterBands, ", "))
		}
		page.Band = b
	}
	if raw := q.Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > clusterLimit {
			return Filter{}, ClusterPage{}, fmt.Errorf("limit must be between 1 and %d", clusterLimit)
		}
		f.Limit = n
	}
	return f, page, nil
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
		if !ValidProvider(p) {
			return errors.New("provider must be one of " + strings.Join(ProviderNames(), ", "))
		}
		f.Provider = p
	}
	f.Search = strings.TrimSpace(q.Get("q"))
	if q.Get("q") != "" && f.Search == "" {
		// A blank search searches nothing; dropping it would return every finding.
		return errors.New("q is only whitespace; omit it to search nothing")
	}
	if len(f.Search) > maxSearchLen {
		return fmt.Errorf("q must be at most %d characters", maxSearchLen)
	}
	if f.Search != "" && utf8.RuneCountInString(f.Search) < minSearchLen {
		return fmt.Errorf("q must be at least %d characters", minSearchLen)
	}
	f.CheckIDIn = splitIDs(q.Get("checks"))
	if q.Has("checks") && len(f.CheckIDIn) == 0 {
		return errors.New("checks names no check id; omit it to apply no checks filter")
	}
	if len(f.CheckIDIn) > maxCheckIDs {
		return fmt.Errorf("checks names at most %d check ids", maxCheckIDs)
	}
	return nil
}

// splitIDs reads a comma-separated id list, dropping blank entries.
func splitIDs(raw string) []string {
	var out []string
	for _, id := range strings.Split(raw, ",") {
		if id = strings.TrimSpace(id); id != "" {
			out = append(out, id)
		}
	}
	return out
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
	if f.SortByScore {
		return EncodeScoreCursor(page[len(page)-1], f.WalkStart)
	}
	return EncodeCursor(page[len(page)-1], false)
}
