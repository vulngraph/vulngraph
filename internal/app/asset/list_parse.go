package asset

import (
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// ListRequest is one Assets page request: the inventory filter, the ranked
// order or risk selection the finding store answers, and the environment,
// which only the Go classifier can decide (ClassifyEnvironment).
type ListRequest struct {
	Filter
	Rank        RankedSort
	Risk        RiskSelect
	Environment Environment
}

// RiskSelect selects assets by their open findings. The zero value selects
// nothing out.
type RiskSelect struct {
	KEV      bool
	MustFix  bool
	Band     string
	MinScore uint8
}

// Any reports whether the selection narrows anything.
func (r RiskSelect) Any() bool { return r.KEV || r.MustFix || r.Band != "" || r.MinScore > 0 }

// maxSeenWithin is the widest "seen within" window: the assets table's TTL.
const maxSeenWithin = 180 * 24 * time.Hour

// riskBands are the score bands (enrich.Band): what each score range triggers.
var riskBands = []string{"page", "high", "pipeline", "monitor"}

// ParseListRequest validates the query of GET /api/assets (and the same
// filters on the MCP list tools). A malformed value is an error, never an
// ignored parameter: the caller trusts that the page it got is the page it
// asked for.
func ParseListRequest(q url.Values) (ListRequest, error) {
	var req ListRequest
	f := &req.Filter
	switch s := q.Get("sort"); s {
	case "", "last_seen":
	case "name":
		f.Sort = SortName
	case string(RankByRisk), string(RankByFindings):
		req.Rank = RankedSort(s)
	default:
		return ListRequest{}, errors.New("sort must be one of last_seen, name, risk, findings")
	}
	f.Provider, f.Type, f.Cursor = q.Get("provider"), q.Get("type"), q.Get("cursor")
	if raw := q.Get("kind"); raw != "" {
		k, ok := ParseKind(raw)
		if !ok {
			return ListRequest{}, errors.New("kind must be one of resource, code, software, identity")
		}
		f.Kind = k
	}
	f.Regions = nonEmpty(q["region"])
	f.Accounts = nonEmpty(q["account_id"])
	term, err := ParseSearch(q.Get("q"))
	if err != nil {
		return ListRequest{}, err
	}
	f.Term = term
	for _, raw := range nonEmpty(q["tag"]) {
		key, value, hasValue := strings.Cut(raw, "=")
		if strings.TrimSpace(key) == "" {
			return ListRequest{}, errors.New("tag must be key or key=value")
		}
		f.Tags = append(f.Tags, TagFilter{Key: key, Value: value, HasValue: hasValue})
	}
	f.Owner.Team = strings.TrimSpace(q.Get("owner"))
	if raw := q.Get("environment"); raw != "" {
		env := Environment(raw)
		if !env.Known() && env != EnvUnknown {
			return ListRequest{}, errors.New("environment must be one of prod, staging, dev, unknown")
		}
		req.Environment = env
	}
	if err := parseExposure(q, f); err != nil {
		return ListRequest{}, err
	}
	if raw := q.Get("seen_within"); raw != "" {
		d, err := ParseWindow(raw)
		if err != nil || d <= 0 || d > maxSeenWithin {
			return ListRequest{}, errors.New("seen_within must be a window such as 24h, 7d or 30d, at most 180d")
		}
		f.SeenWithin = d
	}
	switch s := RunningState(q.Get("running")); s {
	case RunningAny, RunningYes, RunningNo, RunningUnknown:
		f.Running.State = s
	default:
		return ListRequest{}, errors.New("running must be yes, no or unknown")
	}
	if err := parseRiskSelect(q, &req.Risk); err != nil {
		return ListRequest{}, err
	}
	if err := parseInts(q, f); err != nil {
		return ListRequest{}, err
	}
	if req.Risk.MinScore > 0 && f.MinScore > 0 {
		return ListRequest{}, errors.New("min_risk and min_score are different scores; use one")
	}
	return req, nil
}

// ParseListFilter is ParseListRequest's inventory filter, for callers that
// read the inventory alone (MCP search_assets). A ranked sort or a finding
// selection there is an error, since the inventory read cannot honour it.
func ParseListFilter(q url.Values) (Filter, error) {
	req, err := ParseListRequest(q)
	if err != nil {
		return Filter{}, err
	}
	if req.Rank != "" || req.Risk.Any() || req.Environment != "" {
		return Filter{}, errors.New("sort=risk|findings, min_risk, kev, must_fix, risk_band and environment need the full list")
	}
	return req.Filter, nil
}

func parseExposure(q url.Values, f *Filter) error {
	exposed, err := onlyTrue(q, "exposed")
	if err != nil {
		return err
	}
	f.Exposed = exposed
	switch raw := q.Get("exposure"); raw {
	case "":
	case "any":
		f.Exposed = true
	case PublicAccessConfirmed, PublicAccessPossible:
		f.Exposure = raw
	default:
		return errors.New("exposure must be confirmed, possible or any")
	}
	return nil
}

func parseRiskSelect(q url.Values, r *RiskSelect) error {
	for name, dst := range map[string]*bool{"kev": &r.KEV, "must_fix": &r.MustFix} {
		v, err := onlyTrue(q, name)
		if err != nil {
			return err
		}
		*dst = v
	}
	if raw := q.Get("risk_band"); raw != "" {
		if !slices.Contains(riskBands, raw) {
			return errors.New("risk_band must be one of page, high, pipeline, monitor")
		}
		r.Band = raw
	}
	if raw := q.Get("min_risk"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 || n > 100 {
			return errors.New("min_risk must be an integer from 0 to 100")
		}
		r.MinScore = uint8(n)
	}
	return nil
}

func parseInts(q url.Values, f *Filter) error {
	if raw := q.Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			return errors.New("limit must be a non-negative integer")
		}
		f.Limit = n
	}
	if raw := q.Get("min_score"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			return errors.New("min_score must be a non-negative integer")
		}
		f.MinScore = n
	}
	return nil
}

// ParseWindow reads a time window: a Go duration ("36h") or a whole number of
// days ("7d"), the form the page's "seen within" chips send.
func ParseWindow(raw string) (time.Duration, error) {
	if days, ok := strings.CutSuffix(raw, "d"); ok {
		n, err := strconv.Atoi(days)
		if err != nil {
			return 0, fmt.Errorf("ParseWindow: %q is not a number of days", raw)
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("ParseWindow: %w", err)
	}
	return d, nil
}

func nonEmpty(vals []string) []string {
	var out []string
	for _, v := range vals {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// onlyTrue reads a filter that selects a set: only true does. A false would
// read as "only assets without it" yet return every asset, so it is refused,
// as GET /api/findings refuses must_fix=false.
func onlyTrue(q url.Values, name string) (bool, error) {
	if !q.Has(name) {
		return false, nil
	}
	if q.Get(name) != "true" {
		return false, fmt.Errorf("%s takes only true; omit it for no filter", name)
	}
	return true, nil
}
