package mcp

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

type contextDiffHonesty struct {
	Complete           bool     `json:"complete"`
	DriftKnown         bool     `json:"drift_known"`
	Window             string   `json:"window"`
	TotalMatched       int      `json:"total_matched"`
	FilteredNoiseCount int      `json:"filtered_noise_count"`
	Truncated          bool     `json:"truncated"`
	Warnings           []string `json:"warnings,omitempty"`
}
type contextDiffResult struct {
	Honesty contextDiffHonesty `json:"honesty"`
	ByKind  map[string]int     `json:"by_kind"`
	Deltas  []asset.DriftEvent `json:"deltas"`
}

func contextScopeProperties() map[string]any {
	return map[string]any{
		"repo": strProp("repository owner/name"), "service": strProp("service tag or name"),
		"account_id": strProp("cloud account"), "environment": strProp("prod, staging, dev or unknown"),
		"owner": strProp("resolved owner team"), "tag": strProp("tag key=value"),
		"asset_ids": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "up to 25 asset IDs"},
	}
}

func contextDuration(s string) (time.Duration, error) {
	if s == "" {
		return 168 * time.Hour, nil
	}
	if strings.HasSuffix(s, "d") {
		n, e := strconv.Atoi(strings.TrimSuffix(s, "d"))
		if e != nil || n < 1 || n > 30 {
			return 0, fmt.Errorf("%w: since must be a duration between 1h and 720h", errInvalidParams)
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	d, e := time.ParseDuration(s)
	if e != nil || d < time.Hour || d > 720*time.Hour {
		return 0, fmt.Errorf("%w: since must be a duration between 1h and 720h", errInvalidParams)
	}
	return d, nil
}

func (h *Handler) registerContextDiff() {
	p := contextScopeProperties()
	p["since"] = strProp("lookback, such as 24h or 7d; default 168h, maximum 30d")
	p["security_only"] = boolProp("omit proven benign pure renames, default true")
	p["limit"] = intProp("return 1–50 events, default 25")
	p["max_bytes"] = intProp("JSON payload cap, 2048–102400 bytes")
	h.register(tool{Name: "diff_scope", Annotations: annRead, defaultMaxBytes: 9500, Description: "Inventory changes on the scoped assets. A bounded scope or drift window is a lower bound; read honesty first. Muted events are included.", InputSchema: objSchema(p), handler: h.contextDiff})
}

func (h *Handler) contextDiff(ctx context.Context, args map[string]any) (any, error) {
	s, err := parseContextScope(ctx, args, true)
	if err != nil {
		return nil, err
	}
	if err = enumArg(args, "environment", []string{"prod", "staging", "dev", "unknown"}); err != nil {
		return nil, err
	}
	d, err := contextDuration(strArg(args, "since"))
	if err != nil {
		return nil, err
	}
	limit := intArg(args, "limit", 25)
	if _, ok := args["limit"]; ok {
		limit, err = optionalInt(args, "limit")
		if err != nil {
			return nil, err
		}
	}
	if limit < 1 || limit > 50 {
		return nil, fmt.Errorf("%w: limit must be between 1 and 50", errInvalidParams)
	}
	securityOnly := true
	if _, ok := args["security_only"]; ok {
		securityOnly, err = optionalBool(args, "security_only")
		if err != nil {
			return nil, err
		}
	}
	out := contextDiffResult{Honesty: contextDiffHonesty{Window: d.String()}, ByKind: map[string]int{}, Deltas: []asset.DriftEvent{}}
	r, err := h.resolveContextScope(ctx, s, 100)
	if err != nil {
		return nil, err
	}
	out.Honesty.Warnings = append(out.Honesty.Warnings, r.Warnings...)
	out.Honesty.Truncated = r.Truncated
	if !r.Known || h.driftView == nil {
		out.Honesty.Warnings = append(out.Honesty.Warnings, "scope or drift data unavailable")
		return out, nil
	}
	ids := map[string]bool{}
	for _, a := range r.Assets {
		ids[a.ID] = true
	}
	if len(ids) == 0 {
		out.Honesty.Warnings = append(out.Honesty.Warnings, "no assets matched; drift was not read")
		return out, nil
	}
	out.Honesty.DriftKnown = true
	out.Honesty.Complete = !r.Truncated
	// The service pages a shared drift window. Read bounded pages and filter
	// before counting; no unrelated account or asset is disclosed.
	q := asset.DriftViewQuery{Since: d, Flat: true, ShowHidden: true, Limit: asset.MaxDriftViewLimit, InScope: scopeFilter(ctx)}
	for page := 0; page < 10; page++ {
		v, e := h.driftView.View(ctx, q)
		if e != nil {
			out.Honesty.DriftKnown = false
			out.Honesty.Complete = false
			out.Honesty.Warnings = append(out.Honesty.Warnings, "drift view read failed")
			break
		}
		if v.Since > 0 {
			out.Honesty.Window = v.Since.String()
		}
		if !v.Complete {
			out.Honesty.Complete = false
		}
		for _, row := range v.Events {
			e := row.DriftEvent
			if !ids[e.AssetID] || !inScope(ctx, e.AccountID) {
				continue
			}
			if securityOnly && e.Kind == asset.DriftKind("changed") && e.Field == "name" && e.FindingsKnown && e.FindingsCount == 0 {
				out.Honesty.FilteredNoiseCount++
				continue
			}
			out.Honesty.TotalMatched++
			out.ByKind[string(e.Kind)]++
			if len(out.Deltas) < limit {
				if scopeAccounts(ctx) != nil {
					e.Why = ""
					e.OldValue = ""
					e.NewValue = ""
					e.Field = ""
				}
				out.Deltas = append(out.Deltas, e)
			} else {
				out.Honesty.Truncated = true
			}
		}
		q.Offset += len(v.Events)
		if len(v.Events) == 0 || q.Offset >= v.EventsTotal {
			break
		}
		if page == 9 {
			out.Honesty.Complete = false
			out.Honesty.Truncated = true
			out.Honesty.Warnings = append(out.Honesty.Warnings, "drift page budget reached")
		}
	}
	return out, nil
}
