package mcp

import (
	"context"
	"fmt"
	"strings"
)

// contextScope is a selector, not a resolved set. Consumers must apply every
// selector and filter every resulting row with inScope before returning it.
type contextScope struct {
	Repo        string   `json:"repo,omitempty"`
	Paths       []string `json:"paths,omitempty"`
	Service     string   `json:"service,omitempty"`
	AccountID   string   `json:"account_id,omitempty"`
	Environment string   `json:"environment,omitempty"`
	Owner       string   `json:"owner,omitempty"`
	Tag         string   `json:"tag,omitempty"`
	AssetIDs    []string `json:"asset_ids,omitempty"`
}

// parseContextScope refuses broad selectors for limited credentials even when
// another selector is present. Empty lists never turn into an estate-wide read.
func parseContextScope(ctx context.Context, args map[string]any, requireSelector bool) (contextScope, error) {
	var s contextScope
	for _, field := range []struct {
		key string
		dst *string
	}{{"repo", &s.Repo}, {"service", &s.Service}, {"account_id", &s.AccountID}, {"environment", &s.Environment}, {"owner", &s.Owner}, {"tag", &s.Tag}} {
		if _, present := args[field.key]; !present {
			continue
		}
		v, ok := args[field.key].(string)
		if !ok || strings.TrimSpace(v) == "" || v != strings.TrimSpace(v) {
			return s, fmt.Errorf("%w: %s must be a nonempty string without surrounding whitespace", errInvalidParams, field.key)
		}
		*field.dst = v
	}
	for _, field := range []struct {
		key string
		dst *[]string
	}{{"paths", &s.Paths}, {"asset_ids", &s.AssetIDs}} {
		if _, present := args[field.key]; !present {
			continue
		}
		values, err := stringList(args, field.key)
		if err != nil || len(values) == 0 {
			return s, fmt.Errorf("%w: %s must be a nonempty array of strings", errInvalidParams, field.key)
		}
		if field.key == "asset_ids" && len(values) > 25 {
			return s, fmt.Errorf("%w: asset_ids takes at most 25 ids", errInvalidParams)
		}
		for _, v := range values {
			if strings.TrimSpace(v) == "" || v != strings.TrimSpace(v) {
				return s, fmt.Errorf("%w: %s must contain nonempty strings without surrounding whitespace", errInvalidParams, field.key)
			}
		}
		*field.dst = values
	}
	if s.Repo != "" {
		parts := strings.Split(s.Repo, "/")
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			return s, fmt.Errorf("%w: repo must be owner/name", errInvalidParams)
		}
	}
	if s.Tag != "" {
		key, value, ok := strings.Cut(s.Tag, "=")
		if !ok || key == "" || value == "" {
			return s, fmt.Errorf("%w: tag must be key=value", errInvalidParams)
		}
	}
	if scopeAccounts(ctx) != nil {
		if s.Repo != "" || s.Owner != "" || s.Service != "" {
			return s, fmt.Errorf("%w: an account-limited credential must scope by account_id, asset_ids, environment or tag, not repo, owner or service", errInvalidParams)
		}
		if s.AccountID != "" && !inScope(ctx, s.AccountID) {
			return s, errOutOfScope("account", s.AccountID)
		}
	}
	if requireSelector && s.Repo == "" && s.Service == "" && s.AccountID == "" && s.Environment == "" && s.Owner == "" && s.Tag == "" && len(s.AssetIDs) == 0 {
		return s, fmt.Errorf("%w: at least one scope selector is required", errInvalidParams)
	}
	return s, nil
}
