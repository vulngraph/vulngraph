package cloudflare

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
)

// modeledSelectors are the Access selector kinds the posture checks understand.
// Any other kind is stored as "unmodeled" so a check can tell it never saw the
// condition rather than reading it as absent.
var modeledSelectors = map[string]bool{
	"everyone": true, "email": true, "email_domain": true, "ip": true, "ip_list": true,
	"geo": true, "group": true, "service_token": true, "any_valid_service_token": true,
	"certificate": true, "common_name": true, "auth_method": true, "device_posture": true,
	"login_method": true,
}

// accessDecisions are the policy actions Cloudflare documents. A policy with
// any other action, or without include selectors, was not understood and
// leaves the application's policies unobserved.
var accessDecisions = map[string]bool{"allow": true, "deny": true, "bypass": true, "non_identity": true}

// accessPolicy is read from the API; only the decision, precedence and the
// selector kinds are kept. Selector values (email addresses, IP ranges, token
// identifiers) and approval settings are never stored.
type accessPolicy struct {
	ID         string
	Name       string
	Decision   string
	Precedence *int
	Include    *[]map[string]json.RawMessage
	Exclude    []map[string]json.RawMessage
	Require    []map[string]json.RawMessage
}

// storedPolicy is the shape written to the application's "policies" metadata.
type storedPolicy struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Decision   string   `json:"decision"`
	Precedence *int     `json:"precedence,omitempty"`
	Include    []string `json:"include"`
	Exclude    []string `json:"exclude"`
	Require    []string `json:"require"`
}

func selectorKinds(selectors []map[string]json.RawMessage) []string {
	kinds := []string{}
	for _, s := range selectors {
		kind := "unmodeled"
		if len(s) == 1 {
			for k := range s {
				if modeledSelectors[k] {
					kind = k
				}
			}
		}
		kinds = append(kinds, kind)
	}
	return kinds
}

// accessPolicies returns the application's policies in precedence order as the
// JSON stored on the asset. An error means the policies were not observed: the
// caller must leave the metadata key absent, never store an empty list.
func (c *Collector) accessPolicies(ctx context.Context, scopePath, app, token string, listed *[]json.RawMessage) (string, error) {
	rows, err := readAll[accessPolicy](ctx, c, fmt.Sprintf("%s/access/apps/%s/policies", scopePath, app), token, 100)
	if err != nil {
		return "", err
	}
	// An application that lists policies of its own but whose policy read
	// returns a different number was not fully observed.
	if listed != nil && len(*listed) != len(rows) {
		return "", fmt.Errorf("cloudflare: Access policy list does not match the application's %d policies", len(*listed))
	}
	sort.SliceStable(rows, func(i, j int) bool {
		a, b := rows[i].Precedence, rows[j].Precedence
		return a != nil && b != nil && *a < *b
	})
	out := make([]storedPolicy, 0, len(rows))
	for _, r := range rows {
		if !accessDecisions[r.Decision] {
			return "", fmt.Errorf("cloudflare: Access policy with an unrecognised decision")
		}
		if r.Include == nil || len(*r.Include) == 0 {
			return "", fmt.Errorf("cloudflare: Access policy without include selectors")
		}
		out = append(out, storedPolicy{ID: r.ID, Name: r.Name, Decision: r.Decision, Precedence: r.Precedence,
			Include: selectorKinds(*r.Include), Exclude: selectorKinds(r.Exclude), Require: selectorKinds(r.Require)})
	}
	raw, err := json.Marshal(out)
	if err != nil {
		return "", fmt.Errorf("encode Access policies: %w", err)
	}
	return string(raw), nil
}
