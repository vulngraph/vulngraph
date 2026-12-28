package collect

import (
	"context"
	"encoding/json"
	"fmt"
	"time"
)

// ScopedCollector is a Collector whose sweep the sync can split into units
// read by separate jobs (ADR 117): an AWS account's regions and its global
// services, a GitHub installation's repository batches. Each unit is read on
// its own, retried on its own, and its Part spooled; once every unit has
// reported, or the run's budget ends, Join assembles one Result from the
// parts, and the sync writes it exactly as it writes a Collect.
//
// The contract that keeps retirement safe:
//   - CollectScopes claims complete (MarkComplete, MarkEdgeSetComplete) only
//     what the unit's own scopes prove. A claim that rests on every scope of
//     the sweep, such as "this is every repository", is Join's to make, and
//     only when unread is empty.
//   - Join treats every scope in unread as read nowhere: unread, the sweep
//     partial, nothing in it complete. A unit whose job failed or never ran
//     has no Part, so none of its claims exist.
//   - Join(ctx, cfg, []Part{CollectScopes(all)}, nil) is Collect(ctx, cfg):
//     the single-job sweep and the split one run the same code.
type ScopedCollector interface {
	Collector
	// PlanScopes lists the units of one sweep of cfg, each a list of scopes,
	// in the order they should be read: the least recently read
	// (ScopeReadsConfigKey) and the ones a change probe named
	// (PriorityScopesConfigKey) first. Fewer than two units means the sweep
	// is not worth splitting, and the sync collects it in one job.
	PlanScopes(ctx context.Context, cfg map[string]string) ([][]string, error)
	// CollectScopes reads one unit's scopes.
	CollectScopes(ctx context.Context, cfg map[string]string, scopes []string) (Part, error)
	// Join assembles a sweep from the parts that reported; unread are the
	// scopes of the units that did not.
	Join(ctx context.Context, cfg map[string]string, parts []Part, unread []string) (Result, error)
}

type budgetCutUnitsKey struct{}

// WithBudgetCutUnits tells Join that every unreported unit was cut by the run's budget.
func WithBudgetCutUnits(ctx context.Context) context.Context {
	return context.WithValue(ctx, budgetCutUnitsKey{}, true)
}

func BudgetCutUnits(ctx context.Context) bool {
	cut, _ := ctx.Value(budgetCutUnitsKey{}).(bool)
	return cut
}

// Part is what one unit of a split sweep read: its scopes, the Result they
// prove on their own, and the collector's own state for Join (Carry), which
// only the collector reads. A Part is spooled between jobs as JSON, so every
// field it holds must survive encoding/json (TestPartRoundTripsEveryField).
type Part struct {
	Scopes []string        `json:"scopes"`
	Result Result          `json:"result"`
	Carry  json.RawMessage `json:"carry,omitempty"`
}

// EncodePart is a Part's spool form.
func EncodePart(p Part) ([]byte, error) {
	b, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("EncodePart: %w", err)
	}
	return b, nil
}

// DecodePart reads EncodePart's form.
func DecodePart(b []byte) (Part, error) {
	var p Part
	if err := json.Unmarshal(b, &p); err != nil {
		return Part{}, fmt.Errorf("DecodePart: %w", err)
	}
	return p, nil
}

// MergeParts concatenates what every part observed and proved on its own,
// in part order, for a collector's Join to build on: assets, edges, findings,
// completeness claims, closures and the scope lists. Partial is any part's;
// BudgetOnly holds only while every partial part says a budget alone
// explains it. A collector whose parts need more than concatenation (a
// cross-scope join, a dedupe) does that in Join, after this.
func MergeParts(parts []Part) Result {
	var out Result
	budgetOnly := true
	for _, p := range parts {
		r := p.Result
		out.OCITerminal = append(out.OCITerminal, r.OCITerminal...)
		out.Superseded = append(out.Superseded, r.Superseded...)
		out.Assets = append(out.Assets, r.Assets...)
		out.Edges = append(out.Edges, r.Edges...)
		out.Findings = append(out.Findings, r.Findings...)
		if r.Partial {
			out.Partial = true
			budgetOnly = budgetOnly && r.BudgetOnly
		}
		for _, reason := range r.PartialReasons {
			out.PartialReasons = appendNew(out.PartialReasons, reason)
		}
		out.UnreadScopes = append(out.UnreadScopes, r.UnreadScopes...)
		out.UnreachableScopes = append(out.UnreachableScopes, r.UnreachableScopes...)
		out.UnreachableReasons = append(out.UnreachableReasons, r.UnreachableReasons...)
		out.ReadScopes = append(out.ReadScopes, r.ReadScopes...)
		for scope, d := range r.ScopeDurations {
			if out.ScopeDurations == nil {
				out.ScopeDurations = map[string]time.Duration{}
			}
			out.ScopeDurations[scope] += d
		}
		for _, se := range r.CompletedEnumerations {
			out.MarkCompleteFor(se.Account, se.Scope, se.Types, se.Count)
		}
		for _, es := range r.CompleteEdgeSets {
			out.MarkEdgeSetComplete(es.SrcID, es.EdgeType)
		}
		for _, c := range r.ProvenCapabilities {
			out.MarkCapabilityProven(c)
		}
		out.ClosedFindings = append(out.ClosedFindings, r.ClosedFindings...)
		out.UndecidedFindings = append(out.UndecidedFindings, r.UndecidedFindings...)
		out.NotOffered = append(out.NotOffered, r.NotOffered...)
	}
	out.BudgetOnly = out.Partial && budgetOnly
	return out
}

func appendNew(list []string, s string) []string {
	for _, have := range list {
		if have == s {
			return list
		}
	}
	return append(list, s)
}
