package govern

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/reasoncache"
)

// resolveTargets is the server-side view of what a verdict applies to.
type resolveTargets struct {
	ids         []string // deduplicated, request order
	actionClass string   // shared by every target's pending decision
	// fingerprints is each finding's current decision binding
	// (reasoncache.Entry.Binding: the evidence and the conclusion), what a
	// verdict is stored with and a link is signed over.
	fingerprints map[string]string
	// legacy is each finding's LegacyBinding, what an older email link signed.
	legacy  map[string]string
	entries []reasoncache.Entry
}

// pendingTargets validates the requested finding ids against the decisions
// awaiting a governor. Every id must have a pending decision that has not
// already been resolved at its current fingerprint, and all of them must
// share one action class — that class, not the request's, is what the memory
// outcome and the pattern verdict are filed under.
func (s *Service) pendingTargets(ctx context.Context, findingIDs []string) (resolveTargets, error) {
	pend, err := s.pending.PendingFor(ctx, findingIDs)
	if err != nil {
		return resolveTargets{}, fmt.Errorf("pendingTargets: %w", err)
	}
	resolved, err := s.verdicts.ResolvedFingerprints(ctx, findingIDs)
	if err != nil {
		return resolveTargets{}, fmt.Errorf("pendingTargets: %w", err)
	}
	byID := make(map[string]reasoncache.Entry, len(pend))
	for _, e := range pend {
		byID[e.FindingID] = e
	}

	t := resolveTargets{fingerprints: map[string]string{}, legacy: map[string]string{}}
	for _, id := range findingIDs {
		if _, dup := t.fingerprints[id]; dup {
			continue
		}
		e, ok := byID[id]
		if !ok {
			return resolveTargets{}, fmt.Errorf("%w: %s", ErrNotPending, id)
		}
		if fp, done := resolved[id]; done && boundTo(fp, e) {
			return resolveTargets{}, fmt.Errorf("%w: %s", ErrAlreadyResolved, id)
		}
		switch {
		case t.actionClass == "":
			t.actionClass = e.ActionClass
		case t.actionClass != e.ActionClass:
			return resolveTargets{}, fmt.Errorf("%w: findings span action classes %q and %q",
				ErrTargetMismatch, t.actionClass, e.ActionClass)
		}
		t.ids = append(t.ids, id)
		t.fingerprints[id] = e.Binding()
		t.legacy[id] = e.LegacyBinding()
		t.entries = append(t.entries, e)
	}
	if len(t.ids) == 0 {
		return resolveTargets{}, ErrNoTargets
	}
	return t, nil
}

// planDigest is the digest of the plan the targets show now
// (reasoncache.PlanDigest).
func (t resolveTargets) planDigest() string {
	shown := make([]reasoncache.PlanShown, len(t.entries))
	for i, e := range t.entries {
		shown[i] = e.Shown()
	}
	return reasoncache.PlanDigest(shown)
}

// showsPlan reports whether digest names the plan the targets show now, or
// the same plan as an approval signed before ConcernDigest keyed concerns by
// their lead saw it (reasoncache.Entry.LegacyShown).
func (t resolveTargets) showsPlan(digest string) bool {
	if digest == t.planDigest() {
		return true
	}
	shown := make([]reasoncache.PlanShown, len(t.entries))
	for i, e := range t.entries {
		shown[i] = e.LegacyShown()
	}
	return digest == reasoncache.PlanDigest(shown)
}

// signsSet reports whether setHash names these decisions, by their binding
// now or by the legacy one an older email link signed.
func (t resolveTargets) signsSet(setHash string) bool {
	return setHash == decisionSetHash(t.ids, t.fingerprints) || setHash == decisionSetHash(t.ids, t.legacy)
}

// boundTo reports whether a verdict stored with fp still holds for the
// decision in e: fp is its binding (the evidence and the conclusion), so a
// rescheduled pod keeps the verdict while new evidence or a new conclusion
// re-surfaces the finding. A verdict stored before the binding existed holds
// while the full fingerprint it was stored with is unchanged.
//
// A verdict stored before ConcernDigest keyed concerns by their lead carries
// the LegacyBinding, and still holds: the change reworded a concern, not the
// decision.
func boundTo(fp string, e reasoncache.Entry) bool {
	return fp != "" && (fp == e.Binding() || fp == e.LegacyBinding() || fp == e.Fingerprint)
}

// decisionSetHash identifies an exact set of decisions: each finding id with
// the context fingerprint it was decided under, order-independent. It keys
// the memory outcome a verdict writes and is what an email approval link
// signs, so neither can be reused for a different or changed set.
func decisionSetHash(ids []string, fingerprints map[string]string) string {
	pairs := make([]string, len(ids))
	for i, id := range ids {
		pairs[i] = id + "\x1f" + fingerprints[id]
	}
	sort.Strings(pairs)
	sum := sha256.Sum256([]byte(strings.Join(pairs, "\x1e")))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// approvalPayload summarises a resolved cluster for the approval notifier.
// Resources/CoVeConcerns/SampleTargets are aggregated the same way
// clusterQueue does for the UI-facing queue — left out they reach the webhook
// as zero values, and CoVeConcerns is what explains WHY the decision went to
// a human in the first place.
func approvalPayload(in ResolveInput, clusterKey, actionClass string, entries []reasoncache.Entry,
	findings []finding.Finding, now time.Time) ApprovalPayload {
	p := ApprovalPayload{
		Source: "graph", EventType: "decision_approved",
		ApprovedBy: in.Actor, ApprovedAt: now.UTC().Format("2006-01-02T15:04:05Z"), Note: in.Note,
		ClusterKey: clusterKey, ActionClass: actionClass, BlastRadiusKnown: true,
	}
	byID := make(map[string]finding.Finding, len(findings))
	for _, f := range findings {
		byID[f.ID] = f
	}
	concerns := map[string]bool{}
	for i, e := range entries {
		if i == 0 {
			p.ConfidenceBand = e.ConfidenceBand
		}
		// Resolve refuses to approve a stale decision; a stale plan's text is
		// never the payload's summary either way.
		if p.Summary == "" && !e.Stale() {
			p.Summary = e.Summary
		}
		p.Count++
		p.FindingIDs = append(p.FindingIDs, e.FindingID)
		radius, known, lowerBound := recordedBlast(e, byID[e.FindingID])
		if radius > p.BlastRadius {
			p.BlastRadius = radius
		}
		p.BlastRadiusKnown = p.BlastRadiusKnown && known
		p.BlastRadiusLowerBound = p.BlastRadiusLowerBound || lowerBound
		for _, c := range e.CoVeConcerns {
			concerns[c] = true
		}
	}
	resources := map[string]bool{}
	for _, f := range findings {
		if f.Score > p.WorstScore {
			p.WorstScore, p.WorstBand, p.Title, p.CheckID = f.Score, f.ScoreBand, f.Title, f.CheckID
		}
		if f.ResourceID != "" {
			// Dedupe on distinct resources before marking seen, as clusterQueue does.
			_, seen := resources[f.ResourceID]
			resources[f.ResourceID] = true
			if !seen && len(p.SampleTargets) < 5 {
				p.SampleTargets = append(p.SampleTargets, f.ResourceID)
			}
		}
	}
	p.Resources = len(resources)
	for c := range concerns {
		p.CoVeConcerns = append(p.CoVeConcerns, c)
	}
	sort.Strings(p.CoVeConcerns)
	return p
}
