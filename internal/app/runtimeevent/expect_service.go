package runtimeevent

import (
	"context"
	"fmt"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/checks"
)

// ExpectationRepo persists expected marks. *ExpectationPGRepo implements it.
type ExpectationRepo interface {
	// Put stores e and returns the mark it replaced, nil if none.
	Put(ctx context.Context, e Expectation, now time.Time) (Expectation, *Expectation, error)
	ForAssets(ctx context.Context, assetIDs []string, rules []RuleKey) ([]Expectation, error)
	Confirm(ctx context.Context, k MarkKey, by string, now time.Time) (Expectation, error)
	// Remove deletes the named revision and returns the row it removed.
	Remove(ctx context.Context, k MarkKey) (Expectation, error)
}

// ExpectAssets reads assets by exact id. asset.Service implements it.
type ExpectAssets interface {
	ByIDs(ctx context.Context, ids []string) ([]asset.Asset, error)
}

// RuleObserver says whether a rule has events stored against an asset since a
// time. *CHRepo implements it.
type RuleObserver interface {
	RuleSeen(ctx context.Context, assetID, source, rule string, since time.Time) (bool, error)
}

// ExpectService sets, confirms and clears expected marks.
type ExpectService struct {
	repo     ExpectationRepo
	assets   ExpectAssets
	observed RuleObserver
	audit    Auditor
	now      func() time.Time
}

func NewExpectService(repo ExpectationRepo, assets ExpectAssets, observed RuleObserver, audit Auditor) *ExpectService {
	return &ExpectService{repo: repo, assets: assets, observed: observed, audit: audit, now: time.Now}
}

// viaAPIKey reports whether the request authenticated with an API key, which an
// agent may hold.
func viaAPIKey(ctx context.Context) bool {
	_, ok := auth.APIKeyFromContext(ctx)
	return ok
}

// Set marks a rule on an asset expected. A mark from a caller that may be an
// agent (in.Agent, or any request on an API key) is stored proposed and capped
// at AgentMaxExpiry; it never replaces a person's mark that has not lapsed. It
// is refused for a pod that belongs to a workload (the workload is marked
// instead) and for a rule with no events on the asset in the read window. A
// person's mark is stored confirmed and replaces whatever was there.
func (s *ExpectService) Set(ctx context.Context, in NewExpectation) (Expectation, error) {
	in, err := in.normalize()
	if err != nil {
		return Expectation{}, fmt.Errorf("Set: %w", err)
	}
	now := s.now()
	agent := in.Agent || viaAPIKey(ctx)
	if err := validateExpiry(now, in.ExpiresAt, agent); err != nil {
		return Expectation{}, fmt.Errorf("Set: %w", err)
	}
	found, err := s.assets.ByIDs(ctx, []string{in.AssetID})
	if err != nil {
		return Expectation{}, fmt.Errorf("Set: %w", err)
	}
	if len(found) == 0 {
		return Expectation{}, fmt.Errorf("Set: %w", asset.ErrNotFound)
	}
	if agent {
		if err := s.agentMayPropose(ctx, found[0], in, now); err != nil {
			return Expectation{}, fmt.Errorf("Set: %w", err)
		}
	}
	e := Expectation{
		AssetID: in.AssetID, Source: in.Source, Rule: in.Rule, Reason: in.Reason, SetBy: in.SetBy,
		AuthorKind: AuthorPerson, Status: StatusConfirmed, SetAt: now, ExpiresAt: in.ExpiresAt,
		ConfirmedBy: in.SetBy, ConfirmedAt: now,
	}
	if agent {
		e.AuthorKind, e.Status, e.ConfirmedBy, e.ConfirmedAt = AuthorAgent, StatusProposed, "", time.Time{}
	}
	saved, replaced, err := s.repo.Put(ctx, e, now)
	if err != nil {
		return Expectation{}, fmt.Errorf("Set: %w", err)
	}
	details := map[string]any{
		"source": saved.Source, "rule": saved.Rule, "status": saved.Status, "author_kind": saved.AuthorKind,
		"reason": saved.Reason, "expires_at": saved.ExpiresAt.UTC().Format(time.RFC3339), "revision": saved.Revision,
	}
	if replaced != nil {
		details["replaced_status"], details["replaced_author_kind"] = replaced.Status, replaced.AuthorKind
		details["replaced_set_by"] = clip(replaced.SetBy, maxAuditSetBy)
	}
	s.audit.Record(ctx, AuditActionExpectedSet, AuditTargetAsset, saved.AssetID, details)
	return saved, nil
}

// agentMayPropose applies the limits on a suggestion: a pod with an owner
// workload in the inventory is marked through that workload, and the rule must
// have events on the asset in the read window, so an agent cannot fill the
// table with names nobody observed.
func (s *ExpectService) agentMayPropose(ctx context.Context, a asset.Asset, in NewExpectation, now time.Time) error {
	if a.Type == "k8s_pod" {
		if owner, ok := checks.WorkloadOwnerID(a); ok {
			found, err := s.assets.ByIDs(ctx, []string{owner})
			if err != nil {
				return err
			}
			if len(found) > 0 {
				return &PodOwnerError{Owner: owner}
			}
		}
	}
	seen, err := s.observed.RuleSeen(ctx, in.AssetID, in.Source, in.Rule, windowStart(now))
	if err != nil {
		return fmt.Errorf("check events: %w", err)
	}
	if !seen {
		return ErrRuleNotObserved
	}
	return nil
}

// Confirm records that a person vouches for the proposed mark they read: k names
// its revision, and ErrStaleRevision means the mark changed since. It does not
// extend the expiry. Confirming a mark that is already confirmed at that
// revision changes and audits nothing. ErrExpectationNotFound for a missing or lapsed mark;
// ErrNeedsPerson on an API key.
func (s *ExpectService) Confirm(ctx context.Context, k MarkKey, by string) (Expectation, error) {
	if viaAPIKey(ctx) {
		return Expectation{}, fmt.Errorf("Confirm: %w", ErrNeedsPerson)
	}
	k, err := k.normalize()
	if err != nil {
		return Expectation{}, fmt.Errorf("Confirm: %w", err)
	}
	saved, err := s.repo.Confirm(ctx, k, by, s.now())
	if err != nil {
		return Expectation{}, fmt.Errorf("Confirm: %w", err)
	}
	if saved.Revision == k.Revision {
		return saved, nil // already confirmed at the revision read: nothing changed
	}
	s.audit.Record(ctx, AuditActionExpectedConfirm, AuditTargetAsset, saved.AssetID, map[string]any{
		"source": saved.Source, "rule": saved.Rule, "set_by": clip(saved.SetBy, maxAuditSetBy), "author_kind": saved.AuthorKind,
		"reason": saved.Reason, "expires_at": saved.ExpiresAt.UTC().Format(time.RFC3339),
		"confirmed_revision": k.Revision, "revision": saved.Revision,
	})
	return saved, nil
}

// Clear removes the mark the person read, lapsed or not; k names its revision
// and ErrStaleRevision means it changed since. ErrExpectationNotFound if there
// is none; ErrNeedsPerson on an API key. The audit row describes the row removed.
func (s *ExpectService) Clear(ctx context.Context, k MarkKey) error {
	if viaAPIKey(ctx) {
		return fmt.Errorf("Clear: %w", ErrNeedsPerson)
	}
	k, err := k.normalize()
	if err != nil {
		return fmt.Errorf("Clear: %w", err)
	}
	removed, err := s.repo.Remove(ctx, k)
	if err != nil {
		return fmt.Errorf("Clear: %w", err)
	}
	s.audit.Record(ctx, AuditActionExpectedClear, AuditTargetAsset, removed.AssetID, map[string]any{
		"source": removed.Source, "rule": removed.Rule, "status": removed.Status, "author_kind": removed.AuthorKind,
		"set_by": clip(removed.SetBy, maxAuditSetBy), "reason": removed.Reason, "revision": removed.Revision,
	})
	return nil
}
