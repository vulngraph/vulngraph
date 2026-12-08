package runtimeevent

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/auth"
)

// ExpectationRepo persists expected marks. *ExpectationPGRepo implements it.
type ExpectationRepo interface {
	Put(ctx context.Context, e Expectation, now time.Time) (Expectation, error)
	ForAssets(ctx context.Context, assetIDs []string) ([]Expectation, error)
	Confirm(ctx context.Context, assetID, source, rule, by string, reviewed, now time.Time) (Expectation, error)
	Get(ctx context.Context, assetID, source, rule string) (Expectation, error)
	Delete(ctx context.Context, assetID, source, rule string) error
}

// ExpectAssets reads assets by exact id. asset.Service implements it.
type ExpectAssets interface {
	ByIDs(ctx context.Context, ids []string) ([]asset.Asset, error)
}

// ExpectService sets, confirms and clears expected marks.
type ExpectService struct {
	repo   ExpectationRepo
	assets ExpectAssets
	audit  Auditor
	now    func() time.Time
}

func NewExpectService(repo ExpectationRepo, assets ExpectAssets, audit Auditor) *ExpectService {
	return &ExpectService{repo: repo, assets: assets, audit: audit, now: time.Now}
}

// viaAPIKey reports whether the request authenticated with an API key, which an
// agent may hold.
func viaAPIKey(ctx context.Context) bool {
	_, ok := auth.APIKeyFromContext(ctx)
	return ok
}

// Set marks a rule on an asset expected. A mark from a caller that may be an
// agent (in.Agent, or any request on an API key) is stored proposed and capped
// at AgentMaxExpiry; it never replaces a person's mark that has not lapsed. A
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
	e := Expectation{
		AssetID: in.AssetID, Source: in.Source, Rule: in.Rule, Reason: in.Reason, SetBy: in.SetBy,
		AuthorKind: AuthorPerson, Status: StatusConfirmed, SetAt: now, ExpiresAt: in.ExpiresAt,
		ConfirmedBy: in.SetBy, ConfirmedAt: now,
	}
	if agent {
		e.AuthorKind, e.Status, e.ConfirmedBy, e.ConfirmedAt = AuthorAgent, StatusProposed, "", time.Time{}
	}
	saved, err := s.repo.Put(ctx, e, now)
	if err != nil {
		return Expectation{}, fmt.Errorf("Set: %w", err)
	}
	s.audit.Record(ctx, AuditActionExpectedSet, AuditTargetAsset, saved.AssetID, map[string]any{
		"source": saved.Source, "rule": saved.Rule, "status": saved.Status, "author_kind": saved.AuthorKind,
		"expires_at": saved.ExpiresAt.UTC().Format(time.RFC3339),
	})
	return saved, nil
}

// Confirm records that a person vouches for a proposed mark. It does not extend
// the expiry. Confirming a confirmed mark changes nothing. ErrExpectationNotFound
// for a missing or lapsed mark; ErrNeedsPerson on an API key.
func (s *ExpectService) Confirm(ctx context.Context, assetID, source, rule, by string, reviewed time.Time) (Expectation, error) {
	if viaAPIKey(ctx) {
		return Expectation{}, fmt.Errorf("Confirm: %w", ErrNeedsPerson)
	}
	if err := normalizeKey(source, rule); err != nil {
		return Expectation{}, fmt.Errorf("Confirm: %w", err)
	}
	now := s.now()
	saved, err := s.repo.Confirm(ctx, assetID, source, rule, by, reviewed, now)
	if errors.Is(err, ErrExpectationNotFound) {
		return s.confirmedMeanwhile(ctx, assetID, source, rule, reviewed, now)
	}
	if err != nil {
		return Expectation{}, fmt.Errorf("Confirm: %w", err)
	}
	s.audit.Record(ctx, AuditActionExpectedConfirm, AuditTargetAsset, saved.AssetID, map[string]any{
		"source": saved.Source, "rule": saved.Rule, "set_by": saved.SetBy, "author_kind": saved.AuthorKind,
	})
	return saved, nil
}

// confirmedMeanwhile settles a confirm that updated no row: the mark was
// already confirmed, or is gone or lapsed. A confirmed, unlapsed mark is
// returned unchanged and unaudited.
func (s *ExpectService) confirmedMeanwhile(ctx context.Context, assetID, source, rule string, reviewed, now time.Time) (Expectation, error) {
	cur, err := s.repo.Get(ctx, assetID, source, rule)
	if err != nil {
		return Expectation{}, fmt.Errorf("Confirm: %w", err)
	}
	if now.Before(cur.ExpiresAt) && !cur.SetAt.Equal(reviewed) {
		return Expectation{}, ErrProposalChanged
	}
	if !now.Before(cur.ExpiresAt) || cur.Status != StatusConfirmed {
		return Expectation{}, fmt.Errorf("Confirm: %w", ErrExpectationNotFound)
	}
	return cur, nil
}

// Clear removes a mark, lapsed or not. ErrExpectationNotFound if there is
// none; ErrNeedsPerson on an API key.
func (s *ExpectService) Clear(ctx context.Context, assetID, source, rule string) error {
	if viaAPIKey(ctx) {
		return fmt.Errorf("Clear: %w", ErrNeedsPerson)
	}
	if err := normalizeKey(source, rule); err != nil {
		return fmt.Errorf("Clear: %w", err)
	}
	prior, err := s.repo.Get(ctx, assetID, source, rule)
	if err != nil {
		return fmt.Errorf("Clear: %w", err)
	}
	if err := s.repo.Delete(ctx, assetID, source, rule); err != nil {
		return fmt.Errorf("Clear: %w", err)
	}
	s.audit.Record(ctx, AuditActionExpectedClear, AuditTargetAsset, assetID, map[string]any{
		"source": source, "rule": rule, "status": prior.Status, "author_kind": prior.AuthorKind,
		"reason": prior.Reason,
	})
	return nil
}
