package codefix

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/vulngraph/vulngraph/internal/db/sqlcgen"
)

func (r *PGRepo) InsertTag(ctx context.Context, t Tag) (Tag, error) {
	row, err := r.q.InsertCodeFixTag(ctx, sqlcgen.InsertCodeFixTagParams{
		Token: t.Token, Branch: t.Branch, FindingID: t.FindingID, Repo: t.Repo, Path: t.Path, ProposalID: optUUID(t.ProposalID),
		Agent: t.Agent, IssuedByUserID: t.IssuedBy, IssuerAuthority: t.IssuerAuthority, Now: t.CreatedAt, ExpiresAt: t.ExpiresAt,
	})
	if err != nil {
		return Tag{}, fmt.Errorf("InsertTag: %w", err)
	}
	return toTag(row), nil
}

func (r *PGRepo) ActiveTag(ctx context.Context, findingID, repo, path, agent, proposalID string, now time.Time) (Tag, bool, error) {
	row, err := r.q.ActiveCodeFixTag(ctx, sqlcgen.ActiveCodeFixTagParams{
		FindingID: findingID, Repo: repo, Path: path, Agent: agent, ProposalID: optUUID(proposalID), Now: now,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Tag{}, false, nil
	}
	if err != nil {
		return Tag{}, false, fmt.Errorf("ActiveTag: %w", err)
	}
	return toTag(row), true, nil
}

func (r *PGRepo) CountActiveTags(ctx context.Context, findingID string, now time.Time) (int, error) {
	n, err := r.q.CountActiveCodeFixTags(ctx, sqlcgen.CountActiveCodeFixTagsParams{FindingID: findingID, Now: now})
	if err != nil {
		return 0, fmt.Errorf("CountActiveTags: %w", err)
	}
	return int(n), nil
}

func (r *PGRepo) OutstandingTags(ctx context.Context, now, refusedBefore time.Time, limit int) ([]Tag, error) {
	rows, err := r.q.ListOutstandingCodeFixTags(ctx, sqlcgen.ListOutstandingCodeFixTagsParams{Now: now, RefusedBefore: refusedBefore, Lim: int32(limit)})
	if err != nil {
		return nil, fmt.Errorf("OutstandingTags: %w", err)
	}
	out := make([]Tag, len(rows))
	for i, row := range rows {
		out[i] = toTag(row)
	}
	return out, nil
}

func (r *PGRepo) ConsumeTag(ctx context.Context, id string, now time.Time) error {
	if err := r.q.ConsumeCodeFixTag(ctx, sqlcgen.ConsumeCodeFixTagParams{ID: id, Now: now}); err != nil {
		return fmt.Errorf("ConsumeTag: %w", err)
	}
	return nil
}

func (r *PGRepo) RefuseTag(ctx context.Context, id string, now time.Time) error {
	if err := r.q.RefuseCodeFixTag(ctx, sqlcgen.RefuseCodeFixTagParams{ID: id, Now: now}); err != nil {
		return fmt.Errorf("RefuseTag: %w", err)
	}
	return nil
}

func (r *PGRepo) ScanTags(ctx context.Context, ids []string, now time.Time) error {
	if err := r.q.ScanCodeFixTags(ctx, sqlcgen.ScanCodeFixTagsParams{Ids: ids, Now: now}); err != nil {
		return fmt.Errorf("ScanTags: %w", err)
	}
	return nil
}

func (r *PGRepo) RecordFiles(ctx context.Context, id string, files []string, complete bool) error {
	if err := r.q.RecordCodeFixFiles(ctx, sqlcgen.RecordCodeFixFilesParams{ID: id, Files: nonNilStrings(files), Complete: complete}); err != nil {
		return fmt.Errorf("RecordFiles: %w", err)
	}
	return nil
}

func (r *PGRepo) RecordPrecedent(ctx context.Context, p Precedent, now time.Time) error {
	err := r.q.UpsertCodeFixPrecedent(ctx, sqlcgen.UpsertCodeFixPrecedentParams{
		FindingID: p.FindingID, CheckID: p.CheckID, Channel: p.Channel, AssetID: p.AssetID, AccountID: p.AccountID,
		Repo: p.Repo, Path: p.Path, PrUrl: p.PRURL, Files: nonNilStrings(p.Files), Action: p.Action, FixedAt: p.FixedAt, Now: now,
	})
	if err != nil {
		return fmt.Errorf("RecordPrecedent: %w", err)
	}
	return nil
}

func (r *PGRepo) Precedents(ctx context.Context, checkID string, since time.Time, limit int, scope PrecedentScope) ([]Precedent, error) {
	rows, err := r.q.ListCodeFixPrecedentsForCheck(ctx, sqlcgen.ListCodeFixPrecedentsForCheckParams{
		CheckID: checkID, Since: since, Scoped: scope.Limited, Accounts: nonNilStrings(scope.Accounts), Lim: int32(limit),
	})
	if err != nil {
		return nil, fmt.Errorf("Precedents: %w", err)
	}
	out := make([]Precedent, len(rows))
	for i, row := range rows {
		out[i] = Precedent{
			FindingID: row.FindingID, CheckID: row.CheckID, Channel: row.Channel, AssetID: row.AssetID, AccountID: row.AccountID,
			Repo: row.Repo, Path: row.Path, PRURL: row.PrUrl, Files: row.Files, Action: row.Action, FixedAt: row.FixedAt, RecordedAt: row.RecordedAt,
		}
	}
	return out, nil
}

func (r *PGRepo) PrecedentChannels(ctx context.Context, checkID string, since time.Time, scope PrecedentScope) ([]ChannelCount, error) {
	rows, err := r.q.CountCodeFixPrecedentChannels(ctx, sqlcgen.CountCodeFixPrecedentChannelsParams{
		CheckID: checkID, Since: since, Scoped: scope.Limited, Accounts: nonNilStrings(scope.Accounts),
	})
	if err != nil {
		return nil, fmt.Errorf("PrecedentChannels: %w", err)
	}
	out := make([]ChannelCount, len(rows))
	for i, row := range rows {
		out[i] = ChannelCount{Channel: row.Channel, N: int(row.N)}
	}
	return out, nil
}

func (r *PGRepo) PrecedentChannelsOf(ctx context.Context, findingIDs []string) (map[string]string, error) {
	rows, err := r.q.ListCodeFixPrecedentChannels(ctx, findingIDs)
	if err != nil {
		return nil, fmt.Errorf("PrecedentChannelsOf: %w", err)
	}
	out := make(map[string]string, len(rows))
	for _, row := range rows {
		out[row.FindingID] = row.Channel
	}
	return out, nil
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func toTag(row sqlcgen.CodeFixTag) Tag {
	return Tag{
		ID: row.ID, Token: row.Token, Branch: row.Branch, FindingID: row.FindingID, Repo: row.Repo, Path: row.Path,
		ProposalID: uuidString(row.ProposalID), Agent: row.Agent, IssuedBy: row.IssuedByUserID, IssuerAuthority: row.IssuerAuthority,
		CreatedAt: row.CreatedAt, ExpiresAt: row.ExpiresAt,
	}
}

// Credential reads whether the credential behind a principal is still live and
// what it may do. A principal of another shape is not found.
func (r *PGRepo) Credential(ctx context.Context, principal string) (CredentialState, error) {
	kind, id, ok := strings.Cut(principal, ":")
	if !ok || !optUUID(id).Valid {
		return CredentialState{}, fmt.Errorf("Credential: %w", ErrNotFound)
	}
	var (
		scope    string
		tools    []string
		accounts []string
		live     bool
		err      error
	)
	switch kind {
	case "key":
		var row sqlcgen.CodeFixKeyCredentialRow
		row, err = r.q.CodeFixKeyCredential(ctx, id)
		scope, tools, accounts, live = row.Scopes, row.AllowedTools, row.AllowedAccounts, !row.ExpiresAt.Valid || row.ExpiresAt.Time.After(time.Now())
	case "identity":
		var row sqlcgen.CodeFixIdentityCredentialRow
		row, err = r.q.CodeFixIdentityCredential(ctx, id)
		scope, tools, accounts, live = row.Scope, row.AllowedTools, row.AllowedAccounts, row.Enabled
	case "oauth":
		var row sqlcgen.CodeFixGrantCredentialRow
		row, err = r.q.CodeFixGrantCredential(ctx, id)
		scope, tools, accounts, live = row.Scope, row.AllowedTools, row.AllowedAccounts, !row.RevokedAt.Valid
	default:
		return CredentialState{}, fmt.Errorf("Credential: %w", ErrNotFound)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return CredentialState{}, fmt.Errorf("Credential: %w", ErrNotFound)
	}
	if err != nil {
		return CredentialState{}, fmt.Errorf("Credential: %w", err)
	}
	if !live {
		return CredentialState{}, fmt.Errorf("Credential: %w", ErrNotFound)
	}
	return CredentialState{Admin: scope == "admin", AllowsLink: tools == nil || slices.Contains(tools, LinkTool), AccountScoped: accounts != nil}, nil
}
