package note

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
)

// Where a claim read from a repo's file came from.
const (
	OriginSyncGitHub = "sync:github"
	// SyncClaimTTL is how long a claim lasts after the sync last read its file. Every read
	// renews it, so a claim whose file stops being read lapses by itself.
	SyncClaimTTL = 30 * 24 * time.Hour
)

// What a sweep found of a repo's context file.
const (
	ContextPresent = "present" // a file was read
	ContextAbsent  = "absent"  // the repo was read and has no file
	ContextUnread  = "unread"  // the file could not be read: it may be there or not
)

// RepoContext is what one sweep found of one repo's context file. Claims are what
// ParseContextFile derived from the file at blob SHA; they are checked again here.
type RepoContext struct {
	Repo   string
	State  string
	SHA    string
	Claims []ContextClaim
}

// SyncResult counts what a sync did to one repo's claims.
type SyncResult struct {
	Added, Kept, Retired, Rejected int
}

// ApplyRepoContext brings a repo's claims in line with what its file says.
//
// A file that was read replaces the repo's claims: a value the file still
// declares keeps its row, and with it any acceptance; one it no longer declares,
// or declares changed, is retired, and the changed one is added as new. A repo
// that was read and has no file retires them all. A file that could not be read
// changes nothing but marks its claims unread, which withholds them until it is
// read again: unreadable is never absent. Any state this does not know is
// unreadable.
func (s *Service) ApplyRepoContext(ctx context.Context, rc RepoContext) (SyncResult, error) {
	repo := strings.ToLower(strings.TrimSpace(rc.Repo))
	if !validRepoName(repo) {
		return SyncResult{}, fmt.Errorf("ApplyRepoContext: %w", claimErr("repo must be owner/name"))
	}
	switch rc.State {
	case ContextPresent:
		return s.reconcileRepo(ctx, repo, rc)
	case ContextAbsent:
		return s.RetireRepoContext(ctx, repo)
	}
	return SyncResult{}, s.markUnread(ctx, repo)
}

// RetireRepoContext removes every claim a repo's file declared, for a repo that has
// no file or has left the inventory.
func (s *Service) RetireRepoContext(ctx context.Context, repo string) (SyncResult, error) {
	repo = strings.ToLower(strings.TrimSpace(repo))
	rows, err := s.repo.ListSynced(ctx, repo)
	if err != nil {
		return SyncResult{}, fmt.Errorf("RetireRepoContext: %w", err)
	}
	if err := s.retire(ctx, rows); err != nil {
		return SyncResult{}, fmt.Errorf("RetireRepoContext: %w", err)
	}
	return SyncResult{Retired: len(rows)}, nil
}

// SyncedRepos returns the repos that have claims read from their files.
func (s *Service) SyncedRepos(ctx context.Context) ([]string, error) {
	repos, err := s.repo.ListSyncedRepos(ctx)
	if err != nil {
		return nil, fmt.Errorf("SyncedRepos: %w", err)
	}
	return repos, nil
}

// markUnread withholds a repo's claims until its file is read again. A claim
// on the repo itself also gets an unknown check; an account claim keeps the check
// the recheck job writes from the graph.
func (s *Service) markUnread(ctx context.Context, repo string) error {
	rows, err := s.repo.ListSynced(ctx, repo)
	if err != nil {
		return fmt.Errorf("markUnread: %w", err)
	}
	if len(rows) == 0 {
		return nil
	}
	now := s.now()
	if _, err := s.repo.MarkSyncedUnread(ctx, repo, now); err != nil {
		return fmt.Errorf("markUnread: %w", err)
	}
	var ids []string
	for _, n := range rows {
		if n.SubjectKind == SubjectRepo {
			ids = append(ids, n.ID)
		}
	}
	return s.saveSourceChecks(ctx, ids, Observation{State: CheckUnknown, Reason: "the repo's context file could not be read"}, now)
}

func (s *Service) saveSourceChecks(ctx context.Context, ids []string, o Observation, now time.Time) error {
	if len(ids) == 0 {
		return nil
	}
	prev, err := s.repo.Checks(ctx, ids)
	if err != nil {
		return fmt.Errorf("checks: %w", err)
	}
	for _, id := range ids {
		var before *AnchorCheck
		if p, ok := prev[id]; ok {
			before = &p
		}
		if err := s.repo.SaveCheck(ctx, NextCheck(id, before, o, now)); err != nil {
			return fmt.Errorf("save check %s: %w", id, err)
		}
	}
	return nil
}

// syncKey identifies a claim across reads: what it declares, whatever its audience.
func syncKey(n Note) string {
	return ContentHash(n.SubjectKind, n.SubjectID, n.Relation, n.Value, nil)
}

// syncedClaim turns a derived claim into the row the sync stores, enforcing what a
// file may declare. A repo's file declares reviewers, runbook, tracker, escalation and
// rules for that repo, as answers; and that this repo deploys an account, as a lead
// until a person accepts it or the graph agrees. Anything else is refused.
func syncedClaim(repo string, c ContextClaim, sha string, now time.Time) (Note, error) {
	in, err := normalize(NewNote{Relation: c.Relation, SubjectKind: c.SubjectKind, SubjectID: c.SubjectID, Value: c.Value, Audience: c.Audience})
	if err != nil {
		return Note{}, err
	}
	n := Note{
		SubjectKind: in.SubjectKind, SubjectID: in.SubjectID, Relation: in.Relation, Value: in.Value, Audience: in.Audience,
		Author: OriginSyncGitHub + ":" + repo, AuthorKind: AuthorSync, Status: StatusConfirmed,
		ExpiresAt: now.Add(SyncClaimTTL), Origin: OriginSyncGitHub, OriginRef: repo, Anchor: sha,
	}
	n.VerifyBy = n.ExpiresAt
	switch {
	case n.SubjectKind == SubjectRepo && n.SubjectID == repo && slices.Contains(repoRelations, n.Relation):
	case n.SubjectKind == SubjectAccount && n.Relation == RelationDeploysFrom:
		// Only the repo itself can say it deploys an account, and nobody has confirmed it.
		if declared, _, ok := n.DeclaredRepo(); !ok || !SameRepo(declared, repo) {
			return Note{}, claimErr("a file may declare only its own repo as deploying an account")
		}
		n.Status = StatusProposed
	default:
		return Note{}, claimErr("a repo's file may not declare %s on a %s", n.Relation, n.SubjectKind)
	}
	n.ContentHash = ContentHash(n.SubjectKind, n.SubjectID, n.Relation, n.Value, n.Audience)
	return n, nil
}

func (s *Service) reconcileRepo(ctx context.Context, repo string, rc RepoContext) (SyncResult, error) {
	now := s.now()
	var res SyncResult
	want := map[string]Note{}
	var order []string
	for _, c := range rc.Claims {
		n, err := syncedClaim(repo, c, rc.SHA, now)
		if err != nil || len(want) >= MaxContextClaims {
			res.Rejected++
			continue
		}
		if k := syncKey(n); !hasKey(want, k) {
			want[k] = n
			order = append(order, k)
		}
	}
	have, err := s.repo.ListSynced(ctx, repo)
	if err != nil {
		return res, fmt.Errorf("ApplyRepoContext: %w", err)
	}
	var stale []Note
	kept := map[string]Note{}
	for _, h := range have {
		k := syncKey(h)
		if _, ok := want[k]; ok && !hasKey(kept, k) {
			kept[k] = h
			continue
		}
		stale = append(stale, h)
	}
	if err := s.retire(ctx, stale); err != nil {
		return res, fmt.Errorf("ApplyRepoContext: %w", err)
	}
	res.Retired = len(stale)
	var fresh []string
	for _, k := range order {
		n := want[k]
		if h, ok := kept[k]; ok {
			// A claim nobody has accepted, and every claim on the repo, follows the file's audience.
			follow := h.Status == StatusProposed || h.SubjectKind == SubjectRepo
			if err := s.repo.RenewSynced(ctx, h.ID, rc.SHA, n.ExpiresAt, follow, n.Audience, n.ContentHash); err != nil {
				return res, fmt.Errorf("ApplyRepoContext: %w", err)
			}
			res.Kept++
			if h.SubjectKind == SubjectRepo {
				fresh = append(fresh, h.ID)
			}
			continue
		}
		saved, err := s.repo.InsertSynced(ctx, n)
		if err != nil {
			return res, fmt.Errorf("ApplyRepoContext: %w", err)
		}
		s.recordAudit(ctx, AuditActionSync, saved, OriginSyncGitHub, map[string]any{"change": "added", "status": saved.Status, "author_kind": saved.AuthorKind})
		res.Added++
		if saved.SubjectKind == SubjectRepo {
			fresh = append(fresh, saved.ID)
		}
	}
	reason := "read from " + repo + " at blob " + rc.SHA
	if err := s.saveSourceChecks(ctx, fresh, Observation{State: CheckFresh, Reason: reason}, now); err != nil {
		return res, fmt.Errorf("ApplyRepoContext: %w", err)
	}
	return res, nil
}

func hasKey(m map[string]Note, k string) bool {
	_, ok := m[k]
	return ok
}

// retire deletes claims the sync no longer stands behind, one audit row each.
func (s *Service) retire(ctx context.Context, rows []Note) error {
	if len(rows) == 0 {
		return nil
	}
	ids := make([]string, len(rows))
	for i, n := range rows {
		ids[i] = n.ID
	}
	if _, err := s.repo.DeleteSynced(ctx, ids); err != nil {
		return fmt.Errorf("retire: %w", err)
	}
	for _, n := range rows {
		details := map[string]any{"change": "retired", "status": n.Status}
		maps.Copy(details, claimAuditDetails(n))
		s.recordAudit(ctx, AuditActionSync, n, OriginSyncGitHub, details)
	}
	return nil
}
