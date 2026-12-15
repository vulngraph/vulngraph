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
	Repo string
	// Name is the repo as GitHub spells it, kept so the repo can be looked up again.
	Name string
	// RepoID is the repo's GitHub node id. A name that now has another id is another
	// repo, and inherits nothing from the one before.
	RepoID string
	State  string
	SHA    string
	Claims []ContextClaim
}

// SyncedRepo is a repo that has claims read from its file.
type SyncedRepo struct {
	Ref  string // lower case, the key
	Name string // as GitHub spells it
	ID   string // GitHub node id
}

// Tombstone is a claim a person deleted that the repo's file still declares: the
// value (SyncKey), and the blob the file was at when they said no.
type Tombstone struct {
	OriginRef   string
	OriginRefID string
	SyncKey     string
	Anchor      string
}

// SyncResult counts what a sync did to one repo's claims.
type SyncResult struct {
	Added, Kept, Retired, Rejected int
	// Suppressed counts values a person deleted that the file still declares at the same blob.
	Suppressed int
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
	ignored, err := s.repo.ListIgnored(ctx)
	if err != nil {
		return SyncResult{}, fmt.Errorf("ApplyRepoContext: ignored repos: %w", err)
	}
	if slices.Contains(ignored, repo) {
		return s.RetireRepoContext(ctx, repo)
	}
	switch {
	case rc.State == ContextPresent && rc.RepoID != "":
		return s.reconcileRepo(ctx, repo, rc)
	case rc.State == ContextAbsent:
		if err := s.repo.DeleteTombstones(ctx, repo, nil); err != nil {
			return SyncResult{}, fmt.Errorf("ApplyRepoContext: %w", err)
		}
		return s.RetireRepoContext(ctx, repo)
	}
	// Anything else, a file read for a repo that cannot be identified included, is unread.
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

// SetRepoIgnored makes the sync stop reading a repo's context file, retiring the
// claims it declared, or read it again. An admin's choice, kept until they undo it.
func (s *Service) SetRepoIgnored(ctx context.Context, repo, by string, ignored bool) error {
	repo = strings.ToLower(strings.TrimSpace(repo))
	if !validRepoName(repo) {
		return fmt.Errorf("SetRepoIgnored: %w", claimErr("repo must be owner/name"))
	}
	if err := s.repo.SetIgnored(ctx, repo, by, ignored); err != nil {
		return fmt.Errorf("SetRepoIgnored: %w", err)
	}
	if ignored {
		if _, err := s.RetireRepoContext(ctx, repo); err != nil {
			return fmt.Errorf("SetRepoIgnored: %w", err)
		}
	}
	return nil
}

// IgnoredRepos returns the repos whose context file the sync does not read.
func (s *Service) IgnoredRepos(ctx context.Context) ([]string, error) {
	repos, err := s.repo.ListIgnored(ctx)
	if err != nil {
		return nil, fmt.Errorf("IgnoredRepos: %w", err)
	}
	return repos, nil
}

// ContextRepo is a repo whose context file the sync reads or was told not to.
type ContextRepo struct {
	Repo    string
	Ignored bool
}

// ContextRepos lists the repos that have claims read from their files and the
// repos an admin told the sync to ignore, by name.
func (s *Service) ContextRepos(ctx context.Context) ([]ContextRepo, error) {
	synced, err := s.repo.ListSyncedRepos(ctx)
	if err != nil {
		return nil, fmt.Errorf("ContextRepos: %w", err)
	}
	ignored, err := s.repo.ListIgnored(ctx)
	if err != nil {
		return nil, fmt.Errorf("ContextRepos: %w", err)
	}
	byRepo := map[string]bool{}
	for _, r := range synced {
		byRepo[r.Ref] = false
	}
	for _, r := range ignored {
		byRepo[r] = true
	}
	out := make([]ContextRepo, 0, len(byRepo))
	for repo, ign := range byRepo {
		out = append(out, ContextRepo{Repo: repo, Ignored: ign})
	}
	slices.SortFunc(out, func(a, b ContextRepo) int { return strings.Compare(a.Repo, b.Repo) })
	return out, nil
}

// SyncedRepos returns the repos that have claims read from their files.
func (s *Service) SyncedRepos(ctx context.Context) ([]SyncedRepo, error) {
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
func syncedClaim(repo string, rc RepoContext, c ContextClaim, now time.Time) (Note, error) {
	in, err := normalize(NewNote{Relation: c.Relation, SubjectKind: c.SubjectKind, SubjectID: c.SubjectID, Value: c.Value, Audience: c.Audience})
	if err != nil {
		return Note{}, err
	}
	n := Note{
		SubjectKind: in.SubjectKind, SubjectID: in.SubjectID, Relation: in.Relation, Value: in.Value, Audience: in.Audience,
		Author: OriginSyncGitHub + ":" + repo, AuthorKind: AuthorSync, Status: StatusConfirmed,
		ExpiresAt: now.Add(SyncClaimTTL), Origin: OriginSyncGitHub, OriginRef: repo, OriginRefID: rc.RepoID, OriginName: rc.Name, Anchor: rc.SHA,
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
		n, err := syncedClaim(repo, rc, c, now)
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
	tombstones, err := s.liveTombstones(ctx, repo, rc.RepoID, want)
	if err != nil {
		return res, fmt.Errorf("ApplyRepoContext: %w", err)
	}
	var stale []Note
	reproposed := false // some claim here was read from another repo that had this name
	kept := map[string]Note{}
	for _, h := range have {
		k := syncKey(h)
		// A claim read from another repo that had this name keeps nothing: not its row, not its acceptance.
		if _, ok := want[k]; ok && !hasKey(kept, k) && h.OriginRefID == rc.RepoID {
			kept[k] = h
			continue
		}
		stale = append(stale, h)
		reproposed = reproposed || h.OriginRefID != rc.RepoID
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
		if reproposed {
			n.Status = StatusProposed // another repo's acceptance is no one's here: a person decides again
		}
		if t, ok := tombstones[k]; ok {
			if t.Anchor == rc.SHA {
				res.Suppressed++
				continue
			}
			// A person said no to this value at another blob: it may come back, as a lead.
			n.Status = StatusProposed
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

// liveTombstones returns the tombstones that still apply to a repo's file: those for
// this repo (not another that had its name) and for a value the file still declares.
// The rest are removed, so a value that leaves the file and comes back is new again.
func (s *Service) liveTombstones(ctx context.Context, repo, repoID string, want map[string]Note) (map[string]Tombstone, error) {
	all, err := s.repo.ListTombstones(ctx, repo)
	if err != nil {
		return nil, fmt.Errorf("tombstones: %w", err)
	}
	live := map[string]Tombstone{}
	var drop []string
	for _, t := range all {
		if _, declared := want[t.SyncKey]; declared && t.OriginRefID == repoID {
			live[t.SyncKey] = t
		} else {
			drop = append(drop, t.SyncKey)
		}
	}
	if len(drop) > 0 {
		if err := s.repo.DeleteTombstones(ctx, repo, drop); err != nil {
			return nil, fmt.Errorf("tombstones: %w", err)
		}
	}
	return live, nil
}

func hasKey[V any](m map[string]V, k string) bool {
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
