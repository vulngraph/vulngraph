package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/riverqueue/river"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/note"
	"github.com/vulngraph/vulngraph/internal/graphschema"
	"github.com/vulngraph/vulngraph/pkg/log"
)

const (
	// noteContextSyncInterval: the hourly pass keeps a repo's claims within a few
	// runs of its file, and each read renews them for note.SyncClaimTTL.
	noteContextSyncInterval = time.Hour
	// contextRepoListLimit bounds the repo listing; a synced repo beyond it is looked up on its own.
	contextRepoListLimit = 20000
	contextReadTimeout   = 30 * time.Second
)

// NoteContextSyncArgs brings the claims read from repos' .vulngraph/context.yaml
// in line with what the GitHub collector last read of each file.
type NoteContextSyncArgs struct{}

func (NoteContextSyncArgs) Kind() string { return "note_context_sync" }

// InsertOpts: a periodic singleton on the claims lane, ahead of the recheck.
func (NoteContextSyncArgs) InsertOpts() river.InsertOpts {
	return periodicSingletonOpts(queueClaims, 2)
}

// ContextClaims applies what a repo's file says. *note.Service implements it.
type ContextClaims interface {
	ApplyRepoContext(ctx context.Context, rc note.RepoContext) (note.SyncResult, error)
	RetireRepoContext(ctx context.Context, repo string) (note.SyncResult, error)
	SyncedRepos(ctx context.Context) ([]note.SyncedRepo, error)
}

// ContextRepos reads the repo assets the collector stamped. *asset.Service implements it.
type ContextRepos interface {
	ListByType(ctx context.Context, assetType string, limit int) ([]asset.Asset, error)
	GetInventory(ctx context.Context, id string) (asset.Asset, error)
}

// NoteContextSyncWorker turns each repo asset's context-file metadata into
// claims. A file that was read replaces the repo's claims; a repo read and found
// without a file, or one that no longer exists, retires them; anything the sweep
// could not read leaves them as they were and withholds them. Only an explicit
// "absent" or a missing repo ever retires a claim: an unreadable file, a stale
// repo row, a metadata key that is absent or does not decode, and a failed read
// of any kind are all "unread".
type NoteContextSyncWorker struct {
	river.WorkerDefaults[NoteContextSyncArgs]
	claims ContextClaims
	repos  ContextRepos
	now    func() time.Time
}

func NewNoteContextSyncWorker(claims ContextClaims, repos ContextRepos) *NoteContextSyncWorker {
	return &NoteContextSyncWorker{claims: claims, repos: repos, now: time.Now}
}

func (w *NoteContextSyncWorker) Timeout(_ *river.Job[NoteContextSyncArgs]) time.Duration {
	return 10 * time.Minute
}

type contextSyncCounts struct {
	read, added, kept, retired, rejected, unread, failed int
}

func (w *NoteContextSyncWorker) Work(ctx context.Context, _ *river.Job[NoteContextSyncArgs]) error {
	if w.claims == nil || w.repos == nil {
		return nil
	}
	synced, err := w.claims.SyncedRepos(ctx)
	if err != nil {
		return fmt.Errorf("note_context_sync: synced repos: %w", err)
	}
	listed, err := w.repos.ListByType(ctx, "github_repo", contextRepoListLimit)
	if err != nil {
		return fmt.Errorf("note_context_sync: list repos: %w", err)
	}
	hasClaims := map[string]bool{}
	for _, r := range synced {
		hasClaims[r.Ref] = true
	}

	var counts contextSyncCounts
	var failures error
	seen := map[string]bool{}
	for _, a := range listed {
		name := strings.ToLower(a.ID)
		seen[name] = true
		if !hasClaims[name] && a.Metadata[asset.MetaContextFile] != asset.ContextFilePresent {
			continue
		}
		failures = errors.Join(failures, w.apply(ctx, name, w.contextOf(name, a), &counts))
	}
	// A repo with claims that the listing did not hold is looked up on its own: gone
	// retires its claims, and a failed lookup changes nothing.
	for _, sr := range synced {
		name := sr.Ref
		if seen[name] {
			continue
		}
		if sr.Name == "" {
			// A repo id is looked up as GitHub spells it, which a lower-cased key is not.
			// With no spelling kept, absence proves nothing.
			failures = errors.Join(failures, w.apply(ctx, name, note.RepoContext{Repo: name, State: note.ContextUnread}, &counts))
			continue
		}
		readCtx, cancel := context.WithTimeout(ctx, contextReadTimeout)
		a, err := w.repos.GetInventory(readCtx, sr.Name)
		cancel()
		switch {
		case errors.Is(err, asset.ErrNotFound):
			res, err := w.claims.RetireRepoContext(ctx, name)
			counts.retired += res.Retired
			failures = errors.Join(failures, wrapSync(name, err))
		case err != nil:
			failures = errors.Join(failures, wrapSync(name, err))
			counts.failed++
		default:
			failures = errors.Join(failures, w.apply(ctx, name, w.contextOf(name, a), &counts))
		}
	}
	log.FromContext(ctx).Info().
		Int("read", counts.read).Int("added", counts.added).Int("kept", counts.kept).Int("retired", counts.retired).
		Int("rejected", counts.rejected).Int("unread", counts.unread).Int("failed", counts.failed).
		Msg("note context files synced")
	if failures != nil {
		return fmt.Errorf("note_context_sync: %w", failures)
	}
	return nil
}

func wrapSync(repo string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", repo, err)
}

func (w *NoteContextSyncWorker) apply(ctx context.Context, name string, rc note.RepoContext, counts *contextSyncCounts) error {
	res, err := w.claims.ApplyRepoContext(ctx, rc)
	if err != nil {
		counts.failed++
		return wrapSync(name, err)
	}
	switch rc.State {
	case note.ContextPresent:
		counts.read++
	case note.ContextUnread:
		counts.unread++
	}
	counts.added += res.Added
	counts.kept += res.Kept
	counts.retired += res.Retired
	counts.rejected += res.Rejected
	return nil
}

// contextOf reads what a repo asset says of its file. Anything short of a clear
// answer from a row seen recently is unread.
func (w *NoteContextSyncWorker) contextOf(name string, a asset.Asset) note.RepoContext {
	unread := note.RepoContext{Repo: name, State: note.ContextUnread}
	named := note.RepoContext{Repo: name, Name: a.ID, RepoID: a.Metadata[asset.MetaContextRepoID]}
	if w.now().Sub(a.LastSeen) > graphschema.EdgeFreshnessWindow {
		return unread
	}
	switch a.Metadata[asset.MetaContextFile] {
	case asset.ContextFileAbsent:
		named.State = note.ContextAbsent
		return named
	case asset.ContextFilePresent:
	default:
		return unread
	}
	var claims []note.ContextClaim
	if raw := a.Metadata[asset.MetaContextClaims]; raw != "" {
		if err := json.Unmarshal([]byte(raw), &claims); err != nil {
			return unread
		}
	}
	named.State, named.SHA, named.Claims = note.ContextPresent, a.Metadata[asset.MetaContextSHA], claims
	return named
}
