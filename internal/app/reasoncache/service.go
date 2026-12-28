package reasoncache

import "context"

// Repo persists reasoning-cache entries. PGRepo implements it.
type Repo interface {
	Get(ctx context.Context, findingID string) (Entry, error)
	// ListPending returns one window of the cached decisions awaiting a
	// human governor (PendingQuery), ranked by action class (containment
	// first, observe last), then by queue priority (an unknown one first),
	// then oldest first. The action class is filtered server side, ahead of
	// the cap.
	ListPending(ctx context.Context, q PendingQuery) ([]Entry, error)
	// ListUnprioritized returns at most limit pending decisions' finding ids
	// whose queue priority was never recorded.
	ListUnprioritized(ctx context.Context, limit int) ([]string, error)
	// SetQueuePriorities records the queue priority of the given findings'
	// decisions where none is recorded yet.
	SetQueuePriorities(ctx context.Context, priorities map[string]int) error
	// CountPending counts the decisions awaiting a governor per action class.
	CountPending(ctx context.Context) (map[string]int, error)
	// PendingFor returns the pending decisions of the given findings, with no
	// cap: the ones with none are left out.
	PendingFor(ctx context.Context, findingIDs []string) ([]Entry, error)
	Upsert(ctx context.Context, e Entry) error
	// ListStale returns the findings whose plan was decided under another
	// logic version than the current one, those awaiting a governor first,
	// then oldest decision first, at most limit of them.
	ListStale(ctx context.Context, limit int) ([]StalePlan, error)
	// DeleteForFindings removes cache entries for the given finding IDs,
	// forcing a cache miss (and a fresh Decide) the next time each is
	// enqueued. Targeted counterpart to PurgeAll; mirrors
	// enrichcache.Repo.DeleteForFindings.
	DeleteForFindings(ctx context.Context, findingIDs []string) error
	// PurgeAll deletes every reasoning-cache entry. See LogicVersion's doc
	// comment and Service.InvalidateAll for why this exists and when to call
	// it — the reconciliation lever for a LogicVersion bump.
	PurgeAll(ctx context.Context) (int64, error)
}

// Service is the read/write seam respond depends on.
type Service struct {
	repo Repo
}

func NewService(repo Repo) *Service { return &Service{repo: repo} }

// Get returns the cached entry for a finding, or ErrNotFound.
func (s *Service) Get(ctx context.Context, findingID string) (Entry, error) {
	return s.repo.Get(ctx, findingID)
}

// ListStale returns the findings whose cached plan is stale (Entry.Stale),
// those awaiting a governor first, then oldest decision first, at most limit
// of them.
func (s *Service) ListStale(ctx context.Context, limit int) ([]StalePlan, error) {
	return s.repo.ListStale(ctx, limit)
}

// Put upserts the entry (keyed by finding ID).
func (s *Service) Put(ctx context.Context, e Entry) error {
	return s.repo.Upsert(ctx, e)
}

// ListPending returns one window of the cached decisions awaiting a human
// governor (Repo.ListPending).
func (s *Service) ListPending(ctx context.Context, q PendingQuery) ([]Entry, error) {
	return s.repo.ListPending(ctx, q)
}

// ListUnprioritized returns pending decisions' finding ids whose queue
// priority was never recorded (Repo.ListUnprioritized).
func (s *Service) ListUnprioritized(ctx context.Context, limit int) ([]string, error) {
	return s.repo.ListUnprioritized(ctx, limit)
}

// SetQueuePriorities records the queue priority of decisions written before
// it was recorded; a known one is left as it is.
func (s *Service) SetQueuePriorities(ctx context.Context, priorities map[string]int) error {
	return s.repo.SetQueuePriorities(ctx, priorities)
}

// CountPending counts the decisions awaiting a human governor, per action
// class.
func (s *Service) CountPending(ctx context.Context) (map[string]int, error) {
	return s.repo.CountPending(ctx)
}

// PendingFor returns the pending decisions of the given findings.
func (s *Service) PendingFor(ctx context.Context, findingIDs []string) ([]Entry, error) {
	return s.repo.PendingFor(ctx, findingIDs)
}

// DeleteForFindings removes cached entries for specific findings, forcing a
// fresh Decide (and LLM reasoning pass) the next time each is enqueued.
// Mirrors enrichcache.Service.DeleteForFindings (e.g. for a post-correlate
// invalidation caller outside this package to reuse the same lever).
func (s *Service) DeleteForFindings(ctx context.Context, findingIDs []string) error {
	return s.repo.DeleteForFindings(ctx, findingIDs)
}

// InvalidateAll purges every cached reasoning entry, unconditionally. It is
// the reconciliation path for a LogicVersion bump (see that constant's doc
// comment): unlike enrichcache, reasoncache cannot tell a stale-by-version row
// apart from a fresh one by inspecting its stored Fingerprint — it is an
// opaque hash, not a plaintext-versioned value — so there is no selective
// "delete only the stale ones" query to write. A blanket purge is the bounded,
// honest alternative: it is a single DELETE (no unbounded growth, no partial
// state), and every row it removes is safely recomputed from scratch on the
// finding's next Decide.
//
// This is deliberately NOT wired to run automatically on a LogicVersion
// bump — nothing in this package observes deploys or drives a corpus sweep.
// Call it from an operator action, or from a job (owned outside this
// package, in internal/jobs, the same layer that owns
// jobs.TriggerFullPassIfVersionChanged for enrichcache) that lists open
// findings and re-enqueues Decide for each after calling this once.
func (s *Service) InvalidateAll(ctx context.Context) (int64, error) {
	return s.repo.PurgeAll(ctx)
}
