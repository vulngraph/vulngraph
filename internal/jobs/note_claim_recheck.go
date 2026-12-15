package jobs

import (
	"context"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/riverqueue/river"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/note"
	"github.com/vulngraph/vulngraph/internal/graphschema"
	"github.com/vulngraph/vulngraph/pkg/log"
)

const (
	// queueClaims is the lane for the claim recheck: up to a few thousand
	// Postgres and ClickHouse reads, which must not occupy the feeds lane.
	queueClaims = "claims"
	// claimsWorkers: one recheck at a time; a second would only repeat the first's reads.
	claimsWorkers = 1

	// noteClaimRecheckInterval matches note.CheckFreshWithin: a claim whose
	// check is a few runs old reads "verify first", never "answer".
	noteClaimRecheckInterval = time.Hour
	// defaultClaimRecheckMax bounds the claims one run rechecks; a larger
	// backlog is continued from the start on the next run, and an unchecked
	// claim reads "verify first" meanwhile.
	defaultClaimRecheckMax = 5000
	claimRecheckPageSize   = 500
	claimReadTimeout       = 30 * time.Second
)

// NoteClaimRecheckArgs rechecks the declared repo and team claims on assets
// against what the graph shows now: fresh only where the evidence names the
// declared value.
type NoteClaimRecheckArgs struct{}

func (NoteClaimRecheckArgs) Kind() string { return "note_claim_recheck" }

// InsertOpts: a periodic singleton on its own lane. MaxAttempts 2: the next
// hourly tick is the real retry.
func (NoteClaimRecheckArgs) InsertOpts() river.InsertOpts {
	return periodicSingletonOpts(queueClaims, 2)
}

// ClaimStore lists the claims to recheck and stores their checks. *note.Service
// implements it.
type ClaimStore interface {
	ClaimsToRecheck(ctx context.Context, runStarted time.Time, limit int) ([]note.Note, error)
	Checks(ctx context.Context, ids []string) (map[string]note.AnchorCheck, error)
	SaveCheck(ctx context.Context, c note.AnchorCheck) error
}

// ClaimAssets reads an asset and where its team would fix it. *asset.Service
// implements it.
type ClaimAssets interface {
	GetInventory(ctx context.Context, id string) (asset.Asset, error)
	FixLocation(ctx context.Context, a asset.Asset, tagKeys []string) (asset.FixLocation, error)
}

// NoteClaimRecheckWorker compares each unexpired asset claim of a checked
// relation with the asset's fix_location. A claim is fresh only when the
// evidence names the declared value: it never writes fresh for evidence it could
// not read, or that names nothing to compare.
type NoteClaimRecheckWorker struct {
	river.WorkerDefaults[NoteClaimRecheckArgs]
	claims  ClaimStore
	assets  ClaimAssets
	tagKeys []string
	max     int // 0 = defaultClaimRecheckMax
	now     func() time.Time
}

// NewNoteClaimRecheckWorker builds the worker. max 0 means defaultClaimRecheckMax.
func NewNoteClaimRecheckWorker(claims ClaimStore, assets ClaimAssets, tagKeys []string, max int) *NoteClaimRecheckWorker {
	return &NoteClaimRecheckWorker{claims: claims, assets: assets, tagKeys: tagKeys, max: max, now: time.Now}
}

func (w *NoteClaimRecheckWorker) Timeout(_ *river.Job[NoteClaimRecheckArgs]) time.Duration {
	return 20 * time.Minute
}

type recheckCounts struct {
	checked, fresh, contradicted, missing, unknown, writeFailed int
}

// Work rechecks up to the configured number of claims, the never-checked and
// then the least recently checked first, so a backlog larger than one run is
// worked off across runs instead of starving its tail.
func (w *NoteClaimRecheckWorker) Work(ctx context.Context, _ *river.Job[NoteClaimRecheckArgs]) error {
	if w.claims == nil || w.assets == nil {
		return nil
	}
	limit := w.max
	if limit <= 0 {
		limit = defaultClaimRecheckMax
	}
	started := w.now()

	var counts recheckCounts
	var writeErr error
	evidence := map[string]assetEvidence{} // by asset id: claims on one asset share a read
	for counts.checked < limit {
		page, err := w.claims.ClaimsToRecheck(ctx, started, min(claimRecheckPageSize, limit-counts.checked))
		if err != nil {
			return fmt.Errorf("note_claim_recheck: list claims: %w", err)
		}
		if len(page) == 0 {
			break
		}
		ids := make([]string, len(page))
		for i, c := range page {
			ids[i] = c.ID
		}
		prev, err := w.claims.Checks(ctx, ids)
		if err != nil {
			return fmt.Errorf("note_claim_recheck: read checks: %w", err)
		}
		pageFailed := false
		for _, c := range page {
			ev, ok := evidence[c.SubjectID]
			if !ok {
				ev = w.read(ctx, c.SubjectID, w.now())
				evidence[c.SubjectID] = ev
			}
			var before *note.AnchorCheck
			if p, ok := prev[c.ID]; ok {
				before = &p
			}
			next := note.NextCheck(c.ID, before, ev.judge(c), w.now())
			if err := w.claims.SaveCheck(ctx, next); err != nil {
				pageFailed = true
				counts.writeFailed++
				writeErr = errors.Join(writeErr, fmt.Errorf("save check %s: %w", c.ID, err))
				continue
			}
			counts.add(next.State)
		}
		counts.checked += len(page)
		// A claim whose check could not be saved would head the next page again.
		if pageFailed || len(page) < claimRecheckPageSize {
			break
		}
	}
	log.FromContext(ctx).Info().
		Int("checked", counts.checked).Int("fresh", counts.fresh).Int("contradicted", counts.contradicted).
		Int("missing", counts.missing).Int("unknown", counts.unknown).Int("write_failed", counts.writeFailed).
		Msg("note claims rechecked")
	if writeErr != nil {
		return fmt.Errorf("note_claim_recheck: %w", writeErr)
	}
	return nil
}

func (c *recheckCounts) add(state string) {
	switch state {
	case note.CheckFresh:
		c.fresh++
	case note.CheckContradicted:
		c.contradicted++
	case note.CheckMissing:
		c.missing++
	default:
		c.unknown++
	}
}

// noEvidence is the reason when the graph names nothing to compare a claim with.
const noEvidence = "no observed evidence to compare"

// assetEvidence is what one read of an asset yielded: its fix location, or the
// observation that explains why there is none.
type assetEvidence struct {
	fix asset.FixLocation
	obs *note.Observation // set when the fix location could not be used
}

// read reads one asset. Anything short of a successful, recent read of its fix
// location is missing (the asset is gone) or unknown (it could not be read, or
// was not seen in recent syncs, which does not mean it was deleted).
func (w *NoteClaimRecheckWorker) read(ctx context.Context, assetID string, now time.Time) assetEvidence {
	ctx, cancel := context.WithTimeout(ctx, claimReadTimeout)
	defer cancel()

	unusable := func(state, reason string) assetEvidence {
		return assetEvidence{obs: &note.Observation{State: state, Reason: reason}}
	}
	a, err := w.assets.GetInventory(ctx, assetID)
	switch {
	case errors.Is(err, asset.ErrNotFound):
		return unusable(note.CheckMissing, "the asset is not in inventory")
	case err != nil:
		log.FromContext(ctx).Warn().Err(err).Str("asset_id", assetID).Msg("note_claim_recheck: asset read failed")
		return unusable(note.CheckUnknown, "the asset could not be read")
	case now.Sub(a.LastSeen) > graphschema.EdgeFreshnessWindow:
		return unusable(note.CheckUnknown, "not seen in recent syncs")
	}
	fl, err := w.assets.FixLocation(ctx, a, w.tagKeys)
	if err != nil || !fl.Known {
		log.FromContext(ctx).Warn().Err(err).Str("asset_id", assetID).Msg("note_claim_recheck: fix location unavailable")
		return unusable(note.CheckUnknown, "the fix location could not be read")
	}
	return assetEvidence{fix: fl}
}

// judge compares one claim with the evidence.
func (e assetEvidence) judge(c note.Note) note.Observation {
	if e.obs != nil {
		return *e.obs
	}
	switch c.Relation {
	case note.RelationDeploysFrom, note.RelationModuleSource:
		return compareRepo(c, e.fix)
	case note.RelationAccountableTeam:
		return compareTeam(c, e.fix)
	case note.RelationReviewers:
		return compareReviewers(c, e.fix)
	}
	return note.Observation{State: note.CheckUnknown, Reason: "this relation is not checked"}
}

func fresh(reason string) note.Observation {
	return note.Observation{State: note.CheckFresh, Reason: reason}
}
func unknown(reason string) note.Observation {
	return note.Observation{State: note.CheckUnknown, Reason: reason}
}
func contradicted(format string, args ...any) note.Observation {
	return note.Observation{State: note.CheckContradicted, Reason: fmt.Sprintf(format, args...)}
}

// compareRepo checks a declared repo (and path, when declared) against the
// repos that claim to declare the asset.
func compareRepo(c note.Note, fl asset.FixLocation) note.Observation {
	repo, declaredPath, _ := c.DeclaredRepo()
	if len(fl.Repos) == 0 {
		return unknown(noEvidence)
	}
	var pathUnobserved, otherPath bool
	var seen []string
	for _, r := range fl.Repos {
		seen = append(seen, r.Repo)
		if !sameRepo(r.Repo, repo) {
			continue
		}
		switch {
		case declaredPath == "":
			return fresh("the evidence names the declared repo")
		case r.Path == "":
			pathUnobserved = true
		case pathWithin(r.Path, declaredPath):
			return fresh("the evidence names the declared repo and path")
		default:
			otherPath = true
		}
	}
	switch {
	case pathUnobserved:
		return unknown("the declared repo is observed but not its path")
	case fl.Truncated:
		// The candidates left out of the list may be the declared repo at the declared path.
		return unknown("more repos claim the asset than were listed, and none listed agrees with the claim")
	case otherPath:
		return contradicted("the evidence names the declared repo at a different path")
	}
	return contradicted("the evidence names %s, not the declared repo", strings.Join(seen, ", "))
}

// sameRepo compares repo names case-insensitively, ignoring a host prefix or .git suffix.
func sameRepo(observed, declared string) bool {
	observed = strings.TrimSuffix(strings.TrimPrefix(strings.ToLower(observed), "github.com/"), ".git")
	return observed == strings.ToLower(declared)
}

// pathWithin reports whether an observed declaring file is the declared path or under it.
func pathWithin(observed, declared string) bool {
	observed, declared = path.Clean(observed), path.Clean(declared)
	return observed == declared || strings.HasPrefix(observed, declared+"/")
}

// compareTeam checks a declared accountable team against the routed owner and
// the CODEOWNERS team on the strongest repo candidates.
func compareTeam(c note.Note, fl asset.FixLocation) note.Observation {
	observed := map[string]bool{}
	if fl.Winner != nil && fl.Winner.Team != "" {
		observed[asset.NormalizeOwner(fl.Winner.Team)] = true
	}
	for _, r := range fl.Repos {
		if r.Confidence == fl.Repos[0].Confidence && r.Team != "" {
			observed[asset.NormalizeOwner(r.Team)] = true
		}
	}
	return compareTeams(c, observed, fl.Truncated)
}

// compareReviewers checks the declared reviewer teams against every CODEOWNERS
// team the repo candidates name; one in common agrees.
func compareReviewers(c note.Note, fl asset.FixLocation) note.Observation {
	observed := map[string]bool{}
	for _, r := range fl.Repos {
		if r.Team != "" {
			observed[asset.NormalizeOwner(r.Team)] = true
		}
	}
	return compareTeams(c, observed, fl.Truncated)
}

func compareTeams(c note.Note, observed map[string]bool, truncated bool) note.Observation {
	if len(observed) == 0 {
		return unknown(noEvidence)
	}
	for _, t := range c.DeclaredTeams() {
		if observed[asset.NormalizeOwner(t)] {
			return fresh("the evidence names the declared team")
		}
	}
	if truncated {
		return unknown("more repos claim the asset than were listed, and none listed names the declared team")
	}
	names := make([]string, 0, len(observed))
	for t := range observed {
		names = append(names, t)
	}
	slices.Sort(names)
	return contradicted("the evidence names %s, not the declared team", strings.Join(names, ", "))
}
