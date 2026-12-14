package jobs

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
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
// against what the graph shows now.
type NoteClaimRecheckArgs struct{}

func (NoteClaimRecheckArgs) Kind() string { return "note_claim_recheck" }

// InsertOpts: a periodic singleton on its own lane. MaxAttempts 2: the next
// hourly tick is the real retry.
func (NoteClaimRecheckArgs) InsertOpts() river.InsertOpts {
	return periodicSingletonOpts(queueClaims, 2)
}

// ClaimStore pages through the claims to recheck and stores their checks.
// *note.Service implements it.
type ClaimStore interface {
	ClaimsToRecheck(ctx context.Context, after string, limit int) ([]note.Note, error)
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
// relation with the asset's fix_location. It never writes `fresh` for
// evidence it could not read.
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
	checked, fresh, changed, missing, unknown, writeFailed int
}

func (w *NoteClaimRecheckWorker) Work(ctx context.Context, _ *river.Job[NoteClaimRecheckArgs]) error {
	if w.claims == nil || w.assets == nil {
		return nil
	}
	limit := w.max
	if limit <= 0 {
		limit = defaultClaimRecheckMax
	}
	now := w.now

	var counts recheckCounts
	var writeErr error
	observed := map[string]note.Observation{} // by asset id: claims on one asset share a read
	after := "00000000-0000-0000-0000-000000000000"
	for counts.checked < limit {
		page, err := w.claims.ClaimsToRecheck(ctx, after, min(claimRecheckPageSize, limit-counts.checked))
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
		for _, c := range page {
			o, ok := observed[c.SubjectID]
			if !ok {
				o = w.observe(ctx, c.SubjectID, now())
				observed[c.SubjectID] = o
			}
			var before *note.AnchorCheck
			if p, ok := prev[c.ID]; ok {
				before = &p
			}
			next := note.NextCheck(c.ID, before, o, now())
			if err := w.claims.SaveCheck(ctx, next); err != nil {
				counts.writeFailed++
				writeErr = errors.Join(writeErr, fmt.Errorf("save check %s: %w", c.ID, err))
				continue
			}
			counts.add(next.State)
		}
		counts.checked += len(page)
		after = page[len(page)-1].ID
		if len(page) < claimRecheckPageSize {
			break
		}
	}
	log.FromContext(ctx).Info().
		Int("checked", counts.checked).Int("fresh", counts.fresh).Int("changed", counts.changed).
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
	case note.CheckChanged:
		c.changed++
	case note.CheckMissing:
		c.missing++
	default:
		c.unknown++
	}
}

// observe reads one asset. Anything short of a successful, recent read of its
// fix location is missing (the asset is gone) or unknown (it could not be
// read, or was not seen in recent syncs, which does not mean it was deleted).
func (w *NoteClaimRecheckWorker) observe(ctx context.Context, assetID string, now time.Time) note.Observation {
	ctx, cancel := context.WithTimeout(ctx, claimReadTimeout)
	defer cancel()

	a, err := w.assets.GetInventory(ctx, assetID)
	switch {
	case errors.Is(err, asset.ErrNotFound):
		return note.Observation{State: note.CheckMissing, Reason: "the asset is not in inventory"}
	case err != nil:
		log.FromContext(ctx).Warn().Err(err).Str("asset_id", assetID).Msg("note_claim_recheck: asset read failed")
		return note.Observation{State: note.CheckUnknown, Reason: "the asset could not be read"}
	case now.Sub(a.LastSeen) > graphschema.EdgeFreshnessWindow:
		return note.Observation{State: note.CheckUnknown, Reason: "not seen in recent syncs"}
	}
	fl, err := w.assets.FixLocation(ctx, a, w.tagKeys)
	if err != nil || !fl.Known {
		log.FromContext(ctx).Warn().Err(err).Str("asset_id", assetID).Msg("note_claim_recheck: fix location unavailable")
		return note.Observation{State: note.CheckUnknown, Reason: "the fix location could not be read"}
	}
	return note.Observation{Fingerprint: fixFingerprint(fl)}
}

// fixFingerprint hashes what a declared repo or team is compared against: each
// repo candidate's repo, path, CODEOWNERS state and team, and the routed
// owner's team. It leaves out fields that vary without the answer changing.
func fixFingerprint(fl asset.FixLocation) string {
	type repo struct {
		Repo       string `json:"repo"`
		Path       string `json:"path"`
		Codeowners string `json:"codeowners"`
		Team       string `json:"team"`
	}
	in := struct {
		Repos  []repo `json:"repos"`
		Winner string `json:"winner"`
	}{Repos: []repo{}}
	for _, r := range fl.Repos {
		in.Repos = append(in.Repos, repo{Repo: r.Repo, Path: r.Path, Codeowners: r.Codeowners, Team: r.Team})
	}
	sort.Slice(in.Repos, func(i, j int) bool {
		a, b := in.Repos[i], in.Repos[j]
		if a.Repo != b.Repo {
			return a.Repo < b.Repo
		}
		return a.Path < b.Path
	})
	if fl.Winner != nil {
		in.Winner = fl.Winner.Team
	}
	b, _ := json.Marshal(in)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
