package note

import (
	"context"
	"fmt"
	"slices"
	"sync/atomic"
	"time"

	"github.com/vulngraph/vulngraph/pkg/log"
)

// Limits on knowledge gaps: places where an agent asked where to fix an asset
// and nothing declared or observed answered.
const (
	// GapWindow is how far back the gap listing reads.
	GapWindow = 7 * 24 * time.Hour
	// MinGapCredentials is how many distinct credentials must have hit a gap for it
	// to be listed: one agent looping over one asset is not a gap in the estate.
	MinGapCredentials = 2
	// MaxGapCredentials bounds the credential ids kept for one subject and day.
	MaxGapCredentials = 8
	// MaxGapRows bounds a listing.
	MaxGapRows = 50
	// gapRetention is how long a day's counts are kept.
	gapRetention = 14 * 24 * time.Hour
	// gapBuffer is how many lookups wait to be written; one more is dropped.
	gapBuffer       = 512
	gapWriteTimeout = 5 * time.Second
)

// Gap is one lookup that found no declared and no observed fix location.
type Gap struct {
	SubjectKind string
	SubjectID   string
	Account     string
	Credential  string
}

// GapRow is a subject's lookups over the window, and by how many distinct
// credentials (bounded per day, so a count past the bound reads as the bound).
type GapRow struct {
	SubjectKind        string
	SubjectID          string
	Account            string
	Lookups            int
	Credentials        int
	CredentialsAtLeast bool
}

// GapStore persists gap counts. *PGRepo implements it.
type GapStore interface {
	// RecordGap counts one lookup on the day (UTC) of at, keeping at most
	// MaxGapCredentials distinct credentials for the subject and day.
	RecordGap(ctx context.Context, at time.Time, g Gap) error
	// TopGaps returns the subjects looked up since `since` by at least
	// minCredentials distinct credentials, most looked up first.
	TopGaps(ctx context.Context, since time.Time, minCredentials, limit int) ([]GapRow, error)
	// DeleteGapsBefore removes the days before `before`.
	DeleteGapsBefore(ctx context.Context, before time.Time) (int64, error)
}

// GapSink takes a gap from a request without making it wait. *GapRecorder
// implements it.
type GapSink interface {
	Record(g Gap) bool
}

// GapRecorder writes gaps behind a bounded buffer: Record never blocks and
// never fails a request, and a gap that finds the buffer full is dropped, since
// a count of lookups is worth less than the request it rides on.
type GapRecorder struct {
	store   GapStore
	events  chan Gap
	dropped atomic.Int64
	now     func() time.Time
}

// NewGapRecorder builds a recorder over store. Run must be started for it to write.
func NewGapRecorder(store GapStore) *GapRecorder {
	return &GapRecorder{store: store, events: make(chan Gap, gapBuffer), now: time.Now}
}

// Record queues the gap and reports whether it was queued; false means dropped.
func (r *GapRecorder) Record(g Gap) bool {
	select {
	case r.events <- g:
		return true
	default:
		r.dropped.Add(1)
		return false
	}
}

// Dropped is how many gaps found the buffer full.
func (r *GapRecorder) Dropped() int64 { return r.dropped.Load() }

// Run writes queued gaps until ctx ends. A failed or panicking write is logged
// and the next gap is written.
func (r *GapRecorder) Run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case g := <-r.events:
			r.write(ctx, g)
		}
	}
}

func (r *GapRecorder) write(ctx context.Context, g Gap) {
	defer func() {
		if p := recover(); p != nil {
			log.FromContext(ctx).Error().Interface("panic", p).Str("subject_id", g.SubjectID).Msg("note: gap write panicked; gap dropped")
		}
	}()
	wctx, cancel := context.WithTimeout(ctx, gapWriteTimeout)
	defer cancel()
	if err := r.store.RecordGap(wctx, r.now(), g); err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("subject_id", g.SubjectID).Msg("note: gap write failed; gap dropped")
	}
}

// GapView is a gap with the declaration its account's own IaC supports, if any.
type GapView struct {
	GapRow
	// Suggestion is the deploys_from claim the account's IaC supports; nil when
	// there is none, or when SuggestionsKnown is false on the listing.
	Suggestion *Suggestion
}

// GapListing is the gaps over the window.
type GapListing struct {
	Gaps      []GapView
	Truncated bool
	// SuggestionsKnown is false when the suggestions could not be read: a gap
	// without one then says nothing about whether one exists.
	SuggestionsKnown bool
}

// WithGaps sets where gap counts are listed from and purged.
func (s *Service) WithGaps(g GapStore) *Service {
	s.gapStore = g
	return s
}

// Gaps lists the subjects agents most often asked a fix location for and found
// nothing, over the last GapWindow, that at least MinGapCredentials distinct
// credentials asked about. Each gap carries the deploys_from suggestion for its
// account when one exists. A failed read is an error, never an empty list.
func (s *Service) Gaps(ctx context.Context) (GapListing, error) {
	if s.gapStore == nil {
		return GapListing{}, fmt.Errorf("Gaps: %w", ErrGapsUnavailable)
	}
	rows, err := s.gapStore.TopGaps(ctx, s.now().Add(-GapWindow), MinGapCredentials, MaxGapRows+1)
	if err != nil {
		return GapListing{}, fmt.Errorf("Gaps: %w", err)
	}
	truncated := len(rows) > MaxGapRows
	if truncated {
		rows = rows[:MaxGapRows]
	}
	out := GapListing{Gaps: make([]GapView, len(rows)), SuggestionsKnown: true, Truncated: truncated}
	var accounts []string
	for i, r := range rows {
		out.Gaps[i] = GapView{GapRow: r}
		if r.Account != "" && !slices.Contains(accounts, r.Account) {
			accounts = append(accounts, r.Account)
		}
	}
	if len(accounts) == 0 {
		return out, nil
	}
	items, unread, err := s.suggestionsFor(ctx, accounts)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("note: gap suggestions unavailable")
		out.SuggestionsKnown = false
		return out, nil
	}
	out.SuggestionsKnown = len(unread) == 0
	for i, g := range out.Gaps {
		for j, it := range items {
			if it.Account == g.Account && it.Relation == RelationDeploysFrom {
				out.Gaps[i].Suggestion = &items[j]
			}
		}
	}
	return out, nil
}
