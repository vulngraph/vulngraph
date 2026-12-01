package loadset

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"time"
)

// abandonedAfter is how long an intent may stay open before the gate treats its
// writer as dead and removes it. Every writer is bounded far below this: River
// job timeouts are minutes to a few hours, and an HTTP request ends with its
// client. The purge hold relies on the same bound: its asynchronous mutation
// must finish within it.
//
// Removing an intent whose writer is still alive stays safe: its End finds no
// row and bumps.
const abandonedAfter = 24 * time.Hour

// RestampWindow is how recently a key's rows must have been written for an
// identical write to count as a restamp. Rows a writer stops re-stamping age
// out of the load set (edges after 48h, graphschema.EdgeFreshnessCond;
// ephemeral assets after 72h, asset.EphemeralLivenessCond), and writing them
// again then re-creates them: a content change the digest cannot see. Half the
// shortest window keeps every row of the previous write live when the claim is
// made.
//
// It is measured from Row.WrittenAt, not from the last claim: a restamp may
// write nothing, so a chain of claims proves nothing about the stamps.
const RestampWindow = 24 * time.Hour

// Repo is the marker's storage. Update and Reap each run in one transaction that
// serialises with every other marker transaction.
type Repo interface {
	State(ctx context.Context) (State, error)
	// Update calls fn once with the stored row for key and applies its Change.
	Update(ctx context.Context, key string, fn func(row Row, found bool) Change) error
	// Reap removes intents opened before the cutoff. When it removes any it
	// also forgets every digest and bumps the version.
	Reap(ctx context.Context, before time.Time) error
}

// Service implements the marker protocol over a Repo.
type Service struct {
	repo Repo
	now  func() time.Time
}

func NewService(repo Repo) *Service { return &Service{repo: repo, now: time.Now} }

// State returns what the graph worker's gate needs. It reaps abandoned intents
// first, so a dead writer cannot hold the worker on its full path forever.
func (s *Service) State(ctx context.Context) (State, error) {
	if err := s.repo.Reap(ctx, s.now().Add(-abandonedAfter)); err != nil {
		return State{}, fmt.Errorf("State: reap: %w", err)
	}
	st, err := s.repo.State(ctx)
	if err != nil {
		return State{}, fmt.Errorf("State: %w", err)
	}
	return st, nil
}

// Begin records the intent to write key's complete row set.
//
// digest fingerprints the rows about to be written, or is nil when the caller
// only knows it afterwards (a streamed write). When digest equals the one stored
// by the last complete run, no run of the key is open, and those rows were
// written within RestampWindow, the write is a restamp: no intent is recorded
// and End will not bump. Write.WrittenAt then says when, so the caller can
// decide whether the stored stamps are fresh enough to leave the write out.
//
// The restamp claim covers the writer's own rows only. Two keys that keep
// writing the same row with different content each look unchanged to
// themselves while the row alternates in ClickHouse; the graph then holds one
// of the two until the next load. Deletes do not have that problem: they
// invalidate every digest (EndDestructive, Hold).
//
// seq orders writers of one key by source version (0 = unordered). A write
// older than a version already acknowledged is Superseded and must not happen:
// without that, a newer run that restamps (writes nothing) could be followed by
// an older overlapping run that writes its older rows.
func (s *Service) Begin(ctx context.Context, key string, digest []byte, seq uint64) (Write, error) {
	if key == "" {
		return Write{}, fmt.Errorf("Begin: empty key")
	}
	token, err := newToken()
	if err != nil {
		return Write{}, fmt.Errorf("Begin: %w", err)
	}
	w := Write{key: key, token: token, digest: digest}
	err = s.repo.Update(ctx, key, func(row Row, found bool) Change {
		if found && seq != 0 && row.Seq > seq {
			w.Superseded = true
			return Change{}
		}
		w.begun = s.now()
		if found && (row.WrittenAt.IsZero() || w.begun.Sub(row.WrittenAt) >= RestampWindow) {
			// The previous write's rows may have aged out, so it proves nothing.
			row.Digest = nil
		}
		if found && !row.Open && digest != nil && bytes.Equal(row.Digest, digest) {
			w.Restamp, w.WrittenAt = true, row.WrittenAt
			row.Seq, row.OpenedAt = max(row.Seq, seq), w.begun
			return Change{Row: &row}
		}
		// The digest carried through an open run still describes the rows of
		// the write that stored it, so that write's time travels with it. A
		// digest with no time would be dropped at the next Begin, and what stops
		// a restamp from being claimed over a run in flight would then be that
		// accident and not the Open check above.
		return Change{Row: &Row{
			Token: token, Open: true, Overlapped: found && row.Open,
			Digest: row.Digest, WrittenAt: row.WrittenAt, Seq: max(row.Seq, seq), OpenedAt: w.begun,
		}}
	})
	if err != nil {
		return Write{}, fmt.Errorf("Begin: %w", err)
	}
	return w, nil
}

// BeginOnce records the intent of a write that has no stable row set to compare
// against. Its End always bumps.
func (s *Service) BeginOnce(ctx context.Context) (Write, error) {
	w, err := s.open(ctx)
	if err != nil {
		return Write{}, fmt.Errorf("BeginOnce: %w", err)
	}
	return w, nil
}

func (s *Service) open(ctx context.Context) (Write, error) {
	token, err := newToken()
	if err != nil {
		return Write{}, err
	}
	w := Write{key: "once:" + token, token: token, once: true}
	err = s.repo.Update(ctx, w.key, func(Row, bool) Change {
		return Change{Row: &Row{Token: token, Open: true, OpenedAt: s.now()}}
	})
	return w, err
}

// End completes a write. digest fingerprints the rows written, or is nil when
// the write failed part-way, its content is unknown, or (a restamp only)
// nothing was written at all.
//
// It bumps unless the write is proven to have left content as it was: a restamp
// that nothing interleaved with, or a run whose digest equals the stored one
// with no other run of the key open at any point during it.
//
// Row.WrittenAt moves only with a non-nil digest: a run that wrote the whole
// set, or a restamp whose caller wrote it again or checked ClickHouse holds it.
func (s *Service) End(ctx context.Context, w Write, digest []byte) error {
	if w.Superseded {
		return nil
	}
	err := s.repo.Update(ctx, w.key, func(row Row, found bool) Change {
		switch {
		case w.once:
			return Change{Delete: found, Bump: true}
		case !found:
			return Change{Bump: true}
		case w.Restamp:
			if !row.Open && bytes.Equal(row.Digest, w.digest) {
				if digest == nil || !w.begun.After(row.WrittenAt) {
					return Change{}
				}
				row.WrittenAt = w.begun
				return Change{Row: &row}
			}
			// Another run began after the restamp was claimed. The restamped rows
			// may have overwritten some of its rows, so neither digest describes
			// what ClickHouse holds.
			row.Digest, row.Overlapped = nil, row.Open
			return Change{Row: &row, Bump: true}
		case row.Token != w.token:
			row.Digest, row.Overlapped = nil, true
			return Change{Row: &row, Bump: true}
		}
		clean := !row.Overlapped && digest != nil
		unchanged := clean && row.Digest != nil && bytes.Equal(row.Digest, digest)
		row.Open, row.Overlapped, row.Digest, row.WrittenAt = false, false, nil, time.Time{}
		if clean {
			row.Digest, row.WrittenAt = digest, w.begun
		}
		return Change{Row: &row, Bump: !unchanged}
	})
	if err != nil {
		return fmt.Errorf("End: %w", err)
	}
	return nil
}

// EndDestructive completes a BeginOnce write that deleted rows. Deleted rows
// may belong to any key, so every stored digest is forgotten: the owner's next
// run re-creates them and must bump.
func (s *Service) EndDestructive(ctx context.Context, w Write) error {
	err := s.repo.Update(ctx, w.key, func(_ Row, found bool) Change {
		return Change{Delete: found, InvalidateAll: true, Bump: true}
	})
	if err != nil {
		return fmt.Errorf("EndDestructive: %w", err)
	}
	return nil
}

// Hold records a delete whose completion the caller cannot observe (an
// asynchronous ClickHouse mutation). The intent is left open on purpose: the
// worker keeps loading until it is reaped after abandonedAfter, and the reap
// forgets every digest again.
func (s *Service) Hold(ctx context.Context) error {
	w, err := s.open(ctx)
	if err == nil {
		err = s.repo.Update(ctx, w.key, func(row Row, _ bool) Change {
			return Change{Row: &row, InvalidateAll: true, Bump: true}
		})
	}
	if err != nil {
		return fmt.Errorf("Hold: %w", err)
	}
	return nil
}

func newToken() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("token: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}
