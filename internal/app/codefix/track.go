package codefix

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// TrackResult counts what one tracking run did.
type TrackResult struct {
	Polled, Merged, Fixed, Flagged, Unread int
}

// Track polls the linked pull requests that are still open or merged without a
// final outcome, at most limit of them and none older than MaxLinkAge, the
// least recently polled first. It reads state through the read-only App and
// writes only the link rows, and is idempotent: a merged pull request stays
// merged, merged_at is set once, an outcome is recorded once, and a repeat run
// changes nothing.
//
// A merged pull request earns an outcome only from a LATER sync of the
// finding's resource. Fixed: the finding resolved fixed after the merge.
// Flagged: the resource was seen after the merge and the settle window and the
// finding is still open. Anything unread leaves the link as it was and says so
// in poll_error: unreadable evidence is neither a fix nor a flag.
func (s *Service) Track(ctx context.Context, limit int) (TrackResult, error) {
	if limit <= 0 || limit > MaxTrackPerRun {
		limit = MaxTrackPerRun
	}
	now := s.now()
	links, err := s.store.LinksToTrack(ctx, now.Add(-MaxLinkAge), limit)
	if err != nil {
		return TrackResult{}, fmt.Errorf("Track: %w", err)
	}
	var res TrackResult
	var failed error
	for _, l := range links {
		if err := ctx.Err(); err != nil {
			return res, fmt.Errorf("Track: %w", err)
		}
		res.Polled++
		if err := s.trackOne(ctx, l, now, &res); err != nil {
			res.Unread++
			failed = errors.Join(failed, err)
			s.markPolled(ctx, l.ID, truncate(err.Error(), 300), now)
			continue
		}
		// Polled, so a merged link still waiting on its sync does not hold the
		// front of the queue against the links behind it.
		s.markPolled(ctx, l.ID, "", now)
	}
	if failed != nil {
		log.FromContext(ctx).Warn().Err(failed).Int("unread", res.Unread).Msg("codefix: some linked pull requests could not be tracked this run")
	}
	return res, nil
}

func (s *Service) trackOne(ctx context.Context, l Link, now time.Time, res *TrackResult) error {
	if l.State != PRMerged {
		pr, err := s.prs.PullRequest(ctx, l.Repo, l.Number)
		if err != nil {
			return fmt.Errorf("pull request %s#%d: %w", l.Repo, l.Number, err)
		}
		state := PROpen
		switch {
		case pr.Merged:
			state = PRMerged
		case pr.State == "closed":
			state = PRClosed
		}
		if err := s.store.RecordPoll(ctx, l.ID, state, pr.MergeCommit, pr.MergedAt, now); err != nil {
			return fmt.Errorf("record poll: %w", err)
		}
		if state != PRMerged {
			return nil
		}
		res.Merged++
		l.State, l.MergedAt = PRMerged, pr.MergedAt
	}
	if l.MergedAt.IsZero() {
		return fmt.Errorf("pull request %s#%d is merged with no merge time", l.Repo, l.Number)
	}
	outcome, err := s.judge(ctx, l, now)
	if err != nil || outcome == OutcomeNone {
		return err
	}
	changed, err := s.store.RecordOutcome(ctx, l.ID, outcome, now)
	if err != nil {
		return fmt.Errorf("record outcome: %w", err)
	}
	if changed {
		switch outcome {
		case OutcomeFixed:
			res.Fixed++
		case OutcomeUnchanged:
			res.Flagged++
		}
	}
	return nil
}

// judge decides what a merged pull request did, from the finding and a later
// sync of its resource. None means not yet.
func (s *Service) judge(ctx context.Context, l Link, now time.Time) (string, error) {
	a, err := s.assets.GetInventory(ctx, l.AssetID)
	if errors.Is(err, asset.ErrNotFound) {
		return OutcomeNone, nil // a resource that is gone was not fixed by this
	}
	if err != nil {
		return OutcomeNone, fmt.Errorf("asset %s: %w", l.AssetID, err)
	}
	fs, err := s.findings.ByIDs(ctx, []string{l.FindingID})
	if err != nil {
		return OutcomeNone, fmt.Errorf("finding %s: %w", l.FindingID, err)
	}
	var f *finding.Finding
	for i := range fs {
		if fs[i].ID == l.FindingID {
			f = &fs[i]
		}
	}
	switch {
	case f == nil:
		return OutcomeNone, nil
	case f.Resolved() && f.ResolutionReason == finding.ReasonFixed && f.ResolvedAt.After(l.MergedAt) && !f.ResolvedAt.After(now):
		return OutcomeFixed, nil
	case f.Resolved():
		return OutcomeNone, nil // resolved before the merge, or for another reason: not this pull request's doing
	case a.LastSeen.After(l.MergedAt.Add(SettleWindow)):
		return OutcomeUnchanged, nil
	}
	return OutcomeNone, nil
}

func truncate(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

func (s *Service) markPolled(ctx context.Context, id, pollError string, now time.Time) {
	if err := s.store.RecordPollMark(ctx, id, pollError, now); err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("link_id", id).Msg("codefix: poll not recorded")
	}
}
