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
	Polled, Merged, Fixed, Flagged, Unread, Refused int
}

// Track polls the linked pull requests that are open, closed (it may be
// reopened) or merged without a final outcome, at most limit of them and none
// older than MaxLinkAge, the least recently polled first. A link past MaxLinkAge
// with no final result is marked so, not left looking open. It reads state
// through the read-only App and writes only the link rows, and is idempotent: a
// merged pull request stays merged, merged_at is set once, an outcome is
// recorded once, and a repeat run changes nothing.
//
// A pull request is recorded as merged only after what merged is read again and
// is still the pull request that was linked: the same repo and branch, still
// changing the planned path. One that is not is refused, with the reason in
// poll_error, and earns nothing.
//
// A merged pull request earns an outcome only from a LATER sync of the
// finding's resource, and only the latest merged link of a finding earns one.
// Fixed: the finding resolved fixed after the merge and the resource was seen
// after it. Flagged: the resource was seen after the merge and the settle
// window and the finding is still open. Anything unread leaves the link as it
// was and says so in poll_error: unreadable evidence is neither a fix nor a flag.
func (s *Service) Track(ctx context.Context, limit int) (TrackResult, error) {
	if limit <= 0 || limit > MaxTrackPerRun {
		limit = MaxTrackPerRun
	}
	now := s.now()
	cutoff := now.Add(-MaxLinkAge)
	if err := s.store.StopTracking(ctx, cutoff, now); err != nil {
		return TrackResult{}, fmt.Errorf("Track: %w", err)
	}
	links, err := s.store.LinksToTrack(ctx, cutoff, limit)
	if err != nil {
		return TrackResult{}, fmt.Errorf("Track: %w", err)
	}
	var res TrackResult
	var failed error
	fail := func(l Link, err error) {
		if errors.Is(err, ErrRefused) {
			res.Refused++
		} else {
			res.Unread++
		}
		failed = errors.Join(failed, err)
		s.markPolled(ctx, l.ID, truncate(err.Error(), 300), now)
	}
	// Every state is read before any outcome is judged, so that a pull request
	// merged in this run is known to be merged when an earlier one is judged.
	polled := links[:0:0]
	for _, l := range links {
		if err := ctx.Err(); err != nil {
			return res, fmt.Errorf("Track: %w", err)
		}
		res.Polled++
		merged, err := s.pollState(ctx, l, now, &res)
		if err != nil {
			fail(l, err)
			continue
		}
		polled = append(polled, merged)
	}
	for _, l := range polled {
		if err := ctx.Err(); err != nil {
			return res, fmt.Errorf("Track: %w", err)
		}
		if err := s.judgeOne(ctx, l, now, &res); err != nil {
			fail(l, err)
			continue
		}
		// Polled, so a merged link still waiting on its sync does not hold the
		// front of the queue against the links behind it.
		s.markPolled(ctx, l.ID, "", now)
	}
	if failed != nil {
		log.FromContext(ctx).Warn().Err(failed).Int("unread", res.Unread).Int("refused", res.Refused).Msg("codefix: some linked pull requests could not be tracked this run")
	}
	return res, nil
}

// pollState reads a link's pull request unless it is already merged, records
// what it is, and returns the link as it now stands.
func (s *Service) pollState(ctx context.Context, l Link, now time.Time, res *TrackResult) (Link, error) {
	if l.State == PRMerged {
		return l, nil
	}
	pr, err := s.prs.PullRequest(ctx, l.Repo, l.Number)
	if err != nil {
		return l, fmt.Errorf("pull request %s#%d: %w", l.Repo, l.Number, err)
	}
	var merged *ChangedFiles
	state := PROpen
	switch {
	case pr.Merged:
		state = PRMerged
		// The files are read only now: nothing else needs them.
		files, err := s.verifyMerge(ctx, l, pr)
		if err != nil {
			return l, err
		}
		merged = &files
	case pr.State == "closed":
		state = PRClosed
	}
	if err := s.store.RecordPoll(ctx, l.ID, state, pr.MergeCommit, pr.MergedAt, now); err != nil {
		return l, fmt.Errorf("record poll: %w", err)
	}
	l.State = state
	if merged != nil {
		res.Merged++
		l.MergedAt = pr.MergedAt
		l.Files, l.FilesComplete = clipFiles(merged.Names), merged.Complete
		// A precedent's file list is a courtesy: losing it must not undo the merge.
		if err := s.store.RecordFiles(ctx, l.ID, l.Files, l.FilesComplete); err != nil {
			log.FromContext(ctx).Warn().Err(err).Str("link_id", l.ID).Msg("codefix: merged files not recorded")
		}
	}
	return l, nil
}

// judgeOne records what a merged link did, once the resource shows it. A link
// that is not merged is only checked for a finding fixed some other way.
func (s *Service) judgeOne(ctx context.Context, l Link, now time.Time, res *TrackResult) error {
	if l.State != PRMerged {
		return s.recordOutOfBand(ctx, l, now)
	}
	if l.MergedAt.IsZero() {
		return fmt.Errorf("pull request %s#%d is merged with no merge time", l.Repo, l.Number)
	}
	v, err := s.judge(ctx, l, now)
	if err != nil || v.outcome == OutcomeNone {
		return err
	}
	if v.outcome == OutcomeFixed {
		if err := s.recordPR(ctx, l, v.finding, v.asset, now); err != nil {
			return err
		}
	}
	changed, err := s.store.RecordOutcome(ctx, l.ID, v.outcome, now)
	if err != nil {
		return fmt.Errorf("record outcome: %w", err)
	}
	if changed {
		switch v.outcome {
		case OutcomeFixed:
			res.Fixed++
		case OutcomeUnchanged:
			res.Flagged++
		}
	}
	return nil
}

// verifyMerge reads what merged and holds it to what was linked, and returns the
// files it changed. The pull request may have been retargeted or rewritten since:
// a merge that is no longer that change earns no credit.
func (s *Service) verifyMerge(ctx context.Context, l Link, pr PullRequest) (ChangedFiles, error) {
	files, err := s.prs.ChangedFiles(ctx, l.Repo, l.Number)
	if err != nil {
		return ChangedFiles{}, fmt.Errorf("pull request %s#%d files: %w", l.Repo, l.Number, err)
	}
	pr.Files, pr.FilesComplete = files.Names, files.Complete
	if _, _, err := verifyPR(pr, prWant{Number: l.Number, Repo: l.Repo, BaseRef: l.BaseRef, Path: l.Path, URL: l.URL}); err != nil {
		return ChangedFiles{}, fmt.Errorf("%s: %w", MergeRefusedPrefix, err)
	}
	return files, nil
}

// verdict is what a merged link did, with the finding and resource it was
// judged from.
type verdict struct {
	outcome string
	finding finding.Finding
	asset   asset.Asset
}

// judge decides what a merged pull request did, from the finding and a later
// sync of its resource. None means not yet, or not this pull request's to claim.
func (s *Service) judge(ctx context.Context, l Link, now time.Time) (verdict, error) {
	later, err := s.mergedLater(ctx, l)
	if err != nil || later {
		return verdict{}, err
	}
	a, err := s.assets.GetInventory(ctx, l.AssetID)
	if errors.Is(err, asset.ErrNotFound) {
		return verdict{}, nil // a resource that is gone was not fixed by this
	}
	if err != nil {
		return verdict{}, fmt.Errorf("asset %s: %w", l.AssetID, err)
	}
	fs, err := s.findings.ByIDs(ctx, []string{l.FindingID})
	if err != nil {
		return verdict{}, fmt.Errorf("finding %s: %w", l.FindingID, err)
	}
	var f *finding.Finding
	for i := range fs {
		if fs[i].ID == l.FindingID {
			f = &fs[i]
		}
	}
	seenAfterMerge := a.LastSeen.After(l.MergedAt)
	switch {
	case f == nil:
		return verdict{}, nil
	case f.FirstDetectedAt.IsZero() || !l.MergedAt.After(f.FirstDetectedAt):
		// A change merged before the finding existed cannot have been made for it.
		return verdict{}, nil
	case f.Resolved() && f.ResolutionReason == finding.ReasonFixed && f.ResolvedAt.After(l.MergedAt) && !f.ResolvedAt.After(now) && seenAfterMerge:
		return verdict{outcome: OutcomeFixed, finding: *f, asset: a}, nil
	case f.Resolved():
		return verdict{}, nil // resolved before the merge, for another reason, or not yet seen after it: not shown to be this pull request's doing
	case a.LastSeen.After(l.MergedAt.Add(SettleWindow)):
		return verdict{outcome: OutcomeUnchanged, finding: *f, asset: a}, nil
	}
	return verdict{}, nil
}

// mergedLater reports whether another pull request linked to the same finding
// merged after this one: only the latest merge is credited, since an earlier
// one cannot be told apart from it in what the resource later showed.
func (s *Service) mergedLater(ctx context.Context, l Link) (bool, error) {
	links, err := s.store.LinksForFinding(ctx, l.FindingID)
	if err != nil {
		return false, fmt.Errorf("links of finding %s: %w", l.FindingID, err)
	}
	for _, o := range links {
		if o.ID == l.ID || o.State != PRMerged || o.MergedAt.IsZero() {
			continue
		}
		if o.MergedAt.After(l.MergedAt) || (o.MergedAt.Equal(l.MergedAt) && o.ID > l.ID) {
			return true, nil
		}
	}
	return false, nil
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
