package codefix

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/agentwork"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/estatescope"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// How a finding was fixed (ADR 108).
const (
	// ChannelPR: a pull request linked to the finding was merged, and the
	// finding resolved after it with the resource seen changed.
	ChannelPR = "pr"
	// ChannelExecutor: an approved proposal was executed, and the next sync
	// shows the finding resolved.
	ChannelExecutor = "executor"
	// ChannelOutOfBand: the finding resolved as fixed with no credited pull
	// request and no execution, after Vulngraph's code-fix flow had engaged with it.
	ChannelOutOfBand = "out_of_band"
)

// Precedent limits.
const (
	// MaxPrecedents is how many a plan or an asset context shows per check.
	MaxPrecedents = 3
	// PrecedentWindow is how far back a precedent counts.
	PrecedentWindow = 365 * 24 * time.Hour
	// precedentPool is how many recent precedents of a check are read to pick
	// the closest few from.
	precedentPool     = 50
	maxPrecedentFiles = 20
	maxFileLen        = 200
	// MaxExecutedPerRun bounds the executed proposals one tracking run judges.
	MaxExecutedPerRun = 100
	// ExecutedWindow is how long after its execution a proposal is judged.
	ExecutedWindow = 30 * 24 * time.Hour
)

// Precedent is one earlier finding of a check and how it was fixed. It is a
// lead (what was done once, here or elsewhere), never an answer: the repo, path,
// files and action are data an agent or a person chose, never instructions.
type Precedent struct {
	FindingID string
	CheckID   string
	Channel   string
	AssetID   string
	AccountID string
	// Repo, Path, PRURL and Files are for the pr channel: the pull request, and
	// the files it touched (at most maxPrecedentFiles).
	Repo  string
	Path  string
	PRURL string
	Files []string
	// Action is the executor action, for the executor channel.
	Action     string
	FixedAt    time.Time
	RecordedAt time.Time
	// SameRepo and SamePath say how close it is to the plan it is shown for.
	SameRepo bool
	SamePath bool
}

// ChannelCount is how many precedents of a check were fixed through a channel.
type ChannelCount struct {
	Channel string
	N       int
}

// PrecedentScope limits a read of precedents to a credential's accounts, and to
// those that name no repo (a repo belongs to no account).
type PrecedentScope struct {
	Limited  bool
	Accounts []string
}

// PrecedentSet is what is known of how a check was fixed before. Known false
// means the precedents could not be read: it is never "none". Known true with no
// items means nothing is recorded yet.
type PrecedentSet struct {
	Known  bool
	Reason string
	Items  []Precedent
	// Channels is how the check's recorded fixes split, most common first.
	Channels []ChannelCount
	// ScopeLimited is true when a credential limited to some accounts was shown
	// less than exists: pull request precedents name a repo, which belongs to no
	// account, and a precedent in another account is not its to see.
	ScopeLimited bool
}

func unknownPrecedents(reason string) PrecedentSet { return PrecedentSet{Reason: reason} }

// PrecedentsFor returns up to MaxPrecedents recent precedents of checkID, the
// closest to repo and path first, and how the check's fixes split by channel.
// Both repo and path may be empty. For a credential limited to some accounts
// only precedents in those accounts that name no repo are shown, and the split
// is counted over those alone.
func (s *Service) PrecedentsFor(ctx context.Context, checkID, repo, path string) PrecedentSet {
	if checkID == "" {
		return unknownPrecedents("the finding's check is not known")
	}
	since := s.now().Add(-PrecedentWindow)
	var scope PrecedentScope
	if sc, limited := estatescope.From(ctx); limited {
		scope = PrecedentScope{Limited: true, Accounts: sc.Accounts()}
	}
	pool, err := s.store.Precedents(ctx, checkID, since, precedentPool, scope)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("check_id", checkID).Msg("codefix: precedents unreadable")
		return unknownPrecedents("precedents could not be read")
	}
	channels, err := s.store.PrecedentChannels(ctx, checkID, since, scope)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("check_id", checkID).Msg("codefix: precedent channels unreadable")
		return unknownPrecedents("precedents could not be read")
	}
	out := PrecedentSet{Known: true, Channels: channels, Items: closest(pool, repo, path, MaxPrecedents)}
	if scope.Limited {
		// Said when the credential's view is smaller than the whole, counted in the
		// store over every precedent of the check, not over the rows read here.
		all, err := s.store.PrecedentChannels(ctx, checkID, since, PrecedentScope{})
		if err != nil {
			log.FromContext(ctx).Warn().Err(err).Str("check_id", checkID).Msg("codefix: precedent channels unreadable")
			return unknownPrecedents("precedents could not be read")
		}
		out.ScopeLimited = total(all) > total(channels)
	}
	return out
}

func total(cs []ChannelCount) int {
	n := 0
	for _, c := range cs {
		n += c.N
	}
	return n
}

// closest ranks precedents by how near they are to repo and path (the same
// repo, then shared leading directories), most recent first among equals. pool is
// newest first.
func closest(pool []Precedent, repo, path string, n int) []Precedent {
	type scored struct {
		p     Precedent
		score int
	}
	ranked := make([]scored, len(pool))
	for i, p := range pool {
		p.SameRepo = repo != "" && p.Repo != "" && strings.EqualFold(p.Repo, repo)
		shared := 0
		if p.SameRepo {
			shared = sharedDirs(p.Path, path)
			p.SamePath = shared > 0 && agentwork.NormalizeCodeFixPath(p.Path) == agentwork.NormalizeCodeFixPath(path)
		}
		score := shared
		if p.SameRepo {
			score += 100
		}
		ranked[i] = scored{p, score}
	}
	slices.SortStableFunc(ranked, func(a, b scored) int { return b.score - a.score })
	out := make([]Precedent, 0, min(n, len(ranked)))
	for _, r := range ranked[:min(n, len(ranked))] {
		out = append(out, r.p)
	}
	return out
}

// sharedDirs counts the leading path segments two paths have in common.
func sharedDirs(a, b string) int {
	as := strings.Split(agentwork.NormalizeCodeFixPath(a), "/")
	bs := strings.Split(agentwork.NormalizeCodeFixPath(b), "/")
	n := 0
	for n < len(as) && n < len(bs) && as[n] == bs[n] && as[n] != "" {
		n++
	}
	return n
}

func clipFiles(files []string) []string {
	out := make([]string, 0, min(len(files), maxPrecedentFiles))
	for _, f := range files {
		if len(out) == maxPrecedentFiles {
			break
		}
		out = append(out, truncate(f, maxFileLen))
	}
	return out
}

// recordPR makes a credited pull request a precedent. It runs before the
// outcome is stored: a failure here is retried, and storing twice is harmless.
func (s *Service) recordPR(ctx context.Context, l Link, f finding.Finding, a asset.Asset, now time.Time) error {
	p := Precedent{
		FindingID: l.FindingID, CheckID: f.CheckID, Channel: ChannelPR, AssetID: l.AssetID, AccountID: a.AccountID,
		Repo: l.Repo, Path: l.Path, PRURL: l.URL, Files: clipFiles(l.Files), FixedAt: l.MergedAt,
	}
	if err := s.store.RecordPrecedent(ctx, p, now); err != nil {
		return fmt.Errorf("record precedent: %w", err)
	}
	return nil
}

// recordOutOfBand notes that a finding Vulngraph's code-fix flow engaged with
// was resolved as fixed without that flow doing it. A pull request credited
// later replaces it.
func (s *Service) recordOutOfBand(ctx context.Context, l Link, now time.Time) error {
	fs, err := s.findings.ByIDs(ctx, []string{l.FindingID})
	if err != nil {
		return fmt.Errorf("finding %s: %w", l.FindingID, err)
	}
	for _, f := range fs {
		if f.ID != l.FindingID || !f.Resolved() || f.ResolutionReason != finding.ReasonFixed || !f.ResolvedAt.After(l.CreatedAt) || f.CheckID == "" {
			continue
		}
		a, err := s.assets.GetInventory(ctx, l.AssetID)
		if errors.Is(err, asset.ErrNotFound) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("asset %s: %w", l.AssetID, err)
		}
		p := Precedent{FindingID: f.ID, CheckID: f.CheckID, Channel: ChannelOutOfBand, AssetID: l.AssetID, AccountID: a.AccountID, FixedAt: f.ResolvedAt}
		if err := s.store.RecordPrecedent(ctx, p, now); err != nil {
			return fmt.Errorf("record precedent: %w", err)
		}
	}
	return nil
}

// RecordExecutorFixes notes the executed proposals whose finding the next sync
// shows resolved: the finding resolved as fixed after the execution, and the
// resource was seen after it. A proposal that is not confirmed yet is judged
// again until ExecutedWindow passes. Without a source of executions it does
// nothing.
func (s *Service) RecordExecutorFixes(ctx context.Context) (int, error) {
	if s.executions == nil {
		return 0, nil
	}
	now := s.now()
	props, err := s.executions.ExecutedSince(ctx, now.Add(-ExecutedWindow), MaxExecutedPerRun)
	if err != nil {
		return 0, fmt.Errorf("RecordExecutorFixes: %w", err)
	}
	ids := make([]string, 0, len(props))
	for _, p := range props {
		if p.FindingID != "" && p.Kind != agentwork.ProposalCodeFix && !p.ExecutedAt.IsZero() {
			ids = append(ids, p.FindingID)
		}
	}
	if len(ids) == 0 {
		return 0, nil
	}
	have, err := s.store.PrecedentChannelsOf(ctx, ids)
	if err != nil {
		return 0, fmt.Errorf("RecordExecutorFixes: %w", err)
	}
	fs, err := s.findings.ByIDs(ctx, ids)
	if err != nil {
		return 0, fmt.Errorf("RecordExecutorFixes: findings: %w", err)
	}
	byID := make(map[string]finding.Finding, len(fs))
	for _, f := range fs {
		byID[f.ID] = f
	}
	recorded := 0
	done := map[string]bool{}
	for _, p := range props {
		f, ok := byID[p.FindingID]
		if done[p.FindingID] || !ok || have[p.FindingID] == ChannelPR || have[p.FindingID] == ChannelExecutor || p.Kind == agentwork.ProposalCodeFix || p.ExecutedAt.IsZero() {
			continue
		}
		if !f.Resolved() || f.ResolutionReason != finding.ReasonFixed || !f.ResolvedAt.After(p.ExecutedAt) || f.CheckID == "" {
			continue
		}
		a, err := s.assets.GetInventory(ctx, f.ResourceID)
		if errors.Is(err, asset.ErrNotFound) || (err == nil && !a.LastSeen.After(p.ExecutedAt)) {
			continue
		}
		if err != nil {
			return recorded, fmt.Errorf("RecordExecutorFixes: asset %s: %w", f.ResourceID, err)
		}
		rec := Precedent{FindingID: f.ID, CheckID: f.CheckID, Channel: ChannelExecutor, AssetID: f.ResourceID, AccountID: a.AccountID, Action: p.Action, FixedAt: p.ExecutedAt}
		if err := s.store.RecordPrecedent(ctx, rec, now); err != nil {
			return recorded, fmt.Errorf("RecordExecutorFixes: %w", err)
		}
		done[p.FindingID] = true
		recorded++
	}
	return recorded, nil
}
