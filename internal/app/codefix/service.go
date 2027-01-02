package codefix

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/agentwork"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/note"
	"github.com/vulngraph/vulngraph/internal/estatescope"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// Store persists links. PGRepo implements it.
type Store interface {
	InsertLink(ctx context.Context, l Link, now time.Time) (Link, error)
	CountLinks(ctx context.Context, findingID string) (int, error)
	LinksForFinding(ctx context.Context, findingID string) ([]Link, error)
	LinksToTrack(ctx context.Context, since time.Time, limit int) ([]Link, error)
	RecordPoll(ctx context.Context, id, state, mergeCommit string, mergedAt, now time.Time) error
	StopTracking(ctx context.Context, since, now time.Time) error
	RecordPollMark(ctx context.Context, id, pollError string, now time.Time) error
	RecordOutcome(ctx context.Context, id, outcome string, now time.Time) (bool, error)
	RecordFiles(ctx context.Context, id string, files []string, complete bool) error

	InsertTag(ctx context.Context, t Tag) (Tag, error)
	ActiveTag(ctx context.Context, findingID, repo, path, agent, proposalID string, now time.Time) (Tag, bool, error)
	CountActiveTags(ctx context.Context, findingID string, now time.Time) (int, error)
	OutstandingTags(ctx context.Context, now, refusedBefore time.Time, limit int) ([]Tag, error)
	ConsumeTag(ctx context.Context, id string, now time.Time) error
	RefuseTag(ctx context.Context, id string, now time.Time) error
	ScanTags(ctx context.Context, ids []string, now time.Time) error

	RecordPrecedent(ctx context.Context, p Precedent, now time.Time) error
	Precedents(ctx context.Context, checkID string, since time.Time, limit int, scope PrecedentScope) ([]Precedent, error)
	PrecedentChannels(ctx context.Context, checkID string, since time.Time, scope PrecedentScope) ([]ChannelCount, error)
	// Credential reads the standing of the credential behind a principal
	// ("key:<id>", "identity:<id>" or "oauth:<id>"): ErrNotFound when it is gone,
	// revoked, expired or disabled.
	Credential(ctx context.Context, principal string) (CredentialState, error)
	// PrecedentChannelsOf maps each of these findings that has a precedent to
	// its channel.
	PrecedentChannelsOf(ctx context.Context, findingIDs []string) (map[string]string, error)
}

// Executions lists the proposals that were executed. The worker's reader of
// agentwork implements it.
type Executions interface {
	ExecutedSince(ctx context.Context, since time.Time, limit int) ([]agentwork.Proposal, error)
}

// Assets reads inventory and where a team would fix an asset. *asset.Service
// implements it.
type Assets interface {
	GetInventory(ctx context.Context, id string) (asset.Asset, error)
	FixLocation(ctx context.Context, a asset.Asset, tagKeys []string) (asset.FixLocation, error)
}

// Findings reads findings. *finding.Service implements it.
type Findings interface {
	Get(ctx context.Context, id string) (finding.Finding, error)
	ByIDs(ctx context.Context, ids []string) ([]finding.Finding, error)
}

// Knowledge reads the declared claims visible to the caller. *note.Service
// implements it.
type Knowledge interface {
	KnowledgeFor(ctx context.Context, assetID, accountID string, repos []note.RepoCandidate) (*note.Knowledge, error)
}

// Proposals reads one agent proposal. *agentwork.Service implements it.
type Proposals interface {
	Get(ctx context.Context, id string) (agentwork.Proposal, error)
}

// Approvers reads the people who approve proposals. *auth.Service implements it.
type Approvers interface {
	GetUserByID(ctx context.Context, id string) (auth.User, error)
}

// RepoHosts says which GitHub connector a repo is collected through. A repo's
// inventory id is its owner/name, so the same name on two hosts is one asset.
type RepoHosts interface {
	// SoleConnector returns nil when exactly one enabled GitHub connector
	// collects repo, ErrAmbiguousRepo when several do, and another error when
	// none does or it could not be found out.
	SoleConnector(ctx context.Context, repo string) error
}

// ChangedFiles are the paths a pull request changes; Complete is false when
// more were left unread.
type ChangedFiles struct {
	Names    []string
	Complete bool
}

// PullRequests reads a pull request through Vulngraph's own read-only App, from
// the one connector that collects the repo. PullRequest reads its state without
// the file list, which costs more and which only a merge needs. Both return
// ErrPullRequestNotFound for a pull request GitHub does not have and
// ErrUnreadable for anything they could not read.
type PullRequests interface {
	PullRequest(ctx context.Context, repo string, number int) (PullRequest, error)
	ChangedFiles(ctx context.Context, repo string, number int) (ChangedFiles, error)
	// OpenPullRequests lists the newest open pull requests of repo, a bounded
	// number of them, for finding the ones that carry a tag.
	OpenPullRequests(ctx context.Context, repo string) (OpenPullRequests, error)
}

// Service plans code fixes, links the pull requests agents open for them, and
// tracks those to done. It writes nothing but links.
type Service struct {
	store      Store
	assets     Assets
	findings   Findings
	knowledge  Knowledge
	proposals  Proposals
	prs        PullRequests
	approvers  Approvers
	hosts      RepoHosts
	executions Executions
	tagKeys    []string
	// maxRepoAge is how old a repo's inventory may be before nothing read from
	// it (review rule, default branch, CODEOWNERS) is relied on.
	maxRepoAge time.Duration
	now        func() time.Time
}

func NewService(store Store, assets Assets, findings Findings, knowledge Knowledge, proposals Proposals, prs PullRequests, tagKeys []string) *Service {
	return &Service{
		store: store, assets: assets, findings: findings, knowledge: knowledge, proposals: proposals, prs: prs, tagKeys: tagKeys,
		maxRepoAge: MaxRepoAge(DefaultSyncInterval), now: time.Now,
	}
}

// WithRepoHosts sets how a repo's connector is looked up. Without it, no repo
// is planned: which host it is on is not known.
func (s *Service) WithRepoHosts(h RepoHosts) *Service {
	s.hosts = h
	return s
}

// WithExecutions sets where executed proposals are read for the executor
// channel of precedents. Without it that channel is not recorded.
func (s *Service) WithExecutions(e Executions) *Service {
	s.executions = e
	return s
}

// WithApprovers sets where an approver is looked up when a pull request is
// linked under an approved proposal. Without it, no such link is made.
func (s *Service) WithApprovers(a Approvers) *Service {
	s.approvers = a
	return s
}

// MaxRepoAge is how old a repo's last_seen may be while the repo is still being
// synced. An unchanged sync leaves the write out for up to
// asset.RestampWriteInterval, and the sweep that would write may be a full
// backoff away, so a healthy stable repo is that old plus one sync interval.
func MaxRepoAge(syncInterval time.Duration) time.Duration {
	return asset.RestampWriteInterval + SyncBackoffCeiling + syncInterval
}

// WithSyncInterval sets the GitHub sync interval the staleness bound is
// derived from; zero or less keeps DefaultSyncInterval.
func (s *Service) WithSyncInterval(d time.Duration) *Service {
	if d > 0 {
		s.maxRepoAge = MaxRepoAge(d)
	}
	return s
}

// Subject is what a plan is asked for: a finding (preferred) or an asset.
type Subject struct {
	FindingID string
	AssetID   string
}

func abstain(p Plan, reason string) Plan {
	p.Abstain, p.Reason = true, reason
	return p
}

// Plan says where and how to fix a finding in code, and who approves. Never an
// account-limited caller (ErrForbidden): a plan names a repo, and repos belong
// to no account. A target is chosen only when the evidence names exactly one;
// anything unknown, conflicting or merely hinted abstains, with the reason.
// An error is a read that failed, never an abstention.
func (s *Service) Plan(ctx context.Context, sub Subject) (Plan, error) {
	if _, scoped := estatescope.From(ctx); scoped {
		return Plan{}, fmt.Errorf("Plan: %w: a code fix is not available to a credential limited to some accounts", ErrForbidden)
	}
	plan := Plan{FindingID: sub.FindingID, AssetID: sub.AssetID, DeclaredKnown: true}
	if sub.FindingID != "" {
		f, err := s.findings.Get(ctx, sub.FindingID)
		if errors.Is(err, finding.ErrNotFound) {
			return Plan{}, fmt.Errorf("Plan: finding: %w", ErrNotFound)
		}
		if err != nil {
			return Plan{}, fmt.Errorf("Plan: finding: %w", err)
		}
		if f.Resolved() {
			return abstain(plan, "the finding is already resolved"), nil
		}
		plan.AssetID, plan.CheckID = f.ResourceID, f.CheckID
	}
	if plan.AssetID == "" {
		return Plan{}, fmt.Errorf("Plan: %w: a finding_id or an asset_id is required", ErrInvalid)
	}
	a, err := s.assets.GetInventory(ctx, plan.AssetID)
	if errors.Is(err, asset.ErrNotFound) {
		plan.MissingContext = []string{"asset_inventory"}
		return abstain(plan, "the asset is not in inventory"), nil
	}
	if err != nil {
		return Plan{}, fmt.Errorf("Plan: asset: %w", err)
	}
	fl, err := s.assets.FixLocation(ctx, a, s.tagKeys)
	if err != nil || !fl.Known {
		log.FromContext(ctx).Warn().Err(err).Str("asset_id", a.ID).Msg("codefix: fix location unavailable")
		plan.MissingContext = []string{"fix_location"}
		return abstain(plan, "the fix location could not be read, so where the fix goes is not established"), nil
	}
	if fl.OwnershipConflictReason != "" {
		plan.OwnershipConflict = fl.OwnershipConflictReason
	} else if fl.Conflict && !fl.LocationConflict {
		plan.OwnershipConflict = fl.ConflictReason
	}
	declared := s.declared(ctx, a, fl, &plan)
	if err := s.choose(ctx, &plan, fl, declared); err != nil {
		return Plan{}, err
	}
	return plan, nil
}

// declaredRepo is a declared repo claim, read from the knowledge block.
type declaredRepo struct {
	relation, repo, path, use string
}

// declared reads the claims visible to the caller: declared repos, which go on
// the plan as sources, and ground rules. A block that could not be read marks
// the plan DeclaredKnown false, never an empty list.
func (s *Service) declared(ctx context.Context, a asset.Asset, fl asset.FixLocation, plan *Plan) []declaredRepo {
	repos := make([]note.RepoCandidate, len(fl.Repos))
	for i, r := range fl.Repos {
		repos[i] = note.RepoCandidate{Name: r.Repo, Strongest: r.Confidence == fl.Repos[0].Confidence}
	}
	k, err := s.knowledge.KnowledgeFor(ctx, a.ID, a.AccountID, repos)
	if err != nil || (k != nil && !k.Known) {
		log.FromContext(ctx).Warn().Err(err).Str("asset_id", a.ID).Msg("codefix: declared knowledge unavailable")
		plan.DeclaredKnown = false
		plan.MissingContext = append(plan.MissingContext, "declared_knowledge")
		return nil
	}
	if k == nil {
		return nil
	}
	var out []declaredRepo
	for _, c := range k.Claims {
		switch c.Relation {
		case note.RelationDeploysFrom, note.RelationModuleSource:
			var v struct{ Repo, Path string }
			if json.Unmarshal(c.Value, &v) == nil && v.Repo != "" {
				out = append(out, declaredRepo{relation: c.Relation, repo: v.Repo, path: v.Path, use: c.Use})
			}
		case note.RelationGroundRule:
			var v struct{ Text string }
			if json.Unmarshal(c.Value, &v) == nil && v.Text != "" {
				plan.GroundRules = append(plan.GroundRules, GroundRule{Text: v.Text, Use: c.Use})
			}
		}
	}
	return out
}

// choose picks the plan's target from the graph's strongest repo and the
// declared repos a person vouched for (use answer), and fills in the review
// facts and the gate. It abstains rather than choose between disagreeing
// sources, and treats a declaration that is only a lead as no target at all.
func (s *Service) choose(ctx context.Context, plan *Plan, fl asset.FixLocation, declared []declaredRepo) error {
	var graph []asset.FixRepo
	for _, r := range fl.Repos {
		plan.Sources = append(plan.Sources, Source{Kind: SourceFixLocation, Repo: r.Repo, Path: r.Path, Address: r.Address, ModulePath: r.ModulePath, ModuleSource: r.ModuleSource, Confidence: r.Confidence})
		r.Path = agentwork.NormalizeCodeFixPath(r.Path)
		if r.Confidence == fl.Repos[0].Confidence && r.Path != "" {
			graph = append(graph, r)
		}
	}
	var answers []declaredRepo
	for _, d := range declared {
		plan.Sources = append(plan.Sources, Source{Kind: SourceDeclared, Relation: d.relation, Repo: d.repo, Path: d.path, Use: d.use})
		if d.use == note.UseAnswer {
			answers = append(answers, d)
		}
	}
	if fl.LocationConflict {
		plan.MissingContext = append(plan.MissingContext, "fix_location_repo")
		*plan = abstainPlan(*plan, "the evidence for where to fix it conflicts: "+fl.LocationConflictReason)
		return nil
	}
	var target Target
	switch {
	case len(graph) > 1:
		*plan = abstainPlan(*plan, "more than one repo holds equally strong evidence for the file to change")
		return nil
	case len(graph) == 1:
		target = Target{Repo: graph[0].Repo, Path: graph[0].Path, Source: SourceFixLocation}
		for _, d := range answers {
			if !strings.EqualFold(d.repo, target.Repo) {
				*plan = abstainPlan(*plan, fmt.Sprintf("a person declared %s but the graph's evidence names %s: report both rather than choose", d.repo, target.Repo))
				return nil
			}
		}
	case len(answers) == 1 && agentwork.NormalizeCodeFixPath(answers[0].path) != "":
		if len(fl.Repos) > 0 && !note.SameRepo(answers[0].repo, fl.Repos[0].Repo) {
			*plan = abstainPlan(*plan, fmt.Sprintf("a person declared %s but the graph's evidence names %s: report both rather than choose", answers[0].repo, fl.Repos[0].Repo))
			return nil
		}
		target = Target{Repo: answers[0].repo, Path: agentwork.NormalizeCodeFixPath(answers[0].path), Source: SourceDeclared}
	case len(answers) > 1:
		*plan = abstainPlan(*plan, "more than one declared repo is attested")
		return nil
	default:
		*plan = abstainPlan(*plan, "no repo and file is established: the graph names no strongest repo with a path, and no attested declaration does")
		if len(fl.Repos) > 0 || len(answers) > 0 {
			plan.MissingContext = append(plan.MissingContext, "fix_location_path")
		} else {
			plan.MissingContext = append(plan.MissingContext, "fix_location_repo")
		}
		return nil
	}
	for i := range plan.Sources {
		sr := plan.Sources[i]
		plan.Sources[i].Chosen = strings.EqualFold(sr.Repo, target.Repo) && agentwork.NormalizeCodeFixPath(sr.Path) == target.Path
	}
	repoAsset, err := s.assets.GetInventory(ctx, target.Repo)
	if errors.Is(err, asset.ErrNotFound) {
		plan.MissingContext = append(plan.MissingContext, "repo_inventory")
		*plan = abstainPlan(*plan, "the repo is not in the GitHub inventory, so its review rule cannot be observed and a pull request there cannot be read")
		return nil
	}
	if err != nil {
		return fmt.Errorf("Plan: repo: %w", err)
	}
	if err := s.soleHost(ctx, target.Repo); err != nil {
		plan.MissingContext = append(plan.MissingContext, "repo_host")
		*plan = abstainPlan(*plan, err.Error())
		return nil
	}
	plan.Target = target
	if age := s.now().Sub(repoAsset.LastSeen); repoAsset.LastSeen.IsZero() || age > s.maxRepoAge {
		// What the inventory says about the repo may no longer be so, whether a
		// sync is failing or a connector was disabled: none of it is relied on,
		// the default branch included, so nothing is linked until a sync.
		plan.Review = asset.UnknownReview()
		plan.CodeownersState = asset.CodeownersUnknown
		plan.Gate = needsApproval(fmt.Sprintf("the repo's inventory was last synced more than %s ago, so its review rule, default branch and CODEOWNERS are not relied on", s.maxRepoAge))
		return nil
	}
	plan.Review = asset.ReviewFromMetadata(repoAsset.Metadata)
	plan.DefaultBranch = repoAsset.Metadata["default_branch"]
	plan.CodeownersState, plan.Reviewers, plan.CodeownersPattern = asset.CodeownersFor(repoAsset, target.Path)
	plan.Gate = DecideGate(plan.Review, plan.CodeownersState)
	return nil
}

// soleHost holds a plan to one GitHub host: what the inventory says about the
// repo, and the pull requests that would be read, must come from the same one.
func (s *Service) soleHost(ctx context.Context, repo string) error {
	if s.hosts == nil {
		return errors.New("which GitHub host the repo is on is not known, so its review rule is not relied on")
	}
	err := s.hosts.SoleConnector(ctx, repo)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ErrAmbiguousRepo):
		return errors.New("more than one enabled GitHub connector collects the repo (the same owner/name on two hosts), so which host's review rule applies is not known")
	}
	log.FromContext(ctx).Warn().Err(err).Str("repo", repo).Msg("codefix: repo's connector not established")
	return errors.New("the GitHub connector that collects the repo could not be established, so its review rule is not relied on")
}

func abstainPlan(p Plan, reason string) Plan {
	p.Target = Target{}
	return abstain(p, reason)
}

// LinksFor returns the pull requests linked to a finding, newest first. Never
// for an account-limited credential: a link names a repo. A finding that does
// not exist is ErrNotFound, not an empty list.
func (s *Service) LinksFor(ctx context.Context, findingID string) ([]Link, error) {
	if _, scoped := estatescope.From(ctx); scoped {
		return nil, fmt.Errorf("LinksFor: %w", ErrForbidden)
	}
	if _, err := s.findings.Get(ctx, findingID); err != nil {
		if errors.Is(err, finding.ErrNotFound) {
			return nil, fmt.Errorf("LinksFor: finding: %w", ErrNotFound)
		}
		return nil, fmt.Errorf("LinksFor: finding: %w", err)
	}
	links, err := s.store.LinksForFinding(ctx, findingID)
	if err != nil {
		return nil, fmt.Errorf("LinksFor: %w", err)
	}
	return links, nil
}
