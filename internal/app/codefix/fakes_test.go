package codefix

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/agentwork"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/note"
)

var testNow = time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

type fakeAssets struct {
	assets map[string]asset.Asset
	fix    asset.FixLocation
	fixErr error
}

func (f *fakeAssets) GetInventory(_ context.Context, id string) (asset.Asset, error) {
	a, ok := f.assets[id]
	if !ok {
		return asset.Asset{}, asset.ErrNotFound
	}
	return a, nil
}

func (f *fakeAssets) FixLocation(context.Context, asset.Asset, []string) (asset.FixLocation, error) {
	return f.fix, f.fixErr
}

type fakeFindings struct {
	byID map[string]finding.Finding
	err  error
}

func (f *fakeFindings) Get(_ context.Context, id string) (finding.Finding, error) {
	x, ok := f.byID[id]
	if !ok {
		return finding.Finding{}, finding.ErrNotFound
	}
	return x, nil
}

func (f *fakeFindings) ByIDs(_ context.Context, ids []string) ([]finding.Finding, error) {
	if f.err != nil {
		return nil, f.err
	}
	var out []finding.Finding
	for _, id := range ids {
		if x, ok := f.byID[id]; ok {
			out = append(out, x)
		}
	}
	return out, nil
}

type fakeKnowledge struct {
	k   *note.Knowledge
	err error
}

func (f *fakeKnowledge) KnowledgeFor(context.Context, string, string, []note.RepoCandidate) (*note.Knowledge, error) {
	return f.k, f.err
}

type fakeProposals struct{ byID map[string]agentwork.Proposal }

func (f *fakeProposals) Get(_ context.Context, id string) (agentwork.Proposal, error) {
	p, ok := f.byID[id]
	if !ok {
		return agentwork.Proposal{}, agentwork.ErrNotFound
	}
	return p, nil
}

// fakePRs holds pull requests by "repo#n", with their Files as the changed files.
type fakePRs struct {
	prs       map[string]PullRequest
	err       error
	filesErr  error
	reads     int
	fileReads int
	// open is what a listing of open pull requests shows.
	open      []Candidate
	listErr   error
	listReads int
}

func (f *fakePRs) PullRequest(_ context.Context, repo string, n int) (PullRequest, error) {
	f.reads++
	if f.err != nil {
		return PullRequest{}, f.err
	}
	pr, ok := f.prs[fmt.Sprintf("%s#%d", repo, n)]
	if !ok {
		return PullRequest{}, ErrPullRequestNotFound
	}
	pr.Files, pr.FilesComplete = nil, false // a state read lists no files
	return pr, nil
}

func (f *fakePRs) ChangedFiles(_ context.Context, repo string, n int) (ChangedFiles, error) {
	f.fileReads++
	if f.filesErr != nil {
		return ChangedFiles{}, f.filesErr
	}
	pr, ok := f.prs[fmt.Sprintf("%s#%d", repo, n)]
	if !ok {
		return ChangedFiles{}, ErrPullRequestNotFound
	}
	return ChangedFiles{Names: pr.Files, Complete: pr.FilesComplete}, nil
}

type fakeHosts struct{ err error }

func (f *fakeHosts) SoleConnector(context.Context, string) error { return f.err }

func (f *fakePRs) OpenPullRequests(_ context.Context, repo string) (OpenPullRequests, error) {
	f.listReads++
	if f.listErr != nil {
		return OpenPullRequests{}, f.listErr
	}
	out := OpenPullRequests{Complete: true}
	for _, c := range f.open {
		if c.BaseRepo == repo {
			out.List = append(out.List, c)
		}
	}
	return out, nil
}

type fakeExecutions struct {
	props []agentwork.Proposal
	err   error
}

func (f *fakeExecutions) ExecutedSince(context.Context, time.Time, int) ([]agentwork.Proposal, error) {
	return f.props, f.err
}

type fakeApprovers struct {
	users map[string]auth.User
}

func (f *fakeApprovers) GetUserByID(_ context.Context, id string) (auth.User, error) {
	u, ok := f.users[id]
	if !ok {
		return auth.User{}, errBoom
	}
	return u, nil
}

type fakeStore struct {
	links    []Link
	polls    map[string]int
	failMark error
	stopped  int

	tags       []Tag
	scanned    map[string]int
	refused    map[string]bool
	precedents []Precedent
	precErr    error
	creds      map[string]CredentialState
	credErr    error
}

// InsertLink models the table: linking the same pull request to the same
// finding again returns the row there, and a proposal covers one pull request.
func (f *fakeStore) InsertLink(_ context.Context, l Link, now time.Time) (Link, error) {
	for _, x := range f.links {
		if x.FindingID == l.FindingID && x.Repo == l.Repo && x.Number == l.Number {
			return x, nil
		}
		if l.ProposalID != "" && x.ProposalID == l.ProposalID {
			return Link{}, ErrProposalUsed
		}
	}
	l.ID, l.CreatedAt = fmt.Sprintf("link-%d", len(f.links)+1), now
	f.links = append(f.links, l)
	return l, nil
}

func (f *fakeStore) CountLinks(_ context.Context, findingID string) (int, error) {
	n := 0
	for _, l := range f.links {
		if l.FindingID == findingID {
			n++
		}
	}
	return n, nil
}

func (f *fakeStore) LinksForFinding(_ context.Context, findingID string) ([]Link, error) {
	var out []Link
	for _, l := range f.links {
		if l.FindingID == findingID {
			out = append(out, l)
		}
	}
	return out, nil
}

func (f *fakeStore) LinksToTrack(_ context.Context, since time.Time, limit int) ([]Link, error) {
	var out []Link
	for _, l := range f.links {
		if l.CreatedAt.After(since) && (l.State == PROpen || l.State == PRClosed || (l.State == PRMerged && l.Outcome != OutcomeFixed)) {
			out = append(out, l)
		}
	}
	slices.SortStableFunc(out, func(a, b Link) int { return a.LastPolled.Compare(b.LastPolled) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (f *fakeStore) RecordFiles(_ context.Context, id string, files []string, complete bool) error {
	if l := f.at(id); l != nil {
		l.Files, l.FilesComplete = files, complete
	}
	return nil
}

func (f *fakeStore) InsertTag(_ context.Context, t Tag) (Tag, error) {
	t.ID = fmt.Sprintf("tag-%d", len(f.tags)+1)
	f.tags = append(f.tags, t)
	return t, nil
}

func (f *fakeStore) ActiveTag(_ context.Context, findingID, repo, path, agent, proposalID string, now time.Time) (Tag, bool, error) {
	for _, t := range f.tags {
		if t.FindingID == findingID && t.Repo == repo && t.Path == path && t.Agent == agent && t.ProposalID == proposalID && t.ExpiresAt.After(now) && !f.consumed(t.ID) {
			return t, true, nil
		}
	}
	return Tag{}, false, nil
}

func (f *fakeStore) consumed(id string) bool {
	for i := range f.tags {
		if f.tags[i].ID == id {
			return f.tags[i].Token == ""
		}
	}
	return false
}

func (f *fakeStore) CountActiveTags(_ context.Context, findingID string, now time.Time) (int, error) {
	n := 0
	for _, t := range f.tags {
		if t.FindingID == findingID && t.Token != "" && t.ExpiresAt.After(now) {
			n++
		}
	}
	return n, nil
}

func (f *fakeStore) OutstandingTags(_ context.Context, now, _ time.Time, limit int) ([]Tag, error) {
	var out []Tag
	for _, t := range f.tags {
		if t.Token != "" && t.ExpiresAt.After(now) && !f.refused[t.ID] {
			out = append(out, t)
		}
	}
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// ConsumeTag blanks the token: a used tag is no longer outstanding.
func (f *fakeStore) ConsumeTag(_ context.Context, id string, _ time.Time) error {
	for i := range f.tags {
		if f.tags[i].ID == id {
			f.tags[i].Token = ""
		}
	}
	return nil
}

func (f *fakeStore) RefuseTag(_ context.Context, id string, _ time.Time) error {
	if f.refused == nil {
		f.refused = map[string]bool{}
	}
	f.refused[id] = true
	return nil
}

func (f *fakeStore) ScanTags(_ context.Context, ids []string, _ time.Time) error {
	if f.scanned == nil {
		f.scanned = map[string]int{}
	}
	for _, id := range ids {
		f.scanned[id]++
	}
	return nil
}

var channelRank = map[string]int{ChannelPR: 3, ChannelExecutor: 2, ChannelOutOfBand: 1}

func (f *fakeStore) RecordPrecedent(_ context.Context, p Precedent, now time.Time) error {
	if f.precErr != nil {
		return f.precErr
	}
	p.RecordedAt = now
	for i, x := range f.precedents {
		if x.FindingID == p.FindingID {
			if channelRank[p.Channel] > channelRank[x.Channel] {
				f.precedents[i] = p
			}
			return nil
		}
	}
	f.precedents = append(f.precedents, p)
	return nil
}

func (f *fakeStore) Precedents(_ context.Context, checkID string, since time.Time, limit int, scope PrecedentScope) ([]Precedent, error) {
	if f.precErr != nil {
		return nil, f.precErr
	}
	var out []Precedent
	for _, p := range f.precedents {
		if p.CheckID != checkID || !p.FixedAt.After(since) {
			continue
		}
		if scope.Limited && (p.Channel == ChannelPR || !slices.Contains(scope.Accounts, p.AccountID)) {
			continue
		}
		out = append(out, p)
	}
	slices.SortStableFunc(out, func(a, b Precedent) int { return b.FixedAt.Compare(a.FixedAt) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (f *fakeStore) PrecedentChannels(ctx context.Context, checkID string, since time.Time, scope PrecedentScope) ([]ChannelCount, error) {
	all, err := f.Precedents(ctx, checkID, since, 1000, scope)
	var out []ChannelCount
	for _, p := range all {
		i := slices.IndexFunc(out, func(c ChannelCount) bool { return c.Channel == p.Channel })
		if i < 0 {
			out = append(out, ChannelCount{Channel: p.Channel})
			i = len(out) - 1
		}
		out[i].N++
	}
	slices.SortStableFunc(out, func(a, b ChannelCount) int { return b.N - a.N })
	return out, err
}

// Credential answers from creds, keyed by principal; one not listed is gone.
func (f *fakeStore) Credential(_ context.Context, principal string) (CredentialState, error) {
	if f.credErr != nil {
		return CredentialState{}, f.credErr
	}
	c, ok := f.creds[principal]
	if !ok {
		return CredentialState{}, ErrNotFound
	}
	return c, nil
}

func (f *fakeStore) PrecedentChannelsOf(_ context.Context, ids []string) (map[string]string, error) {
	out := map[string]string{}
	for _, p := range f.precedents {
		if slices.Contains(ids, p.FindingID) {
			out[p.FindingID] = p.Channel
		}
	}
	return out, nil
}

func (f *fakeStore) StopTracking(_ context.Context, since, _ time.Time) error {
	for i := range f.links {
		l := &f.links[i]
		if !l.CreatedAt.After(since) && (l.State != PRMerged || l.Outcome == OutcomeNone) {
			l.PollError = PollErrTrackingStopped
			f.stopped++
		}
	}
	return nil
}

func (f *fakeStore) at(id string) *Link {
	for i := range f.links {
		if f.links[i].ID == id {
			return &f.links[i]
		}
	}
	return nil
}

func (f *fakeStore) RecordPoll(_ context.Context, id, state, mergeCommit string, mergedAt, now time.Time) error {
	l := f.at(id)
	if l == nil || l.State == PRMerged {
		return nil
	}
	l.State, l.MergeCommit, l.LastPolled = state, mergeCommit, now
	if l.MergedAt.IsZero() {
		l.MergedAt = mergedAt
	}
	return nil
}

func (f *fakeStore) RecordPollMark(_ context.Context, id, pollError string, now time.Time) error {
	if f.polls == nil {
		f.polls = map[string]int{}
	}
	f.polls[id]++
	if l := f.at(id); l != nil {
		l.LastPolled, l.PollError = now, pollError
	}
	return f.failMark
}

func (f *fakeStore) RecordOutcome(_ context.Context, id, outcome string, now time.Time) (bool, error) {
	l := f.at(id)
	if l == nil || l.Outcome == OutcomeFixed || l.Outcome == outcome {
		return false, nil
	}
	l.Outcome, l.OutcomeAt = outcome, now
	return true, nil
}

// world is the estate every test starts from: a security group that a repo's
// Terraform file declares, in a repo whose default branch requires a review.
type world struct {
	assets    *fakeAssets
	findings  *fakeFindings
	knowledge *fakeKnowledge
	proposals *fakeProposals
	prs       *fakePRs
	store     *fakeStore
	approvers *fakeApprovers
	hosts     *fakeHosts
	execs     *fakeExecutions
	svc       *Service
}

const (
	sgID      = "arn:aws:ec2:eu-west-1:111122223333:security-group/sg-1"
	repoName  = "acme-corp/infra"
	planPath  = "modules/net/main.tf"
	findingID = "f-1"
	checkID   = "sg-open-ssh"

	approverID        = "u-approver"
	approverAuthority = int64(3)
	ownerAuthority    = int64(5)
)

func protectedRepo(meta map[string]string) asset.Asset {
	m := map[string]string{
		"default_branch": "main", asset.MetaCodeownersFile: "absent",
	}
	for k, v := range (asset.ReviewRequirement{
		State: asset.ReviewRequired, Count: 1, Source: asset.ReviewSourceBranchProtection, AdminEnforced: asset.ReviewRequired,
		DismissesStale: true, BypassKnown: true,
	}).Metadata() {
		m[k] = v
	}
	for k, v := range meta {
		m[k] = v
	}
	return asset.Asset{ID: repoName, Type: "github_repo", Metadata: m, LastSeen: testNow.Add(-10 * time.Minute)}
}

func newWorld() *world {
	w := &world{
		assets: &fakeAssets{
			assets: map[string]asset.Asset{
				sgID:     {ID: sgID, Type: "security_group", AccountID: "111122223333", LastSeen: testNow},
				repoName: protectedRepo(nil),
			},
			fix: asset.FixLocation{Known: true, Repos: []asset.FixRepo{{Repo: repoName, Path: planPath, Confidence: "high", InInventory: true}}},
		},
		findings:  &fakeFindings{byID: map[string]finding.Finding{findingID: {ID: findingID, ResourceID: sgID, Title: "SSH open to the internet", FirstDetectedAt: testNow.Add(-30 * 24 * time.Hour), CheckID: checkID}}},
		knowledge: &fakeKnowledge{},
		proposals: &fakeProposals{byID: map[string]agentwork.Proposal{}},
		prs:       &fakePRs{prs: map[string]PullRequest{}},
		store:     &fakeStore{},
		hosts:     &fakeHosts{},
		execs:     &fakeExecutions{},
		approvers: &fakeApprovers{users: map[string]auth.User{approverID: {ID: approverID, Role: auth.RoleAdmin, AuthorityVersion: approverAuthority},
			"u-owner": {ID: "u-owner", Role: auth.RoleAdmin, AuthorityVersion: ownerAuthority},
		}},
	}
	w.store.creds = map[string]CredentialState{"key:k1": {Admin: true, AllowsLink: true}}
	w.svc = NewService(w.store, w.assets, w.findings, w.knowledge, w.proposals, w.prs, nil).WithApprovers(w.approvers).WithRepoHosts(w.hosts).WithExecutions(w.execs)
	w.svc.now = func() time.Time { return testNow }
	return w
}

func (w *world) setRepoMeta(meta map[string]string) { w.assets.assets[repoName] = protectedRepo(meta) }

func (w *world) unprotect() {
	a := protectedRepo(nil)
	a.Metadata = map[string]string{"default_branch": "main", asset.MetaCodeownersFile: "absent"}
	for k, v := range (asset.ReviewRequirement{State: asset.ReviewNotRequired, Source: asset.ReviewSourceNone, AdminEnforced: asset.ReviewUnknown}).Metadata() {
		a.Metadata[k] = v
	}
	w.assets.assets[repoName] = a
}

func declaredClaim(relation, repo, path, use string) note.KnowledgeItem {
	v, _ := json.Marshal(map[string]string{"repo": repo, "path": path})
	return note.KnowledgeItem{Relation: relation, Value: v, Use: use}
}

func groundRule(text string) note.KnowledgeItem {
	v, _ := json.Marshal(map[string]string{"text": text})
	return note.KnowledgeItem{Relation: note.RelationGroundRule, Value: v, Use: note.UseAnswer}
}

// adminAgent is an admin's API key, the credential an agent calls with.
func adminAgent() context.Context {
	ctx := auth.ContextWithUser(context.Background(), auth.User{ID: "u-owner", Email: "o@example.com", Role: auth.RoleAdmin, AuthorityVersion: ownerAuthority})
	return auth.ContextWithAPIKey(ctx, auth.APIKeyRecord{ID: "k1", UserID: "u-owner", Scope: "admin"})
}

// decidedAt is when approvedProposal was approved; pull requests open later.
var decidedAt = testNow.Add(-6 * time.Hour)

func openPR(n int, files ...string) PullRequest {
	return PullRequest{
		Repo: repoName, Number: n, HTMLURL: fmt.Sprintf("https://github.com/%s/pull/%d", repoName, n), State: "open",
		BaseRef: "main", Files: files, FilesComplete: true, CreatedAt: testNow.Add(-3 * time.Hour), Author: "fix-bot",
	}
}

func (w *world) addPR(pr PullRequest) { w.prs.prs[fmt.Sprintf("%s#%d", pr.Repo, pr.Number)] = pr }

func approvedProposal(agent string) agentwork.Proposal {
	return agentwork.Proposal{
		ID: "11111111-1111-4111-8111-111111111111", Kind: agentwork.ProposalCodeFix, Agent: agent, FindingID: findingID,
		Status: agentwork.StatusApproved, ApprovalExpiresAt: testNow.Add(time.Hour),
		DecidedByUserID: approverID, ApproverAuthority: approverAuthority, DecidedAt: decidedAt,
		Params: map[string]string{agentwork.ParamRepo: repoName, agentwork.ParamPath: planPath},
	}
}

var errBoom = errors.New("boom")
