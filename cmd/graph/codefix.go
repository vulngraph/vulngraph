package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vulngraph/vulngraph/internal/app/agentwork"
	"github.com/vulngraph/vulngraph/internal/app/codefix"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	collectgithub "github.com/vulngraph/vulngraph/internal/collect/github"
)

// githubConnectors is the part of the connector service the pull request read
// needs.
type githubConnectors interface {
	ConnectorsCollecting(ctx context.Context, assetID string) ([]string, error)
	Get(ctx context.Context, id string) (connector.Connector, error)
}

// soleGitHubConnector finds the one enabled GitHub connector that collects
// repo, the App a pull request of that repo is read with (ADR 107). A repo no
// connector collects has no pull request Vulngraph can read. A repo that two
// enabled GitHub connectors collect (the same owner/name on github.com and on a
// GitHub Enterprise server, say) is ambiguous: which one the review rule came
// from is not known, so it fails with codefix.ErrAmbiguousRepo rather than ask
// the wrong host.
func soleGitHubConnector(ctx context.Context, connectorSvc githubConnectors, repo string) (connector.Connector, error) {
	ids, err := connectorSvc.ConnectorsCollecting(ctx, repo)
	if err != nil {
		return connector.Connector{}, fmt.Errorf("connectors collecting %s: %w", repo, err)
	}
	var found *connector.Connector
	for _, id := range ids {
		c, err := connectorSvc.Get(ctx, id)
		if err != nil {
			return connector.Connector{}, fmt.Errorf("connector %s: %w", id, err)
		}
		if c.Type != connector.TypeGitHub || !c.Enabled {
			continue
		}
		if found != nil {
			return connector.Connector{}, fmt.Errorf("%w: %s", codefix.ErrAmbiguousRepo, repo)
		}
		found = &c
	}
	if found == nil {
		return connector.Connector{}, fmt.Errorf("no enabled GitHub connector collects %s", repo)
	}
	return *found, nil
}

// githubAppConfig is the pull request reader's connector lookup: the sole
// connector's decrypted config.
func githubAppConfig(connectorSvc githubConnectors) collectgithub.AppConfigFunc {
	return func(ctx context.Context, repo string) (map[string]string, error) {
		c, err := soleGitHubConnector(ctx, connectorSvc, repo)
		if err != nil {
			return nil, err
		}
		return c.Config, nil
	}
}

// repoHosts answers codefix's question of which connector a repo is on.
type repoHosts struct{ svc githubConnectors }

func (h repoHosts) SoleConnector(ctx context.Context, repo string) error {
	_, err := soleGitHubConnector(ctx, h.svc, repo)
	return err
}

// pullRequestReader adapts the GitHub reader to the code-fix domain's view.
type pullRequestReader struct {
	r *collectgithub.PullRequestReader
}

func (p pullRequestReader) PullRequest(ctx context.Context, repo string, number int) (codefix.PullRequest, error) {
	pr, err := p.r.PullRequest(ctx, repo, number)
	if errors.Is(err, collectgithub.ErrPullRequestNotFound) {
		return codefix.PullRequest{}, codefix.ErrPullRequestNotFound
	}
	if err != nil {
		return codefix.PullRequest{}, fmt.Errorf("%w: %w", codefix.ErrUnreadable, err)
	}
	return codefix.PullRequest{
		Repo: pr.Repo, Number: pr.Number, HTMLURL: pr.HTMLURL, State: pr.State, Merged: pr.Merged, MergeCommit: pr.MergeCommit,
		MergedAt: pr.MergedAt, CreatedAt: pr.CreatedAt, Author: pr.Author, BaseRef: pr.BaseRef,
	}, nil
}

func (p pullRequestReader) ChangedFiles(ctx context.Context, repo string, number int) (codefix.ChangedFiles, error) {
	files, err := p.r.ChangedFiles(ctx, repo, number)
	if errors.Is(err, collectgithub.ErrPullRequestNotFound) {
		return codefix.ChangedFiles{}, codefix.ErrPullRequestNotFound
	}
	if err != nil {
		return codefix.ChangedFiles{}, fmt.Errorf("%w: %w", codefix.ErrUnreadable, err)
	}
	return codefix.ChangedFiles{Names: files.Names, Complete: files.Complete}, nil
}

func (p pullRequestReader) OpenPullRequests(ctx context.Context, repo string) (codefix.OpenPullRequests, error) {
	cands, complete, err := p.r.OpenPullRequests(ctx, repo)
	if err != nil {
		return codefix.OpenPullRequests{}, fmt.Errorf("%w: %w", codefix.ErrUnreadable, err)
	}
	out := codefix.OpenPullRequests{List: make([]codefix.Candidate, len(cands)), Complete: complete}
	for i, c := range cands {
		out.List[i] = codefix.Candidate{Number: c.Number, HTMLURL: c.HTMLURL, BaseRepo: c.BaseRepo, HeadRepo: c.HeadRepo, HeadRef: c.HeadRef, Body: c.Body}
	}
	return out, nil
}

// workerProposals reads proposals straight from their table, with no caller:
// tracking runs in a worker, where no one is signed in. It is a reader of
// agentwork's rows and changes none.
type workerProposals struct{ repo *agentwork.PGRepo }

func (w workerProposals) Get(ctx context.Context, id string) (agentwork.Proposal, error) {
	p, err := w.repo.GetProposal(ctx, id)
	if err != nil {
		return agentwork.Proposal{}, fmt.Errorf("proposal %s: %w", id, err)
	}
	return p, nil
}

// ExecutedSince lists the proposals executed since a time, newest first.
func (w workerProposals) ExecutedSince(ctx context.Context, since time.Time, limit int) ([]agentwork.Proposal, error) {
	all, err := w.repo.ListProposals(ctx, agentwork.ProposalFilter{Statuses: []string{agentwork.StatusExecuted}, Limit: limit})
	if err != nil {
		return nil, fmt.Errorf("executed proposals: %w", err)
	}
	out := all[:0:0]
	for _, p := range all {
		if p.ExecutedAt.After(since) {
			out = append(out, p)
		}
	}
	return out, nil
}

// codeFixDeps is what the code-fix service is built from. Knowledge, Proposals,
// Executions and Approvers may be nil where the pod does not need them: the
// serve pod plans and links, the worker tracks and discovers.
type codeFixDeps struct {
	Pool         *pgxpool.Pool
	Assets       codefix.Assets
	Findings     codefix.Findings
	Knowledge    codefix.Knowledge
	Proposals    codefix.Proposals
	Executions   codefix.Executions
	Approvers    codefix.Approvers
	Connectors   githubConnectors
	SyncInterval time.Duration
	TagKeys      []string
}

// codeFixService builds the code-fix service. Every seam it gates on is wired
// here, and TestCodeFixService_WiresTheSeamsItGatesOn holds each to it: a seam
// left out would not fail a build, it would quietly turn a check off.
func codeFixService(d codeFixDeps) *codefix.Service {
	reader := pullRequestReader{r: collectgithub.NewPullRequestReader(githubAppConfig(d.Connectors))}
	return codefix.NewService(codefix.NewPGRepo(d.Pool), d.Assets, d.Findings, d.Knowledge, d.Proposals, reader, d.TagKeys).
		WithApprovers(d.Approvers).WithRepoHosts(repoHosts{svc: d.Connectors}).WithExecutions(d.Executions).WithSyncInterval(d.SyncInterval)
}
