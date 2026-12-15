package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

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

// codeFixService builds the code-fix service. knowledge, proposals and
// approvers may be nil where only tracking runs (the worker): planning and
// linking are served by the serve pod. syncInterval is the GitHub sync interval.
func codeFixService(pool *pgxpool.Pool, assets codefix.Assets, findings codefix.Findings, knowledge codefix.Knowledge,
	proposals codefix.Proposals, approvers codefix.Approvers, connectorSvc *connector.Service, syncInterval time.Duration, tagKeys []string) *codefix.Service {
	reader := pullRequestReader{r: collectgithub.NewPullRequestReader(githubAppConfig(connectorSvc))}
	return codefix.NewService(codefix.NewPGRepo(pool), assets, findings, knowledge, proposals, reader, tagKeys).
		WithApprovers(approvers).WithRepoHosts(repoHosts{svc: connectorSvc}).WithSyncInterval(syncInterval)
}
