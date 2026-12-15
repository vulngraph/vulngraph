package main

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vulngraph/vulngraph/internal/app/codefix"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	collectgithub "github.com/vulngraph/vulngraph/internal/collect/github"
)

// githubAppConfig finds the decrypted config of the enabled GitHub connector
// that collects repo, the App a pull request of that repo is read with (ADR
// 107). A repo no connector collects has no pull request Vulngraph can read.
func githubAppConfig(connectorSvc *connector.Service) collectgithub.AppConfigFunc {
	return func(ctx context.Context, repo string) (map[string]string, error) {
		ids, err := connectorSvc.ConnectorsCollecting(ctx, repo)
		if err != nil {
			return nil, fmt.Errorf("connectors collecting %s: %w", repo, err)
		}
		for _, id := range ids {
			c, err := connectorSvc.Get(ctx, id)
			if err != nil {
				return nil, fmt.Errorf("connector %s: %w", id, err)
			}
			if c.Type == connector.TypeGitHub && c.Enabled {
				return c.Config, nil
			}
		}
		return nil, fmt.Errorf("no enabled GitHub connector collects %s", repo)
	}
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
		MergedAt: pr.MergedAt, BaseRef: pr.BaseRef, Files: pr.Files, FilesComplete: pr.FilesComplete,
	}, nil
}

// codeFixService builds the code-fix service. knowledge and proposals may be
// nil where only tracking runs (the worker): planning and linking are served
// by the serve pod.
func codeFixService(pool *pgxpool.Pool, assets codefix.Assets, findings codefix.Findings, knowledge codefix.Knowledge,
	proposals codefix.Proposals, connectorSvc *connector.Service, tagKeys []string) *codefix.Service {
	reader := pullRequestReader{r: collectgithub.NewPullRequestReader(githubAppConfig(connectorSvc))}
	return codefix.NewService(codefix.NewPGRepo(pool), assets, findings, knowledge, proposals, reader, tagKeys)
}
