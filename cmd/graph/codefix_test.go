package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/agentwork"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/app/codefix"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/note"
)

type fakeGitHubConnectors struct {
	collecting []string
	byID       map[string]connector.Connector
	err        error
}

func (f fakeGitHubConnectors) ConnectorsCollecting(context.Context, string) ([]string, error) {
	return f.collecting, f.err
}

func (f fakeGitHubConnectors) Get(_ context.Context, id string) (connector.Connector, error) {
	c, ok := f.byID[id]
	if !ok {
		return connector.Connector{}, errors.New("not found")
	}
	return c, nil
}

func ghConn(id, base string, enabled bool) connector.Connector {
	return connector.Connector{ID: id, Type: connector.TypeGitHub, Enabled: enabled, Config: map[string]string{"base_url": base}}
}

func TestGitHubAppConfig_OneEnabledConnectorOnly(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		f       fakeGitHubConnectors
		wantURL string
		wantErr string
	}{
		"one collector": {
			f:       fakeGitHubConnectors{collecting: []string{"a"}, byID: map[string]connector.Connector{"a": ghConn("a", "https://ghe.example.com/api/v3", true)}},
			wantURL: "https://ghe.example.com/api/v3",
		},
		"a disabled second collector is not a rival": {
			f: fakeGitHubConnectors{collecting: []string{"a", "b"}, byID: map[string]connector.Connector{
				"a": ghConn("a", "", true), "b": ghConn("b", "https://ghe.example.com/api/v3", false)}},
		},
		"another connector type is not a rival": {
			f: fakeGitHubConnectors{collecting: []string{"a", "b"}, byID: map[string]connector.Connector{
				"a": ghConn("a", "", true), "b": {ID: "b", Type: connector.TypeAWS, Enabled: true}}},
		},
		"github.com and an enterprise server both collect the repo": {
			f: fakeGitHubConnectors{collecting: []string{"a", "b"}, byID: map[string]connector.Connector{
				"a": ghConn("a", "", true), "b": ghConn("b", "https://ghe.example.com/api/v3", true)}},
			wantErr: "more than one GitHub connector",
		},
		"none collects it": {f: fakeGitHubConnectors{}, wantErr: "no enabled GitHub connector"},
		"the lookup fails": {f: fakeGitHubConnectors{err: errors.New("db down")}, wantErr: "db down"},
	} {
		t.Run(name, func(t *testing.T) {
			cfg, err := githubAppConfig(tc.f)(ctx, "acme-corp/infra")
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				require.Nil(t, cfg)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.wantURL, cfg["base_url"])
		})
	}
}

func TestRepoHosts_AmbiguityIsTheSentinelThePlanAbstainsOn(t *testing.T) {
	two := fakeGitHubConnectors{collecting: []string{"a", "b"}, byID: map[string]connector.Connector{
		"a": ghConn("a", "", true), "b": ghConn("b", "https://ghe.example.com/api/v3", true)}}
	require.ErrorIs(t, repoHosts{svc: two}.SoleConnector(context.Background(), "acme-corp/infra"), codefix.ErrAmbiguousRepo)

	one := fakeGitHubConnectors{collecting: []string{"a"}, byID: map[string]connector.Connector{"a": ghConn("a", "", true)}}
	require.NoError(t, repoHosts{svc: one}.SoleConnector(context.Background(), "acme-corp/infra"))
	err := repoHosts{svc: fakeGitHubConnectors{}}.SoleConnector(context.Background(), "acme-corp/infra")
	require.Error(t, err)
	require.NotErrorIs(t, err, codefix.ErrAmbiguousRepo)
}

// A seam codeFixService forgets to wire does not fail a build: it turns a check
// off. Each one is held here by what the service does differently with it.

type wiringAssets struct{ repoSeen time.Time }

func (w wiringAssets) GetInventory(_ context.Context, id string) (asset.Asset, error) {
	if id == "acme-corp/infra" {
		meta := map[string]string{"default_branch": "main", asset.MetaCodeownersFile: "absent"}
		for k, v := range (asset.ReviewRequirement{State: asset.ReviewNotRequired, AdminEnforced: asset.ReviewUnknown}).Metadata() {
			meta[k] = v
		}
		return asset.Asset{ID: id, Type: "github_repo", Metadata: meta, LastSeen: w.repoSeen}, nil
	}
	return asset.Asset{ID: id, Type: "security_group", LastSeen: w.repoSeen}, nil
}

func (wiringAssets) FixLocation(context.Context, asset.Asset, []string) (asset.FixLocation, error) {
	return asset.FixLocation{Known: true, Repos: []asset.FixRepo{{Repo: "acme-corp/infra", Path: "main.tf", Confidence: "high", InInventory: true}}}, nil
}

type wiringFindings struct{}

func (wiringFindings) Get(context.Context, string) (finding.Finding, error) {
	return finding.Finding{ID: "f-1", ResourceID: "sg-1", CheckID: "sg-open-ssh"}, nil
}
func (wiringFindings) ByIDs(context.Context, []string) ([]finding.Finding, error) { return nil, nil }

type wiringKnowledge struct{}

func (wiringKnowledge) KnowledgeFor(context.Context, string, string, []note.RepoCandidate) (*note.Knowledge, error) {
	return &note.Knowledge{Known: true}, nil
}

type wiringProposals struct{ p agentwork.Proposal }

func (w wiringProposals) Get(context.Context, string) (agentwork.Proposal, error) { return w.p, nil }

type wiringExecutions struct{ err error }

func (w wiringExecutions) ExecutedSince(context.Context, time.Time, int) ([]agentwork.Proposal, error) {
	return nil, w.err
}

type wiringApprovers struct{}

func (wiringApprovers) GetUserByID(_ context.Context, id string) (auth.User, error) {
	return auth.User{ID: id, Role: auth.RoleAdmin, AuthorityVersion: 3}, nil
}

func wiringDeps(connectors githubConnectors) codeFixDeps {
	return codeFixDeps{
		Pool: nil, Assets: wiringAssets{repoSeen: time.Now().Add(-30 * time.Hour)}, Findings: wiringFindings{}, Knowledge: wiringKnowledge{},
		Proposals: wiringProposals{}, Executions: wiringExecutions{err: errors.New("source read")}, Approvers: wiringApprovers{},
		Connectors: connectors, SyncInterval: 24 * time.Hour,
	}
}

func oneGitHub() fakeGitHubConnectors {
	return fakeGitHubConnectors{collecting: []string{"a"}, byID: map[string]connector.Connector{"a": ghConn("a", "", true)}}
}

func TestCodeFixService_WiresTheSeamsItGatesOn(t *testing.T) {
	ctx := context.Background()

	t.Run("the repo host check", func(t *testing.T) {
		plan, err := codeFixService(wiringDeps(oneGitHub())).Plan(ctx, codefix.Subject{FindingID: "f-1"})
		require.NoError(t, err)
		require.False(t, plan.Abstain, "one connector collects the repo, so the plan stands: %s", plan.Reason)

		two := fakeGitHubConnectors{collecting: []string{"a", "b"}, byID: map[string]connector.Connector{
			"a": ghConn("a", "", true), "b": ghConn("b", "https://ghe.example.com/api/v3", true)}}
		plan, err = codeFixService(wiringDeps(two)).Plan(ctx, codefix.Subject{FindingID: "f-1"})
		require.NoError(t, err)
		require.True(t, plan.Abstain, "without WithRepoHosts the same repo on two hosts would be planned")
		require.Contains(t, plan.Reason, "more than one")
	})

	t.Run("the sync interval", func(t *testing.T) {
		// The repo was last seen 30h ago: stale at the 20h default, fresh at 24h.
		plan, err := codeFixService(wiringDeps(oneGitHub())).Plan(ctx, codefix.Subject{FindingID: "f-1"})
		require.NoError(t, err)
		require.Equal(t, "main", plan.DefaultBranch, "a configured sync interval widens the bound")

		d := wiringDeps(oneGitHub())
		d.SyncInterval = 0
		plan, err = codeFixService(d).Plan(ctx, codefix.Subject{FindingID: "f-1"})
		require.NoError(t, err)
		require.Empty(t, plan.DefaultBranch, "and the default is narrower")
	})

	t.Run("the approver lookup and the proposals", func(t *testing.T) {
		admin := auth.ContextWithAPIKey(auth.ContextWithUser(ctx, auth.User{ID: "u-owner", Role: auth.RoleAdmin, AuthorityVersion: 5}), auth.APIKeyRecord{ID: "k1"})
		d := wiringDeps(oneGitHub())
		d.Proposals = wiringProposals{p: agentwork.Proposal{
			ID: "11111111-1111-4111-8111-111111111111", Kind: agentwork.ProposalCodeFix, Agent: "key:k1", FindingID: "f-1",
			Status: agentwork.StatusApproved, ApprovalExpiresAt: time.Now().Add(time.Hour), DecidedByUserID: "u-approver", ApproverAuthority: 3,
			Params: map[string]string{agentwork.ParamRepo: "acme-corp/infra", agentwork.ParamPath: "main.tf"},
		}}
		req := codefix.LinkRequest{PRURL: "https://github.com/acme-corp/infra/pull/7", ProposalID: "11111111-1111-4111-8111-111111111111"}
		_, err := codeFixService(d).Link(admin, req)
		require.ErrorIs(t, err, codefix.ErrUnreadable, "with the approver found the link goes on to read the pull request")

		d.Approvers = nil
		_, err = codeFixService(d).Link(admin, req)
		require.ErrorIs(t, err, codefix.ErrRefused, "without it an approval cannot be checked")
		require.Contains(t, err.Error(), "approver lookup")
	})

	t.Run("the executions", func(t *testing.T) {
		_, err := codeFixService(wiringDeps(oneGitHub())).RecordExecutorFixes(ctx)
		require.ErrorContains(t, err, "source read", "executions are read")

		d := wiringDeps(oneGitHub())
		d.Executions = nil
		n, err := codeFixService(d).RecordExecutorFixes(ctx)
		require.NoError(t, err)
		require.Zero(t, n)
	})
}
