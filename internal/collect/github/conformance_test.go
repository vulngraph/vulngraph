package github

import (
	"context"
	"fmt"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/internal/invariants/conformance"
)

// The GitHub collector under the conformance kit
// (internal/invariants/conformance): the App's token exchange, the
// installation's listing and each repository's SBOM against the kit's
// GitHub protocol fixture, with each fault class on each.

type githubConformance struct {
	fixture *conformance.GitHub
	faulty  *conformance.Faulty
	srv     *httptest.Server
}

func newGitHubConformance(t *testing.T, repos int) *githubConformance {
	t.Helper()
	fx := &conformance.GitHub{}
	var list []conformance.GitHubRepo
	for i := range repos {
		list = append(list, conformance.GitHubRepo{Name: fmt.Sprintf("acme/repo%02d", i), Packages: i % 3})
	}
	fx.SetRepos(list...)
	k := &githubConformance{fixture: fx, faulty: &conformance.Faulty{Next: fx, Proto: conformance.GitHubProtocol{}, Hold: time.Minute}}
	k.srv = httptest.NewTLSServer(k.faulty)
	t.Cleanup(k.srv.Close)
	return k
}

func (k *githubConformance) collect(t *testing.T, budget time.Duration) collect.Result {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	res, err := newTestCollector(k.srv).Collect(ctx, validConfig(t))
	require.NoError(t, err)
	return res
}

func TestConformance_GitHubFaults(t *testing.T) {
	k := newGitHubConformance(t, 3)
	clean := k.collect(t, time.Minute)
	require.False(t, clean.Partial, "the fixture reads clean: %q", clean.PartialReasons)
	conformance.Expect(t, "CK:github claims", conformance.Claims(clean, false))
	repos := conformance.Target{Family: "github:repos", Scope: testInstallation, Types: []string{"github_repo"}}
	sbom := conformance.Target{Family: "github:sbom", Scope: "acme/repo01", Types: []string{"package"}}
	for _, c := range []struct {
		op     string
		scope  string
		target conformance.Target
	}{
		{conformance.OpGitHubRepos, "", repos},
		{conformance.OpGitHubSBOM, "acme/repo01", sbom},
	} {
		for _, class := range []conformance.Class{conformance.Forbidden, conformance.Throttle, conformance.ServerError, conformance.CutPage, conformance.Timeout} {
			fault := conformance.Fault{Class: class, Op: c.op, Scope: c.scope}
			budget := time.Minute
			if class == conformance.Timeout {
				budget = 3 * time.Second
			}
			k.faulty.Set(fault)
			ctx, cancel := context.WithTimeout(context.Background(), budget)
			res, err := newTestCollector(k.srv).Collect(ctx, validConfig(t))
			cancel()
			require.Positivef(t, k.faulty.Hits(class), "the %s on %s was never served", class, c.op)
			id := "CK:github " + string(class) + " " + c.target.Family
			if err != nil {
				// A sweep that failed retires nothing and claims nothing: the
				// sync records the error. That is the contract too.
				conformance.Expect(t, id, nil)
				continue
			}
			conformance.Expect(t, id, conformance.Faulted(clean, res, c.target, class))
			conformance.Expect(t, "CK:github claims "+string(class)+" "+c.target.Family, conformance.Claims(res, false))
		}
	}
	k.faulty.Set()
}

// The ADR 117 unit contract for the installation unit and its repository
// batches, and a batch whose own listing dropped a repository the plan
// listed.
func TestConformance_GitHubUnits(t *testing.T) {
	k := newGitHubConformance(t, repoBatchSize+5)
	c := newTestCollector(k.srv)
	ctx := context.Background()
	plan, err := c.PlanScopes(ctx, validConfig(t))
	require.NoError(t, err)
	require.Len(t, plan, 3, "the installation unit and two batches")
	read := func(u []string) collect.Part {
		p, err := c.CollectScopes(ctx, validConfig(t), u)
		require.NoError(t, err)
		return spooledPart(t, p)
	}
	var parts []collect.Part
	for _, u := range plan {
		parts = append(parts, read(u))
	}
	whole, err := c.Join(ctx, nil, parts, nil)
	require.NoError(t, err)
	require.False(t, whole.Partial, "%q", whole.PartialReasons)

	identity := func(s string) string { return s }
	installationWide := func(claim string) bool { return strings.HasPrefix(claim, testInstallation+"/") }
	for i, u := range plan {
		rest := slices.Delete(slices.Clone(parts), i, i+1)
		joined, err := c.Join(ctx, nil, rest, u)
		require.NoError(t, err)
		conformance.Expect(t, fmt.Sprintf("CK:github unit failed %d", i), conformance.UnitFailed(whole, joined, conformance.Unit(u), identity, installationWide))
	}

	// Two batches faulted for different reasons: the run's note names both.
	k.faulty.Set(conformance.Fault{Class: conformance.Forbidden, Op: conformance.OpGitHubSBOM, Scope: plan[1][0]},
		conformance.Fault{Class: conformance.ServerError, Op: conformance.OpGitHubSBOM, Scope: plan[2][0]})
	faulted := []collect.Part{parts[0], read(plan[1]), read(plan[2])}
	k.faulty.Set()
	joined, err := c.Join(ctx, nil, faulted, nil)
	require.NoError(t, err)
	conformance.Expect(t, "CK:github run note", conformance.RunNote(faulted, joined))

	// A batch retried after a failed attempt counts once.
	retried := []collect.Part{parts[0], read(plan[1]), parts[2]}
	joinedRetry, err := c.Join(ctx, nil, retried, nil)
	require.NoError(t, err)
	conformance.Expect(t, "CK:github retry", conformance.Retried(whole, joinedRetry))

	// The batch's own listing no longer returns a repository the plan
	// listed: it is unread, never gone, and the installation's listings are
	// not claimed.
	dropped := plan[2][0]
	k.fixture.Unlist(dropped, 0)
	drift := []collect.Part{parts[0], parts[1], read(plan[2])}
	k.fixture.Relist()
	joinedDrift, err := c.Join(ctx, nil, drift, nil)
	require.NoError(t, err)
	v := conformance.Faulted(whole, joinedDrift, conformance.Target{Family: "github:repos", Scope: testInstallation, Types: []string{"github_repo"}}, conformance.ServerError)
	if !slices.Contains(joinedDrift.UnreadScopes, dropped) {
		v = append(v, conformance.Violation{Rule: conformance.RuleUnitScope, Detail: dropped + ", dropped by its batch's listing, is not unread"})
	}
	if joinedDrift.BudgetOnly {
		v = append(v, conformance.Violation{Rule: conformance.RuleUnitScope, Detail: "a listing that dropped a repository reads as a budget"})
	}
	conformance.Expect(t, "CK:github batch dropped a listed repository", v)
}
