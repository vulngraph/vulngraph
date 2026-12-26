package govern

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/reasoncache"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// A cluster's blast radius is a max over its findings, so one floor anywhere
// makes the max a floor too: the approval payload says so (OR, not AND), and
// a cluster with no floor says false.
func TestResolve_ApprovalPayloadCarriesBlastRadiusLowerBound(t *testing.T) {
	resolve := func(entries []reasoncache.Entry) *fakeApprovalNotifier {
		notifier := &fakeApprovalNotifier{}
		finds := fakeFindings{byID: map[string]finding.Finding{
			"f1": {ID: "f1", CheckID: "aws-privesc-16", ResourceID: "u1"},
			"f2": {ID: "f2", CheckID: "aws-privesc-16", ResourceID: "u2"},
		}}
		s := svc(&fakeVerdicts{}, fakePending{entries: entries}, finds, &fakeOutcomes{}, &fakeAudit{}).WithApprovalNotifier(notifier)
		require.NoError(t, resolveShown(s, ResolveInput{
			FindingIDs: []string{"f1", "f2"}, ActionClass: "modify", Verdict: VerdictApproved, Actor: "gov@x.example",
		}))
		return notifier
	}
	exact := reasoncache.Entry{FindingID: "f1", ActionClass: "modify", Summary: "s", ConfidenceBand: "high", BlastRadius: 12, BlastRadiusKnown: true}
	floor := reasoncache.Entry{FindingID: "f2", ActionClass: "modify", Summary: "s", ConfidenceBand: "high", BlastRadius: 1, BlastRadiusKnown: true, BlastRadiusLowerBound: true}

	got := resolve([]reasoncache.Entry{exact, floor}).got
	require.Equal(t, 12, got.BlastRadius)
	require.True(t, got.BlastRadiusLowerBound, "the floored finding may reach more than the max")

	exact2 := exact
	exact2.FindingID = "f2"
	require.False(t, resolve([]reasoncache.Entry{exact, exact2}).got.BlastRadiusLowerBound)
}

// The queue card reads the same OR over the cluster.
func TestClusterQueue_BlastRadiusLowerBound(t *testing.T) {
	byID := map[string]finding.Finding{
		"f1": {ID: "f1", CheckID: "aws-privesc-16", ResourceID: "u1"},
		"f2": {ID: "f2", CheckID: "aws-privesc-16", ResourceID: "u2"},
	}
	items, _ := clusterQueue([]reasoncache.Entry{
		{FindingID: "f1", ActionClass: "modify", BlastRadius: 12, BlastRadiusKnown: true},
		{FindingID: "f2", ActionClass: "modify", BlastRadius: 1, BlastRadiusKnown: true, BlastRadiusLowerBound: true},
	}, byID)
	require.Len(t, items, 1)
	require.Equal(t, 12, items[0].BlastRadius)
	require.True(t, items[0].BlastRadiusKnown)
	require.True(t, items[0].BlastRadiusLowerBound)
}

// A decision recorded before the repository's CI graph stopped counting as an
// IaC declaration's or a code finding's blast radius carried that reach as
// known: iac-docker-pipe-to-shell|modify read 140 known. The queue card and
// the approval payload read it unmeasured; a finding in the CI itself keeps
// its count.
func TestClusterQueue_RecordedRepoBlastIsNotKnown(t *testing.T) {
	declared := finding.Finding{ID: "f1", Source: "iac", CheckID: "iac-docker-pipe-to-shell",
		ResourceID: "example-org/example-repo", ResourceType: "github_repo",
		Metadata: map[string]string{"iac_file": "docker/Dockerfile"}}
	workflow := finding.Finding{ID: "f2", Source: "ghas_code_scanning", CheckID: "actions/code-injection/critical",
		ResourceID: "example-org/example-repo", ResourceType: "github_repo"}
	recorded := func(id string) reasoncache.Entry {
		return reasoncache.Entry{FindingID: id, ActionClass: "modify", Summary: "s", ConfidenceBand: "high",
			BlastRadius: 140, BlastRadiusKnown: true, BlastRadiusLowerBound: true}
	}

	items, _ := clusterQueue([]reasoncache.Entry{recorded("f1")}, map[string]finding.Finding{"f1": declared})
	require.Len(t, items, 1)
	require.Zero(t, items[0].BlastRadius)
	require.False(t, items[0].BlastRadiusKnown)
	require.False(t, items[0].BlastRadiusLowerBound)

	items, _ = clusterQueue([]reasoncache.Entry{recorded("f2")}, map[string]finding.Finding{"f2": workflow})
	require.Equal(t, 140, items[0].BlastRadius)
	require.True(t, items[0].BlastRadiusKnown)

	p := approvalPayload(ResolveInput{}, "k", "modify", []reasoncache.Entry{recorded("f1")}, []finding.Finding{declared}, time.Now())
	require.Zero(t, p.BlastRadius)
	require.False(t, p.BlastRadiusKnown)
}

// The approval email is the human-authorization surface: a floor reads "at
// least N" with what is not modelled, never a bare count.
func TestBlastRadiusText_LowerBound(t *testing.T) {
	require.Equal(t, "3", blastRadiusText(approvalRequest{BlastRadius: 3, BlastRadiusKnown: true}))
	got := blastRadiusText(approvalRequest{BlastRadius: 1, BlastRadiusKnown: true, BlastRadiusLowerBound: true})
	require.True(t, strings.HasPrefix(got, "at least 1 (a lower bound: "), got)
	require.Contains(t, blastRadiusText(approvalRequest{BlastRadius: 0, BlastRadiusLowerBound: true}), "unmeasured")
	// A floor is named for what made it one: an AWS identity's grants, or the
	// walk's budget for a count cut there.
	require.Contains(t, got, graphschema.BlastLowerBoundNote)
	capped := blastRadiusText(approvalRequest{BlastRadius: graphschema.BlastNodeBudget, BlastRadiusKnown: true, BlastRadiusLowerBound: true})
	require.Contains(t, capped, graphschema.BlastBudgetNote)
	require.NotContains(t, capped, "AWS identity")
	// A decision that recorded its reason is named by it: an IAM floor below
	// the budget, or a cut walk that also held an AWS identity, both named.
	iam := blastRadiusText(approvalRequest{BlastRadius: 12, BlastRadiusKnown: true, BlastRadiusLowerBound: true,
		BlastRadiusLowerBoundReason: graphschema.BlastLowerBoundNote})
	require.Contains(t, iam, graphschema.BlastLowerBoundNote)
	require.NotContains(t, iam, graphschema.BlastBudgetNote)
	dual := blastRadiusText(approvalRequest{BlastRadius: graphschema.BlastNodeBudget, BlastRadiusKnown: true, BlastRadiusLowerBound: true,
		BlastRadiusLowerBoundReason: graphschema.BlastFloorReason(true, graphschema.BlastLowerBoundNote)})
	require.Contains(t, dual, graphschema.BlastBudgetNote)
	require.Contains(t, dual, graphschema.BlastIdentityAlsoNote)
}
