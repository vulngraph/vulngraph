package enrich

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// countingChecks counts CrossCluster's reads: one check at a time, or batched.
type countingChecks struct {
	fakeFindings
	batchErr error

	mu             sync.Mutex
	single, multis int
}

func (c *countingChecks) CountByCheckID(ctx context.Context, source, checkID string) (int, error) {
	c.mu.Lock()
	c.single++
	c.mu.Unlock()
	return c.fakeFindings.CountByCheckID(ctx, source, checkID)
}

// batchChecks is countingChecks with the batched count asset.Service's
// finding counterpart (finding.Service) offers.
type batchChecks struct{ *countingChecks }

func (c batchChecks) CountsByCheckIDs(ctx context.Context, source string, checkIDs []string) (map[string]int, error) {
	c.mu.Lock()
	c.multis++
	c.mu.Unlock()
	if c.batchErr != nil {
		return nil, c.batchErr
	}
	out := map[string]int{}
	for _, id := range checkIDs {
		out[id], _ = c.fakeFindings.CountByCheckID(ctx, source, id)
	}
	return out, nil
}

// checkPage is n findings on each of m checks, each check failing on four
// resources (systemic).
func checkPage(m, n int) (rows, all []finding.Finding) {
	for c := range m {
		check := fmt.Sprintf("aws-check-%02d", c)
		for r := range 4 {
			all = append(all, finding.Finding{Source: "cspm", CheckID: check, ResourceID: fmt.Sprintf("r-%d", r)})
		}
		for i := range n {
			rows = append(rows, finding.Finding{ID: fmt.Sprintf("f-%02d-%d", c, i), Source: "cspm", Type: "misconfiguration",
				Severity: finding.SeverityMedium, CheckID: check, ResourceID: fmt.Sprintf("r-%d", i)})
		}
	}
	return rows, all
}

func enrichPage(t *testing.T, sources []Source, rows []finding.Finding) []Score {
	t.Helper()
	svc := NewService(&fakeFindingWriter{}, &batchSignalFake{}, sources)
	scores, err := svc.EnrichBatch(context.Background(), rows)
	require.NoError(t, err)
	for i := range scores {
		scores[i] = normalizeScore(scores[i])
	}
	return scores
}

// CrossCluster counts every check of a page in one read, not one read per
// check, and scores exactly as counting each alone.
func TestCrossCluster_PageCountsItsChecksAtOnce(t *testing.T) {
	rows, all := checkPage(12, 3)
	alone := &countingChecks{fakeFindings: fakeFindings{all: all}}
	want := enrichPage(t, []Source{BaseSeverity{}, &CrossCluster{Findings: alone}}, rows)
	assert.Equal(t, 12, alone.single, "alone, every check is counted on its own")

	paged := &countingChecks{fakeFindings: fakeFindings{all: all}}
	got := enrichPage(t, []Source{BaseSeverity{}, &CrossCluster{Findings: batchChecks{paged}}}, rows)
	assert.Equal(t, want, got, "the page count changes no score")
	assert.Equal(t, 1, paged.multis, "one count read for the page")
	assert.Zero(t, paged.single, "no check is counted on its own")
}

// A failed page count caches nothing: each check is then counted by its own
// finding, so a failure stays that finding's unmeasured source, never a 0.
func TestCrossCluster_FailedPageCountIsNotAZero(t *testing.T) {
	rows, all := checkPage(4, 2)
	want := enrichPage(t, []Source{BaseSeverity{}, &CrossCluster{Findings: &countingChecks{fakeFindings: fakeFindings{all: all}}}}, rows)
	paged := &countingChecks{fakeFindings: fakeFindings{all: all}, batchErr: errors.New("clickhouse: timeout")}
	got := enrichPage(t, []Source{BaseSeverity{}, &CrossCluster{Findings: batchChecks{paged}}}, rows)
	assert.Equal(t, want, got)
	assert.Equal(t, 4, paged.single, "each check is counted by its own finding")
}

// identityPage is privilege-escalation findings on m roles, each role
// federated into by its own humans, one of whom lacks MFA.
func identityPage(e *pageEstate, m int) []finding.Finding {
	var rows []finding.Finding
	for r := range m {
		role := fmt.Sprintf("role-%02d", r)
		e.rows[role] = asset.Asset{ID: role, Type: "iam_role", AccountID: "1"}
		for h := range 2 {
			human := fmt.Sprintf("human-%02d-%d", r, h)
			e.rows[human] = asset.Asset{ID: human, Type: "human_identity", Metadata: map[string]string{"mfa_enabled": fmt.Sprint(h == 0 || r%2 == 0)}}
			e.into[role] = append(e.into[role], asset.Edge{SrcID: human, SrcType: "human_identity", DstID: role, EdgeType: "federated_access"})
		}
		for i := range 2 {
			rows = append(rows, finding.Finding{ID: fmt.Sprintf("f-%02d-%d", r, i), Source: "ciem", Type: "ciem_privesc",
				Severity: finding.SeverityHigh, CheckID: fmt.Sprintf("iam:privesc-%d", i), ResourceType: "iam_role", ResourceID: role})
		}
	}
	return rows
}

// IdentityHygiene reads every role's federated edges and humans for a page in
// two reads, not two per role, and scores exactly as reading each alone.
func TestIdentityHygiene_PageReadsFederationAtOnce(t *testing.T) {
	alone := newPageEstate()
	rows := identityPage(alone, 10)
	want := enrichPage(t, []Source{BaseSeverity{}, IdentityHygiene{Assets: alone, Edges: alone}}, rows)
	gaps := 0
	for _, s := range want {
		for _, f := range s.Factors {
			if f.Source == sourceIdentityHygiene && f.Points == 10 {
				gaps++
			}
		}
	}
	require.Equal(t, 10, gaps, "the odd roles' findings carry the MFA gap")
	assert.Equal(t, 10, alone.reads["edges_into"], "alone, each role reads its federated edges")
	assert.Equal(t, 10, alone.reads["by_ids"], "alone, each role reads its humans")

	base := newPageEstate()
	identityPage(base, 10)
	paged := &batchEstate{pageEstate: base}
	got := enrichPage(t, []Source{BaseSeverity{}, IdentityHygiene{Assets: paged, Edges: paged}}, rows)
	assert.Equal(t, want, got, "the page read changes no score")
	assert.Zero(t, base.reads["edges_into"], "no role reads its edges alone: %v", base.reads)
	assert.Equal(t, 1, base.reads["edges_into_types_batch"])
	assert.Equal(t, 1, base.reads["by_ids"], "every role's humans in one read")
}

// A role whose federated edges reach the page read's cap reads its own,
// uncapped: the human without MFA the capped read cut still counts.
func TestIdentityHygiene_CappedRoleReadsItsOwnEdges(t *testing.T) {
	base := newPageEstate()
	role := "role-wide"
	base.rows[role] = asset.Asset{ID: role, Type: "iam_role", AccountID: "1"}
	federate := func(human string, mfa bool) {
		base.rows[human] = asset.Asset{ID: human, Type: "human_identity", Metadata: map[string]string{"mfa_enabled": fmt.Sprint(mfa)}}
		base.into[role] = append(base.into[role], asset.Edge{SrcID: human, SrcType: "human_identity", DstID: role, EdgeType: "federated_access"})
	}
	// Sorts last, so the capped read cuts it; listed first, so the role's own
	// read reaches it within maxFederatedHumans.
	federate("zz-human-no-mfa", false)
	for i := range graphschema.MaxDependentEdges + 5 {
		federate(fmt.Sprintf("human-%05d", i), true)
	}
	f := finding.Finding{ID: "f-wide", Source: "ciem", Type: "ciem_privesc", Severity: finding.SeverityHigh,
		CheckID: "iam:privesc-0", ResourceType: "iam_role", ResourceID: role}
	paged := &batchEstate{pageEstate: base}
	scores := enrichPage(t, []Source{BaseSeverity{}, IdentityHygiene{Assets: paged, Edges: paged}}, []finding.Finding{f})
	require.Len(t, scores, 1)
	assert.True(t, slices.ContainsFunc(scores[0].Factors, func(x Factor) bool {
		return x.Source == sourceIdentityHygiene && x.Points == 10
	}), "the unMFA'd human beyond the cap is found: %v", scores[0].Factors)
	assert.Equal(t, 1, base.reads["edges_into"], "the capped role read its own edges")
}
