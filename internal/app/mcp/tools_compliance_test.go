package mcp

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/compliance"
)

func testFramework() compliance.FrameworkStatus {
	return compliance.FrameworkStatus{
		FrameworkSummary: compliance.FrameworkSummary{
			ID: "cis-aws", Name: "CIS AWS", Version: "3.0", Source: "built-in", Total: 3, Passing: 2, Failing: 1,
		},
		Clouds: []compliance.CloudEvidence{{Provider: "aws", Connectors: 1, HasInventory: true, EvidenceAsOf: time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)}},
		Requirements: []compliance.RequirementStatus{
			{ID: "1.1", Title: "Root MFA", State: compliance.RequirementPassing, CheckIDs: []string{"aws_root_mfa"}},
			{ID: "1.2", Title: "No keys", State: compliance.RequirementFailing, FailingChecks: []string{"aws_root_keys"}},
		},
	}
}

// failingCompliance fails every read.
type failingCompliance struct{}

func (failingCompliance) Compute(context.Context) (compliance.Coverage, error) {
	return compliance.Coverage{}, errors.New("clickhouse down")
}

func (failingCompliance) Frameworks(context.Context) ([]compliance.FrameworkSummary, error) {
	return nil, errors.New("clickhouse down")
}

func (failingCompliance) Framework(context.Context, string) (compliance.FrameworkStatus, error) {
	return compliance.FrameworkStatus{}, errors.New("clickhouse down")
}

func complianceHandler(c ComplianceComputer) *Handler {
	return NewHandler(fakeAssets{}, fakeFindings{}, fakeFindingCtx{}, c, fakeGraph{}, nil, nil, &fakeSuppress{}, nil, nil, nil).
		WithLimits(unlimited{}, unlimited{})
}

func TestGetCompliance_NoArgumentKeepsTheCoverageAnswer(t *testing.T) {
	cov, err := fakeCompliance{}.Compute(context.Background())
	require.NoError(t, err)
	got := fencedBody(t, callTool(t, viewerCtx(), complianceHandler(fakeCompliance{}), "get_compliance", nil))

	require.Equal(t, asMap(t, compliance.NewCoverageResponse(cov)), got, "the shape of GET /api/compliance")
	require.EqualValues(t, 3, got["total"])
	require.EqualValues(t, 2, got["passing"])
	for _, k := range []string{"failing", "partial", "not_assessed", "controls", "frameworks"} {
		require.Contains(t, got, k, "a key the tool always returned")
	}
}

func TestGetCompliance_FrameworkReturnsRESTShapeWithPassingOverTotal(t *testing.T) {
	got := fencedBody(t, callTool(t, viewerCtx(), complianceHandler(fakeCompliance{}), "get_compliance", map[string]any{"framework": "cis-aws"}))

	require.Equal(t, asMap(t, compliance.NewFrameworkResponse(testFramework())), got)
	require.EqualValues(t, 2, got["passing"])
	require.EqualValues(t, 3, got["total"])
	require.Len(t, got["requirements"], 2)
}

func TestGetCompliance_ListFrameworks(t *testing.T) {
	got := fencedBody(t, callTool(t, viewerCtx(), complianceHandler(fakeCompliance{}), "get_compliance", map[string]any{"list_frameworks": true}))
	require.Equal(t, asMap(t, compliance.NewFrameworkListResponse([]compliance.FrameworkSummary{testFramework().FrameworkSummary})), got)

	off := fencedBody(t, callTool(t, viewerCtx(), complianceHandler(fakeCompliance{}), "get_compliance", map[string]any{"list_frameworks": false}))
	require.Contains(t, off, "controls", "false is the same as absent")
}

func TestGetCompliance_InvalidParams(t *testing.T) {
	for name, args := range map[string]map[string]any{
		"unknown framework":      {"framework": "nope"},
		"framework not a string": {"framework": 7},
		"list not a boolean":     {"list_frameworks": "yes"},
		"both":                   {"framework": "cis-aws", "list_frameworks": true},
	} {
		t.Run(name, func(t *testing.T) {
			requireRPCError(t, callTool(t, viewerCtx(), complianceHandler(fakeCompliance{}), "get_compliance", args), codeInvalidParams)
		})
	}
}

func TestGetCompliance_ServiceFailureIsAnError(t *testing.T) {
	for _, args := range []map[string]any{nil, {"framework": "cis-aws"}, {"list_frameworks": true}} {
		requireToolError(t, callTool(t, viewerCtx(), complianceHandler(failingCompliance{}), "get_compliance", args))
	}
}

func TestGetCompliance_RefusedToAccountLimitedCallers(t *testing.T) {
	requireRefusedWhenScoped(t, complianceHandler(fakeCompliance{}), scopedViewer(), "get_compliance", map[string]any{"framework": "cis-aws"})
}

// bigCompliance holds one framework with n requirements, each with a long
// title, so the whole framework is over the response cap.
type bigCompliance struct {
	fakeCompliance
	n int
}

func (b bigCompliance) Framework(context.Context, string) (compliance.FrameworkStatus, error) {
	fs := testFramework()
	fs.Requirements = nil
	for i := range b.n {
		fs.Requirements = append(fs.Requirements, compliance.RequirementStatus{
			ID: fmt.Sprintf("AC-%03d", i), Title: strings.Repeat("t", 600), State: compliance.RequirementFailing,
			FailingChecks: []string{"aws-ec2-public-ip"}})
	}
	fs.Total, fs.Failing = b.n, b.n
	return fs, nil
}

// TestGetCompliance_FrameworkPagesEveryRequirement: a framework over the
// response cap is cut, and the hint names paging the requirements, not a mode
// switch (list_frameworks) that cannot reach the rest. Following it reads
// every requirement exactly once, with the whole framework's counts on each
// page.
func TestGetCompliance_FrameworkPagesEveryRequirement(t *testing.T) {
	h := complianceHandler(bigCompliance{n: 222})
	got := fencedBody(t, callTool(t, viewerCtx(), h, "get_compliance", map[string]any{"framework": "nist"}))
	cut, ok := got["response_truncated"].(map[string]any)
	require.True(t, ok, "222 long requirements are over the cap")
	hint := cut["how_to_page"].(string)
	require.Contains(t, hint, "limit=")
	require.Contains(t, hint, "next_cursor")
	require.NotContains(t, hint, "list_frameworks", "a mode switch reaches no requirement the cut left out")
	kept := len(got["requirements"].([]any))
	require.Less(t, kept, 222)

	seen := map[string]bool{}
	args := map[string]any{"framework": "nist", "limit": kept}
	for range 222 {
		page := fencedBody(t, callTool(t, viewerCtx(), h, "get_compliance", args))
		require.NotContains(t, page, "response_truncated", "the advised limit fits")
		require.EqualValues(t, 222, page["total"], "counts are the whole framework's on every page")
		for _, r := range page["requirements"].([]any) {
			id := r.(map[string]any)["id"].(string)
			require.False(t, seen[id], "requirement %s on two pages", id)
			seen[id] = true
		}
		next, more := page["next_cursor"].(string)
		if !more {
			break
		}
		args = map[string]any{"framework": "nist", "limit": kept, "cursor": next}
	}
	require.Len(t, seen, 222, "every requirement is reachable")
}

func TestGetCompliance_PagingParams(t *testing.T) {
	h := complianceHandler(fakeCompliance{})
	page := fencedBody(t, callTool(t, viewerCtx(), h, "get_compliance", map[string]any{"framework": "cis-aws", "limit": 1}))
	require.Len(t, page["requirements"], 1)
	require.Equal(t, "1", page["next_cursor"])
	last := fencedBody(t, callTool(t, viewerCtx(), h, "get_compliance", map[string]any{"framework": "cis-aws", "cursor": "1"}))
	require.Len(t, last["requirements"], 1)
	require.NotContains(t, last, "next_cursor", "the last page carries no cursor")

	for name, args := range map[string]map[string]any{
		"limit without framework":  {"limit": 5},
		"cursor without framework": {"cursor": "1"},
		"limit zero":               {"framework": "cis-aws", "limit": 0},
		"limit over the max":       {"framework": "cis-aws", "limit": maxRequirementsPage + 1},
		"cursor not an offset":     {"framework": "cis-aws", "cursor": "abc"},
		"cursor past the end":      {"framework": "cis-aws", "cursor": "3"},
		"cursor negative":          {"framework": "cis-aws", "cursor": "-1"},
	} {
		t.Run(name, func(t *testing.T) {
			requireRPCError(t, callTool(t, viewerCtx(), h, "get_compliance", args), codeInvalidParams)
		})
	}
}
