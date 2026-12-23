package mcp

import (
	"context"
	"errors"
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
