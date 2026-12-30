package mcp

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/compliance"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/checks/frameworks"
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

func (failingCompliance) FrameworkIDs() []string { return nil }

func (failingCompliance) Compute(context.Context) (compliance.Coverage, error) {
	return compliance.Coverage{}, errors.New("clickhouse down")
}

func (failingCompliance) Frameworks(context.Context) ([]compliance.FrameworkSummary, error) {
	return nil, errors.New("clickhouse down")
}

func (failingCompliance) Framework(context.Context, string) (compliance.FrameworkStatus, error) {
	return compliance.FrameworkStatus{}, errors.New("clickhouse down")
}

func (failingCompliance) ControlResources(context.Context, string, string, string, int) (compliance.ResourcePage, error) {
	return compliance.ResourcePage{}, errors.New("clickhouse down")
}

// TestGetCompliance_FailingFirstOrder: an agent pages a framework failing
// first, as the UI does, and order is refused without a framework.
func TestGetCompliance_FailingFirstOrder(t *testing.T) {
	h := complianceHandler(bigCompliance{n: 3})
	page := fencedBody(t, callTool(t, viewerCtx(), h, "get_compliance", map[string]any{"framework": "nist", "limit": 1, "order": "failing_first"}))
	require.Equal(t, "nist@failing_first:0:AC-000", page["next_cursor"])
	next := fencedBody(t, callTool(t, viewerCtx(), h, "get_compliance", map[string]any{"framework": "nist", "limit": 1, "order": "failing_first", "cursor": page["next_cursor"]}))
	require.Equal(t, "AC-001", next["requirements"].([]any)[0].(map[string]any)["id"])
	requireRPCError(t, callTool(t, viewerCtx(), h, "get_compliance", map[string]any{"order": "failing_first"}), codeInvalidParams)
	requireRPCError(t, callTool(t, viewerCtx(), h, "get_compliance", map[string]any{"framework": "nist", "order": "worst"}), codeInvalidParams)
}

// TestGetCompliance_ControlFormReturnsActionableResources: an agent can read a
// failing check's resources with the evidence, fix and owner, paged.
func TestGetCompliance_ControlFormReturnsActionableResources(t *testing.T) {
	h := complianceHandler(fakeCompliance{})
	page := fencedBody(t, callTool(t, viewerCtx(), h, "get_compliance", map[string]any{"control": "CIS-AWS-4.1", "check_id": "aws-ec2-public-ip", "limit": 10}))
	require.Equal(t, "next", page["next_cursor"])
	item := page["items"].([]any)[0].(map[string]any)
	for k, want := range map[string]any{"resource_name": "bastion", "account_id": "111", "owner_team": "platform",
		"owner_confidence": "high", "remediation": "Remove the public IP.", "must_fix_class": "routine", "fix_in_code": false} {
		require.Equal(t, want, item[k], k)
	}
	require.Equal(t, "203.0.113.7", item["evidence"].([]any)[0].(map[string]any)["value"])

	for name, args := range map[string]map[string]any{
		"control without check": {"control": "CIS-AWS-4.1"},
		"check without control": {"check_id": "aws-ec2-public-ip"},
		"with a framework too":  {"control": "CIS-AWS-4.1", "check_id": "aws-ec2-public-ip", "framework": "nist"},
		"limit over the max":    {"control": "CIS-AWS-4.1", "check_id": "aws-ec2-public-ip", "limit": compliance.MaxResourcesPage + 1},
		"a check of no control": {"control": "CIS-AWS-4.1", "check_id": "nope"},
		"a bad cursor":          {"control": "CIS-AWS-4.1", "check_id": "aws-ec2-public-ip", "cursor": "bad"},
	} {
		t.Run(name, func(t *testing.T) {
			requireRPCError(t, callTool(t, viewerCtx(), h, "get_compliance", args), codeInvalidParams)
		})
	}
	requireRPCError(t, callTool(t, viewerCtx(), h, "get_compliance", map[string]any{"control": "NOPE", "check_id": "x"}), codeInvalidParams)
	requireRefusedWhenScoped(t, h, scopedViewer(), "get_compliance", map[string]any{"control": "CIS-AWS-4.1", "check_id": "aws-ec2-public-ip"})
}

// The default answer's rollup names CIS and SOC2, which framework= cannot
// address. The refusal says the name is a control tag, not a framework id,
// and lists the ids framework= takes, so an agent is not left guessing.
func TestGetCompliance_RollupTagIsNotAFrameworkID(t *testing.T) {
	h := complianceHandler(fakeCompliance{})
	resp := callTool(t, viewerCtx(), h, "get_compliance", map[string]any{"framework": "cis"})
	requireRPCError(t, resp, codeInvalidParams)
	require.Contains(t, resp.Error.Message, "CIS is a control tag of the default answer's frameworks rollup")
	require.Contains(t, resp.Error.Message, "framework ids (list_frameworks): cis-aws")

	resp = callTool(t, viewerCtx(), h, "get_compliance", map[string]any{"framework": "nope"})
	requireRPCError(t, resp, codeInvalidParams)
	require.NotContains(t, resp.Error.Message, "control tag")
	require.Contains(t, resp.Error.Message, "framework ids (list_frameworks): cis-aws")

	desc := h.tools["get_compliance"].Description
	require.Contains(t, desc, "they group controls and have no requirement view, so they are not framework ids")
	require.NotContains(t, desc, "frameworks are CIS and SOC2")
}

type countedCompliance struct {
	fakeCompliance
	reads int
}

func (c *countedCompliance) Frameworks(ctx context.Context) ([]compliance.FrameworkSummary, error) {
	c.reads++
	return c.fakeCompliance.Frameworks(ctx)
}

func (c *countedCompliance) FrameworkIDs() []string { return []string{"cis-aws"} }

func TestGetCompliance_UnknownFrameworkDoesNotReadEvidence(t *testing.T) {
	c := &countedCompliance{}
	resp := callTool(t, viewerCtx(), complianceHandler(c), "get_compliance", map[string]any{"framework": "CIS"})
	requireRPCError(t, resp, codeInvalidParams)
	require.Contains(t, resp.Error.Message, "framework ids (list_frameworks): cis-aws")
	require.Zero(t, c.reads)
}

type complianceReadSpy struct {
	compliance.CheckIDs
	reads atomic.Int32
}

func (s *complianceReadSpy) OpenCheckIDs(context.Context, string) (finding.OpenChecks, error) {
	s.reads.Add(1)
	return finding.OpenChecks{}, errors.New("unexpected findings read")
}

type connectorReadSpy struct{ reads atomic.Int32 }

func (s *connectorReadSpy) List(context.Context, bool) ([]connector.Connector, error) {
	s.reads.Add(1)
	return nil, errors.New("unexpected connector read")
}

type openResourcesSpy struct{}

func (openResourcesSpy) OpenResourcesByCheck(context.Context, []string) (map[string][]string, error) {
	return nil, errors.New("unexpected resource read")
}

func TestGetCompliance_UnknownFrameworkDoesNotReadServiceEvidence(t *testing.T) {
	findings, conns := &complianceReadSpy{}, &connectorReadSpy{}
	catalog := compliance.NewCatalog([]frameworks.Framework{{ID: "cis-aws"}}, nil)
	svc := compliance.NewService(findings, nil, nil, conns).WithRequirements(catalog, openResourcesSpy{})
	resp := callTool(t, viewerCtx(), complianceHandler(svc), "get_compliance", map[string]any{"framework": "CIS"})
	requireRPCError(t, resp, codeInvalidParams)
	require.Contains(t, resp.Error.Message, "framework ids (list_frameworks): cis-aws")
	require.Zero(t, findings.reads.Load())
	require.Zero(t, conns.reads.Load())
}

func complianceHandler(c ComplianceComputer) *Handler {
	return NewHandler(fakeAssets{}, fakeFindings{}, fakeFindingCtx{}, c, fakeGraph{}, nil, nil, &fakeSuppress{}, nil, nil, nil).
		WithLimits(unlimited{}, unlimited{})
}

func TestGetCompliance_NoArgumentKeepsTheCoverageAnswer(t *testing.T) {
	cov, err := fakeCompliance{}.Compute(context.Background())
	require.NoError(t, err)
	got := fencedBody(t, callTool(t, viewerCtx(), complianceHandler(fakeCompliance{}), "get_compliance", nil))

	require.Equal(t, asMap(t, compliance.NewCoverageResponse(cov, false)), got, "the shape of GET /api/compliance")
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

func (b bigCompliance) Framework(_ context.Context, id string) (compliance.FrameworkStatus, error) {
	fs := testFramework()
	fs.ID, fs.Requirements = id, nil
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
	require.Equal(t, "cis-aws:1", page["next_cursor"])
	last := fencedBody(t, callTool(t, viewerCtx(), h, "get_compliance", map[string]any{"framework": "cis-aws", "cursor": "cis-aws:1"}))
	require.Len(t, last["requirements"], 1)
	require.NotContains(t, last, "next_cursor", "the last page carries no cursor")

	for name, args := range map[string]map[string]any{
		"limit without framework":  {"limit": 5},
		"cursor without framework": {"cursor": "cis-aws:1"},
		"limit zero":               {"framework": "cis-aws", "limit": 0},
		"limit over the max":       {"framework": "cis-aws", "limit": maxRequirementsPage + 1},
		"cursor not an offset":     {"framework": "cis-aws", "cursor": "cis-aws:abc"},
		"cursor past the end":      {"framework": "cis-aws", "cursor": "cis-aws:3"},
		"cursor negative":          {"framework": "cis-aws", "cursor": "cis-aws:-1"},
		"bare offset":              {"framework": "cis-aws", "cursor": "1"},
	} {
		t.Run(name, func(t *testing.T) {
			requireRPCError(t, callTool(t, viewerCtx(), h, "get_compliance", args), codeInvalidParams)
		})
	}
}

// TestGetCompliance_CursorIsBoundToItsFramework: a next_cursor from one
// framework's pages is refused on another framework, never read as an offset
// into it (which would silently skip that framework's first requirements).
func TestGetCompliance_CursorIsBoundToItsFramework(t *testing.T) {
	h := complianceHandler(bigCompliance{n: 10})
	page := fencedBody(t, callTool(t, viewerCtx(), h, "get_compliance", map[string]any{"framework": "nist", "limit": 4}))
	next, ok := page["next_cursor"].(string)
	require.True(t, ok)

	same := fencedBody(t, callTool(t, viewerCtx(), h, "get_compliance", map[string]any{"framework": "nist", "limit": 4, "cursor": next}))
	require.Equal(t, "AC-004", same["requirements"].([]any)[0].(map[string]any)["id"])
	requireRPCError(t, callTool(t, viewerCtx(), h, "get_compliance", map[string]any{"framework": "pci", "limit": 4, "cursor": next}), codeInvalidParams)
}
