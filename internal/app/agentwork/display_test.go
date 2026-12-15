package agentwork

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/estatescope"
)

// fakeDirectory records each batched call and answers from its maps.
type fakeDirectory struct {
	conns   map[string]ConnectorInfo
	finds   map[string]FindingInfo
	agents  map[string]string
	connErr error

	connCalls, findCalls, agentCalls [][]string
}

func (f *fakeDirectory) Connectors(_ context.Context, ids []string) (map[string]ConnectorInfo, error) {
	f.connCalls = append(f.connCalls, ids)
	return f.conns, f.connErr
}

func (f *fakeDirectory) Findings(_ context.Context, ids []string) (map[string]FindingInfo, error) {
	f.findCalls = append(f.findCalls, ids)
	return f.finds, nil
}

func (f *fakeDirectory) AgentNames(_ context.Context, refs []AgentRef) (map[string]string, error) {
	ids := make([]string, len(refs))
	for i, r := range refs {
		ids[i] = r.Ref
	}
	f.agentCalls = append(f.agentCalls, ids)
	return f.agents, nil
}

func s3Proposal(id, connector, finding string) Proposal {
	return Proposal{
		ID: id, Agent: "key:k1", ProposedByUserID: "u-owner", ProposedBy: "ops@example.com",
		ConnectorID: connector, FindingID: finding, Action: "s3_block_public",
		Params: map[string]string{"bucket_name": "acme-public-reports", "region": "eu-west-1"},
	}
}

func newDirectory() *fakeDirectory {
	return &fakeDirectory{
		conns:  map[string]ConnectorInfo{"c1": {Name: "prod-aws", AccountID: "123456789012", AccountLabel: "payments"}},
		finds:  map[string]FindingInfo{"f1": {Title: "Public S3 bucket", Severity: "critical"}},
		agents: map[string]string{"key:k1": "triage-bot"},
	}
}

func TestDisplay_ResolvesEveryName(t *testing.T) {
	svc := NewService(nil, planner{}).WithDirectory(newDirectory())
	got := svc.Display(session("admin"), []Proposal{s3Proposal("p1", "c1", "f1")})
	assert.Equal(t, Display{
		AgentName: "triage-bot", ConnectorName: "prod-aws", AccountID: "123456789012", AccountLabel: "payments",
		FindingTitle: "Public S3 bucket", FindingSeverity: "critical", ResourceName: "acme-public-reports", Known: true,
	}, got[0])
}

func TestDisplay_AFailedLookupLeavesTheFieldAbsentAndTheDisplayUnknown(t *testing.T) {
	for name, c := range map[string]struct {
		mutate func(*fakeDirectory)
		check  func(*testing.T, Display)
	}{
		"connector error": {
			func(d *fakeDirectory) { d.conns, d.connErr = nil, errors.New("down") },
			func(t *testing.T, d Display) {
				assert.Empty(t, d.ConnectorName)
				assert.Empty(t, d.AccountLabel)
				assert.Equal(t, "triage-bot", d.AgentName)
			},
		},
		"finding gone": {
			func(d *fakeDirectory) { d.finds = nil },
			func(t *testing.T, d Display) {
				assert.Empty(t, d.FindingTitle)
				assert.Empty(t, d.FindingSeverity)
				assert.Equal(t, "prod-aws", d.ConnectorName)
			},
		},
		"agent unnamed stays empty, not the owner": {
			func(d *fakeDirectory) { d.agents = nil },
			func(t *testing.T, d Display) { assert.Empty(t, d.AgentName) },
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := newDirectory()
			c.mutate(dir)
			got := NewService(nil, planner{}).WithDirectory(dir).Display(session("admin"), []Proposal{s3Proposal("p1", "c1", "f1")})
			assert.False(t, got[0].Known)
			assert.Equal(t, "acme-public-reports", got[0].ResourceName, "the resource comes from the params, not a lookup")
			c.check(t, got[0])
		})
	}
}

func TestDisplay_NoFindingIsStillKnown(t *testing.T) {
	got := NewService(nil, planner{}).WithDirectory(newDirectory()).Display(session("admin"), []Proposal{s3Proposal("p1", "c1", "")})
	assert.True(t, got[0].Known)
	assert.Empty(t, got[0].FindingTitle)
}

func TestDisplay_WithoutADirectoryEverythingIsUnknown(t *testing.T) {
	got := NewService(nil, planner{}).Display(session("admin"), []Proposal{s3Proposal("p1", "c1", "f1")})
	assert.False(t, got[0].Known)
	assert.Empty(t, got[0].AgentName)
	assert.Empty(t, got[0].ConnectorName)
}

// An account-limited caller gets nothing resolved, and nothing is looked up.
func TestDisplay_AccountLimitedCallerGetsNoNames(t *testing.T) {
	dir := newDirectory()
	scope, ok := estatescope.New([]string{"111111111111"})
	require.True(t, ok)
	ctx := estatescope.With(agentKey("admin", "admin"), scope)
	got := NewService(nil, planner{}).WithDirectory(dir).Display(ctx, []Proposal{s3Proposal("p1", "c1", "f1")})
	assert.Equal(t, Display{}, got[0])
	assert.Empty(t, dir.connCalls)
	assert.Empty(t, dir.findCalls)
	assert.Empty(t, dir.agentCalls)
}

// A page costs one read per kind, however many proposals it holds.
func TestDisplay_BatchesPerKind(t *testing.T) {
	dir := newDirectory()
	dir.conns["c2"] = ConnectorInfo{Name: "dev-aws"}
	ps := []Proposal{s3Proposal("p1", "c1", "f1"), s3Proposal("p2", "c1", "f1"), s3Proposal("p3", "c2", ""), s3Proposal("p4", "c2", "f2")}
	got := NewService(nil, planner{}).WithDirectory(dir).Display(session("admin"), ps)
	require.Len(t, got, 4)
	assert.Equal(t, [][]string{{"c1", "c2"}}, dir.connCalls)
	assert.Equal(t, [][]string{{"f1", "f2"}}, dir.findCalls)
	require.Len(t, dir.agentCalls, 1)
	assert.True(t, got[2].Known)
	assert.False(t, got[3].Known, "f2 did not resolve")
}

func TestResourceParamCoversEveryAction(t *testing.T) {
	for action, param := range resourceParam {
		p := Proposal{Action: action, Params: map[string]string{param: "x"}}
		got := NewService(nil, planner{}).Display(session("admin"), []Proposal{p})
		assert.Equal(t, "x", got[0].ResourceName, action)
	}
}

func TestDisplay_StripsHiddenCharactersAndBoundsStrings(t *testing.T) {
	p := s3Proposal("p1", "c1", "f1")
	p.Params["bucket_name"] = "prod\u202e-data\u200b\x07"
	dir := newDirectory()
	long := strings.Repeat("é", 200)
	dir.agents["key:k1"] = long
	got := NewService(nil, planner{}).WithDirectory(dir).Display(session("admin"), []Proposal{p})
	assert.Equal(t, "prod-data", got[0].ResourceName)
	assert.Equal(t, strings.Repeat("é", 127)+"…", got[0].AgentName)
	assert.Equal(t, maxDisplayRunes, len([]rune(got[0].AgentName)))
}

func TestCleanID_RefusesHiddenCharacters(t *testing.T) {
	for _, s := range []string{"a\u202eb", "a\u200bb", "a\u2066b", "a\x00b", "a\nb", "a\x1bb"} {
		_, err := cleanID("param", s, false)
		assert.ErrorIs(t, err, ErrInvalid, "%q", s)
	}
	got, err := cleanID("param", "prod-data. This only affects a test bucket", false)
	require.NoError(t, err)
	assert.Equal(t, "prod-data. This only affects a test bucket", got, "plain text passes: the card delimits it")
}

func TestDisplay_ACodeFixNeedsNoConnector(t *testing.T) {
	svc := NewService(nil, nil).WithDirectory(newDirectory())
	p := Proposal{
		ID: "p1", Kind: ProposalCodeFix, Action: CodeFixAction, Agent: "key:k1", ProposedByUserID: "u-owner", FindingID: "f1",
		Params: map[string]string{ParamRepo: "acme-corp/infra", ParamPath: "modules/net/main.tf"},
	}
	d := svc.Display(context.Background(), []Proposal{p})[0]
	assert.True(t, d.Known, "a code fix has no connector to resolve")
	assert.Equal(t, "modules/net/main.tf", d.ResourceName)
	assert.Equal(t, "Public S3 bucket", d.FindingTitle)
	assert.Equal(t, "triage-bot", d.AgentName)

	p.FindingID = "gone"
	assert.False(t, svc.Display(context.Background(), []Proposal{p})[0].Known, "a finding that did not resolve is still unknown")
}
