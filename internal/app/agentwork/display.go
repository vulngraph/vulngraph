package agentwork

import (
	"context"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/executor"
	"github.com/vulngraph/vulngraph/internal/estatescope"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// Display is what lets a person read a proposal without its ids: names
// resolved at read time, never stored and never taken from the agent. A field
// that could not be resolved is empty, and Known is false.
type Display struct {
	AgentName       string
	ConnectorName   string
	AccountID       string
	AccountLabel    string
	FindingTitle    string
	FindingSeverity string
	ResourceName    string
	// Known is true when every name the proposal needs resolved. A missing
	// ResourceName alone does not clear it: not every action names a resource.
	Known bool
}

// AgentRef names the credential that proposed something, and its owner.
type AgentRef struct {
	Ref     string // "key:<id>", "identity:<id>" or "oauth:<grant id>"
	OwnerID string
}

type ConnectorInfo struct{ Name, AccountID, AccountLabel string }

type FindingInfo struct{ Title, Severity string }

// Directory resolves the names a Display needs, one batched read per kind.
// A name it cannot resolve is absent from the result. Sources implements it.
type Directory interface {
	Connectors(ctx context.Context, ids []string) (map[string]ConnectorInfo, error)
	Findings(ctx context.Context, ids []string) (map[string]FindingInfo, error)
	AgentNames(ctx context.Context, refs []AgentRef) (map[string]string, error)
}

// WithDirectory attaches the name sources. Without one every Display is
// unknown.
func (s *Service) WithDirectory(d Directory) *Service {
	s.dir = d
	return s
}

// resourceParam is the param that names the resource each action changes.
var resourceParam = map[string]string{
	string(executor.ActionSGRuleRemove):       executor.ParamGroupID,
	string(executor.ActionIAMKeyDisable):      executor.ParamUsername,
	string(executor.ActionEC2Stop):            executor.ParamInstanceID,
	string(executor.ActionEC2Start):           executor.ParamInstanceID,
	string(executor.ActionS3BlockPublic):      executor.ParamBucketName,
	string(executor.ActionGCPSAKeyDisable):    executor.ParamServiceAccount,
	string(executor.ActionGCPFirewallRemove):  executor.ParamFirewallRule,
	string(executor.ActionAzureNSGRuleRemove): executor.ParamNSGName,
}

// Display resolves the names for ps, one entry per proposal, in order. It
// reads only what a person may see, so an account-limited caller gets an
// empty Display. The resource is named from the params, which are what the
// executor changes, never from the finding the agent linked.
func (s *Service) Display(ctx context.Context, ps []Proposal) []Display {
	out := make([]Display, len(ps))
	if _, scoped := estatescope.From(ctx); scoped {
		return out
	}
	for i, p := range ps {
		out[i] = Display{ResourceName: p.Params[resourceParam[p.Action]]}
		if p.Kind == ProposalCodeFix {
			out[i].ResourceName = p.Params[ParamPath]
		}
	}
	if s.dir == nil || len(ps) == 0 {
		return out
	}
	var connectorIDs, findingIDs []string
	refs := make([]AgentRef, len(ps))
	for i, p := range ps {
		connectorIDs = appendUnique(connectorIDs, p.ConnectorID)
		findingIDs = appendUnique(findingIDs, p.FindingID)
		refs[i] = AgentRef{Ref: p.Agent, OwnerID: p.ProposedByUserID}
	}
	conns, err := s.dir.Connectors(ctx, connectorIDs)
	logLookup(ctx, "connectors", err)
	finds, err := s.dir.Findings(ctx, findingIDs)
	logLookup(ctx, "findings", err)
	agents, err := s.dir.AgentNames(ctx, refs)
	logLookup(ctx, "agents", err)
	for i, p := range ps {
		d := &out[i]
		c, haveConn := conns[p.ConnectorID]
		f, haveFinding := finds[p.FindingID]
		name, haveAgent := agents[p.Agent]
		if haveConn {
			d.ConnectorName, d.AccountID, d.AccountLabel = c.Name, c.AccountID, c.AccountLabel
		}
		if haveFinding {
			d.FindingTitle, d.FindingSeverity = f.Title, f.Severity
		}
		if haveAgent {
			d.AgentName = name
		}
		// A code fix names no connector: the repo and path are in its params.
		d.Known = (haveConn || p.Kind == ProposalCodeFix) && haveAgent && (p.FindingID == "" || haveFinding)
	}
	for i := range out {
		d := &out[i]
		for _, f := range []*string{&d.AgentName, &d.ConnectorName, &d.AccountID, &d.AccountLabel, &d.FindingTitle, &d.FindingSeverity, &d.ResourceName} {
			*f = tidy(*f)
		}
	}
	return out
}

// maxDisplayRunes bounds each display string on the way out.
const maxDisplayRunes = 128

// tidy drops control and invisible formatting characters and cuts s at
// maxDisplayRunes with an ellipsis.
func tidy(s string) string {
	s = strings.Map(func(r rune) rune {
		if isHidden(r) {
			return -1
		}
		return r
	}, s)
	if r := []rune(s); len(r) > maxDisplayRunes {
		return string(r[:maxDisplayRunes-1]) + "…"
	}
	return s
}

func appendUnique(ids []string, id string) []string {
	if id == "" {
		return ids
	}
	for _, have := range ids {
		if have == id {
			return ids
		}
	}
	return append(ids, id)
}

func logLookup(ctx context.Context, what string, err error) {
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("lookup", what).Msg("agentwork: proposal display names not fully resolved")
	}
}
