package estate

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/collect"
)

// The deletion subjects (ADR 118, D1-D5). Each exists from sweep 1; the
// suite removes it (Script.Remove) at the sweep where it is really gone.
const (
	// FaultedInstance is in the listing a later sweep's fault loses; it is
	// really gone only at the D2 sweep.
	FaultedInstance = "i-0acme000000fault1"
	// RetiredSG is deleted at the sweep whose instance listing faults: its
	// own listing was read in full, so it retires there.
	RetiredSG = "sg-0acme00000gone01"
	// GoneInstanceB is account B's instance, deleted at the sweep account A's
	// payload is lost: B's delivered listing retires it.
	GoneInstanceB = "i-0acme0000000bgon1"
)

// FaultClass is how a scripted sweep fails one listing. Each Result reads as
// a real collector's reads for that failure, as the collector contract has
// it (internal/invariants/conformance checks the real collectors against
// the same contract).
type FaultClass string

// The scripted fault classes.
const (
	FaultForbidden   FaultClass = "forbidden"
	FaultThrottle    FaultClass = "throttle"
	FaultDeadline    FaultClass = "deadline"
	FaultServer      FaultClass = "server_error"
	FaultCutPage     FaultClass = "cut_page"
	FaultPayloadLost FaultClass = "payload_lost"
)

// Fault is one account's next sweep's failure. Family is the listing it hits
// ("ec2:instances"); a lost payload loses every listing's rows and keeps
// their claims.
type Fault struct {
	Class  FaultClass
	Family string
}

// Families are the listings the scripted AWS collector claims complete, per
// region and type: the claims a real sweep's region makes for them.
var Families = map[string][]string{
	"ec2:instances":                 {"ec2_instance"},
	"ec2:security-groups":           {"security_group"},
	"rds:databases":                 {"rds_instance"},
	"eks:clusters":                  {"eks_cluster"},
	"acm:certificates":              {"acm_certificate"},
	collect.GuardDutyFindingsFamily: {collect.GuardDutyFindingType},
}

// familyNote is what the connector's note calls each listing, and the
// permission it needs.
var familyNote = map[string][2]string{
	"ec2:instances":                 {"ec2 instance", "ec2:DescribeInstances"},
	"ec2:security-groups":           {"ec2 security group", "ec2:DescribeSecurityGroups"},
	"rds:databases":                 {"rds service", "rds:DescribeDBInstances"},
	"eks:clusters":                  {"eks", "eks:ListClusters"},
	"acm:certificates":              {"acm", "acm:ListCertificates"},
	collect.GuardDutyFindingsFamily: {"guardduty", "guardduty:ListFindings"},
}

// Script is what the suite changes between sweeps: the resources that are
// really gone and each account's next fault. It records each account's last
// Result and the rows its fault left out, for the deletion checks.
type Script struct {
	mu      sync.Mutex
	gone    map[string]bool
	faults  map[string]Fault
	last    map[string]collect.Result
	omitted map[string][]string
}

// Remove makes ids really gone from the next sweep on.
func (s *Script) Remove(ids ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gone == nil {
		s.gone = map[string]bool{}
	}
	for _, id := range ids {
		s.gone[id] = true
	}
}

// Fail makes account's next sweep fail as f. One sweep takes it.
func (s *Script) Fail(account string, f Fault) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.faults == nil {
		s.faults = map[string]Fault{}
	}
	s.faults[account] = f
}

// Last is account's last sweep's Result.
func (s *Script) Last(account string) collect.Result {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.last[account]
}

// Omitted are the ids account's last sweep's fault left out though they
// exist.
func (s *Script) Omitted(account string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.omitted[account])
}

func (s *Script) isGone(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.gone[id]
}

func (s *Script) take(account string) (Fault, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.faults[account]
	delete(s.faults, account)
	return f, ok
}

func (s *Script) record(account string, res collect.Result, omitted []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.last == nil {
		s.last, s.omitted = map[string]collect.Result{}, map[string][]string{}
	}
	s.last[account], s.omitted[account] = res, omitted
}

// sweep assembles account's Result: what is really gone left out, each
// family claimed per type, then the account's fault applied.
func (s *Script) sweep(account string, b *builder) collect.Result {
	b.assets = slices.DeleteFunc(b.assets, func(a asset.Asset) bool { return s.isGone(a.ID) })
	b.edges = slices.DeleteFunc(b.edges, func(e asset.Edge) bool { return s.isGone(e.SrcID) || s.isGone(e.DstID) })
	res := collect.Result{Assets: b.assets, Edges: b.edges, Findings: b.findings, ReadScopes: []string{"global services", Region}}
	for _, family := range slices.Sorted(maps.Keys(Families)) {
		for _, typ := range Families[family] {
			res.MarkCompleteFor(account, Region+"/"+family, []string{typ}, countOf(res, typ))
		}
	}
	f, faulted := s.take(account)
	var omitted []string
	if faulted {
		omitted = applyFault(&res, f)
	}
	s.record(account, res, omitted)
	return res
}

func countOf(res collect.Result, typ string) int {
	if typ == collect.GuardDutyFindingType {
		n := 0
		for _, f := range res.Findings {
			if f.Source == "aws_guardduty" {
				n++
			}
		}
		return n
	}
	n := 0
	for _, a := range res.Assets {
		if a.Type == typ {
			n++
		}
	}
	return n
}

// applyFault fails res as f and returns the ids it left out.
func applyFault(res *collect.Result, f Fault) []string {
	if f.Class == FaultPayloadLost {
		var omitted []string
		for _, a := range res.Assets {
			omitted = append(omitted, a.ID)
		}
		res.Assets, res.Edges, res.Findings = nil, nil, nil
		return omitted
	}
	types := Families[f.Family]
	var lost []string
	if f.Family == collect.GuardDutyFindingsFamily {
		res.Findings = slices.DeleteFunc(res.Findings, func(fd finding.Finding) bool {
			if fd.Source == "aws_guardduty" {
				lost = append(lost, fd.ID)
				return true
			}
			return false
		})
	} else {
		listed := 0
		res.Assets = slices.DeleteFunc(res.Assets, func(a asset.Asset) bool {
			if !slices.Contains(types, a.Type) {
				return false
			}
			listed++
			// A cut page delivers the first page of the listing.
			if f.Class == FaultCutPage && listed <= 2 {
				return false
			}
			lost = append(lost, a.ID)
			return true
		})
		res.Edges = slices.DeleteFunc(res.Edges, func(e asset.Edge) bool { return slices.Contains(lost, e.SrcID) })
	}
	prefix := Region + "/"
	claims := slices.Clone(res.CompletedEnumerations)
	res.DropCompleteIn([]string{Region})
	if f.Class != FaultDeadline {
		for _, se := range claims {
			if strings.HasPrefix(se.Scope, prefix) && se.Scope != prefix+f.Family {
				res.MarkCompleteFor(se.Account, se.Scope, se.Types, se.Count)
			}
		}
	}
	what, permission := familyNote[f.Family][0], familyNote[f.Family][1]
	res.Partial = true
	switch f.Class {
	case FaultForbidden:
		res.PartialReasons = []string{fmt.Sprintf("%s not fully read (%s): access denied (UnauthorizedOperation): AWS denied %s to the connector's role", what, Region, permission)}
	case FaultThrottle:
		res.PartialReasons = []string{fmt.Sprintf("%s not fully read (%s): throttled by AWS (RequestLimitExceeded)", what, Region)}
		res.BudgetOnly = true
	case FaultDeadline:
		res.PartialReasons = []string{"collection exceeded its time budget (20m0s); 1 scopes not read; they lead the next sweep"}
		res.UnreadScopes = []string{Region}
		res.ReadScopes = []string{"global services"}
		res.BudgetOnly = true
	case FaultServer:
		res.PartialReasons = []string{fmt.Sprintf("%s not fully read (%s): AWS error InternalFailure", what, Region)}
	case FaultCutPage:
		res.PartialReasons = []string{fmt.Sprintf("%s not fully read (%s): failed: deserialization failed: unexpected EOF", what, Region)}
	}
	return lost
}
