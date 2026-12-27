package aws

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/pkg/log"
)

var _ collect.ScopedCollector = (*Collector)(nil)

// PlanScopes implements collect.ScopedCollector: one unit per region and one
// for global services, in sweep order (sweepScopes). An account whose regions
// could not be listed, or that has at most one scope, is not split: the
// single-job sweep says why it read only the base region.
func (c *Collector) PlanScopes(ctx context.Context, cfg map[string]string) ([][]string, error) {
	ctx = withConfigCache(ctx)
	if fault := settleSweepCredentials(ctx, cfg); fault != "" {
		return nil, fmt.Errorf("PlanScopes: %s: credentials could not be obtained", fault)
	}
	regions, enumErr, err := c.regionsFor(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("PlanScopes: %w", withCredentialsFault(err))
	}
	if enumErr != nil {
		return nil, nil
	}
	hasCreds := cfg["role_arn"] != "" || cfg["aws_access_key_id"] != ""
	scopes := sweepScopes(cfg, withoutExcluded(cfg, regions), hasCreds)
	if len(scopes) < 2 {
		return nil, nil
	}
	units := make([][]string, len(scopes))
	for i, s := range scopes {
		units[i] = []string{s}
	}
	return units, nil
}

// CollectScopes implements collect.ScopedCollector.
func (c *Collector) CollectScopes(ctx context.Context, cfg map[string]string, scopes []string) (collect.Part, error) {
	if len(scopes) == 0 {
		return collect.Part{}, errors.New("CollectScopes: no scope to read")
	}
	part, err := c.collectPart(withConfigCache(ctx), cfg, scopes)
	if err != nil && !errors.Is(err, collect.ErrPermanent) && isPermanentAWSErr(err) {
		return part, fmt.Errorf("%w: %v", collect.ErrPermanent, err)
	}
	return part, err
}

// Join implements collect.ScopedCollector.
func (c *Collector) Join(ctx context.Context, cfg map[string]string, parts []collect.Part, unread []string) (collect.Result, error) {
	if len(parts) == 0 {
		return collect.Result{}, errors.New("Join: no scope reported")
	}
	return c.join(ctx, cfg, parts, unread)
}

// join assembles one sweep from its parts: what needs every scope's output,
// regional and global (the account anchor, cross-asset facts, tags listed in
// one region for a resource another scope read, GuardDuty's principals), the
// scope ledger, and the partial verdict over every part's notes. unread are
// scopes no part read: unread, so the sweep is partial, nothing in them is
// complete, and GuardDuty closes nothing.
func (c *Collector) join(ctx context.Context, cfg map[string]string, parts []collect.Part, unread []string) (collect.Result, error) {
	carries := make([]partCarry, len(parts))
	for i, p := range parts {
		if err := json.Unmarshal(p.Carry, &carries[i]); err != nil {
			return collect.Result{}, fmt.Errorf("join: part %v: %w", p.Scopes, err)
		}
	}
	result := collect.MergeParts(parts)
	result.BudgetOnly = false // the merged notes decide it (notes.apply)
	ctx, notes := withPartialNotes(ctx)
	var (
		accountID  string
		now        time.Time
		swept      sweepLedger
		reach      = unreachableRegions{}
		tally      = &sweepTally{}
		tags       = newResourceTagSweep()
		eksListed  = map[string]bool{}
		gdUnread   = &guardDutyUnread{regions: map[string]string{}}
		peeringIDs []string
		peerings   = map[string][]asset.Edge{}
		seenPkgs   = map[string]bool{}
		packages   []asset.Asset
	)
	for i, pc := range carries {
		if accountID == "" {
			accountID = pc.AccountID
		} else if pc.AccountID != "" && pc.AccountID != accountID {
			return collect.Result{}, fmt.Errorf("join: part %v read account %s, not %s", parts[i].Scopes, pc.AccountID, accountID)
		}
		if now.IsZero() || pc.Now.Before(now) {
			now = pc.Now
		}
		swept.merge(pc.Ledger)
		reach.merge(pc.Reach)
		tally.merge(pc.Tally)
		tags.merge(pc.Tags)
		for _, r := range pc.EKSListed {
			eksListed[r] = true
		}
		gdUnread.merge(pc.GuardDuty)
		notes.merge(pc.Notes)
		for _, id := range slices.Sorted(maps.Keys(pc.Peerings)) {
			if _, seen := peerings[id]; !seen {
				peerings[id] = pc.Peerings[id]
				peeringIDs = append(peeringIDs, id)
			}
		}
		for _, a := range pc.Packages {
			if !seenPkgs[a.ID] {
				seenPkgs[a.ID] = true
				packages = append(packages, a)
			}
		}
	}
	if len(unread) > 0 {
		log.FromContext(ctx).Warn().Str("account_id", accountID).Strs("unread", unread).
			Msg("scopes of a split sweep did not report; they are unread and nothing in them is complete")
		swept.notStarted(unread)
		// A bucket the global scope listed in a region no part read has no
		// tag listing behind it: its tags are unknown, never "untagged".
		tags.merge(tagsCarry{Unread: unread})
		// Global services claim under "global/", not under their unit's
		// scope name, so the sync's own chokepoint cannot match them.
		if slices.Contains(unread, globalServicesScope) {
			result.DropCompleteIn([]string{strings.TrimSuffix(globalScopePrefix, "/")})
		}
	}

	// Emit the cloud_account anchor node once per sync, unconditionally — not
	// gated on EC2 instances existing. Without this, an account with zero EC2
	// instances anywhere never gets an "aws:<accountID>" node, leaving
	// grants_access_to/grants_admin SSO edges pointing at a nonexistent asset.
	if accountID != "" {
		result.Assets = slices.Insert(result.Assets, 0, accountAsset(accountID, cfg[collect.AccountNameConfigKey], now))
	}
	result.Assets = append(result.Assets, packages...)
	for _, id := range peeringIDs {
		result.Edges = append(result.Edges, peerings[id]...)
	}

	swept.record(ctx, accountID, result.ScopeDurations, &result)
	reach.apply(ctx, &result)

	// Every call AWS refused, none failing for any other reason: the connector
	// cannot read this account at all, which is an error to fix, not a sweep
	// that happened to come back partial.
	if tally.allRefused() {
		return collect.Result{}, fmt.Errorf("%w: AWS refused every collection call for account %s — the connector's credentials or role permissions are unusable", collect.ErrPermanent, accountID)
	}
	// What the global services scope did not return was read by its region.
	stampRegionScope(result.Assets)
	result.Assets = joinCrossAssetFacts(result.Assets) // needs every collector's output, regional and global
	result.Edges = resolveInjectedSecrets(result.Assets, result.Edges, accountID)
	tags.stamp(result.Assets)
	collect.AddExposedSecrets(&result)

	// GuardDuty principals join their inventoried IAM path, then the EKS clusters
	// GuardDuty names that the inventory does not hold are reported. Runs last so
	// it sees every asset and every provider finding collected above.
	bindGuardDutyPrincipals(result.Findings, result.Assets)
	result.Findings = append(result.Findings, uninventoriedEKSClusterFindings(result.Findings, result.Assets, eksListed, now)...)
	if accountID != "" {
		gdUnread.apply(&result, accountID, now)
	}
	notes.apply(&result)
	return result, nil
}

// partCarry is what one part of a sweep hands join besides its Result: the
// sweep state each scope adds to and join reads once over all of them. It
// is spooled as JSON between the scope's job and the run's, so each field is
// an exported, encodable mirror of that state (TestSplitSweepEqualsTheSingleJobSweep).
type partCarry struct {
	Now       time.Time               `json:"now"`
	AccountID string                  `json:"account_id"`
	Ledger    ledgerCarry             `json:"ledger"`
	Reach     map[string]reachCarry   `json:"reach,omitempty"`
	Tally     tallyCarry              `json:"tally"`
	Tags      tagsCarry               `json:"tags"`
	EKSListed []string                `json:"eks_listed,omitempty"`
	GuardDuty guardDutyCarry          `json:"guardduty"`
	Notes     notesCarry              `json:"notes"`
	Peerings  map[string][]asset.Edge `json:"peerings,omitempty"`
	Packages  []asset.Asset           `json:"packages,omitempty"`
}

type ledgerCarry struct {
	Read        []string `json:"read,omitempty"`
	Unread      []string `json:"unread,omitempty"`
	Unreachable []string `json:"unreachable,omitempty"`
}

func (l *sweepLedger) carry() ledgerCarry {
	return ledgerCarry{Read: l.read, Unread: l.unread, Unreachable: l.unreachable}
}

func (l *sweepLedger) merge(c ledgerCarry) {
	l.read = append(l.read, c.Read...)
	l.unread = append(l.unread, c.Unread...)
	l.unreachable = append(l.unreachable, c.Unreachable...)
}

type reachCarry struct {
	EC2    string `json:"ec2"`
	Other  string `json:"other,omitempty"`
	Others int    `json:"others,omitempty"`
	Failed int    `json:"failed,omitempty"`
}

func (u unreachableRegions) carry() map[string]reachCarry {
	out := make(map[string]reachCarry, len(u))
	for region, r := range u {
		out[region] = reachCarry{EC2: r.ec2, Other: r.other, Others: r.others, Failed: r.failed}
	}
	return out
}

func (u unreachableRegions) merge(c map[string]reachCarry) {
	for region, r := range c {
		u[region] = regionReach{ec2: r.EC2, other: r.Other, others: r.Others, failed: r.Failed}
	}
}

type tallyCarry struct {
	Ran        int `json:"ran"`
	AuthFailed int `json:"auth_failed"`
}

func (t *sweepTally) carry() tallyCarry {
	t.mu.Lock()
	defer t.mu.Unlock()
	return tallyCarry{Ran: t.ran, AuthFailed: t.authFailed}
}

func (t *sweepTally) merge(c tallyCarry) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.ran += c.Ran
	t.authFailed += c.AuthFailed
}

type tagsCarry struct {
	ByARN  map[string]map[string]string `json:"by_arn,omitempty"`
	Unread []string                     `json:"unread,omitempty"`
}

func (t *resourceTagSweep) carry() tagsCarry {
	t.mu.Lock()
	defer t.mu.Unlock()
	return tagsCarry{ByARN: t.byARN, Unread: slices.Sorted(maps.Keys(t.unread))}
}

func (t *resourceTagSweep) merge(c tagsCarry) {
	t.mu.Lock()
	defer t.mu.Unlock()
	maps.Copy(t.byARN, c.ByARN)
	for _, r := range c.Unread {
		t.unread[r] = true
	}
}

type guardDutyCarry struct {
	Regions        map[string]string `json:"regions,omitempty"`
	Complete       int               `json:"complete"`
	RegionsUnknown bool              `json:"regions_unknown,omitempty"`
	Unreachable    []string          `json:"unreachable,omitempty"`
}

func (u *guardDutyUnread) carry() guardDutyCarry {
	u.mu.Lock()
	defer u.mu.Unlock()
	return guardDutyCarry{Regions: u.regions, Complete: u.complete, RegionsUnknown: u.regionsUnknown,
		Unreachable: slices.Sorted(maps.Keys(u.unreachable))}
}

func (u *guardDutyUnread) merge(c guardDutyCarry) {
	u.mu.Lock()
	defer u.mu.Unlock()
	maps.Copy(u.regions, c.Regions)
	u.complete += c.Complete
	u.regionsUnknown = u.regionsUnknown || c.RegionsUnknown
	for _, r := range c.Unreachable {
		if u.unreachable == nil {
			u.unreachable = map[string]bool{}
		}
		u.unreachable[r] = true
	}
}

type causeCarry struct {
	What   string   `json:"what"`
	Class  string   `json:"class"`
	Scopes []string `json:"scopes"`
}

type notesCarry struct {
	Causes     []causeCarry         `json:"causes,omitempty"`
	Budget     []string             `json:"budget,omitempty"`
	Other      bool                 `json:"other,omitempty"`
	NotOffered []collect.NotOffered `json:"not_offered,omitempty"`
}

func (n *partialNotes) carry() notesCarry {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := notesCarry{Budget: slices.Sorted(maps.Keys(n.budget)), Other: n.other}
	for c, scopes := range n.scopes {
		out.Causes = append(out.Causes, causeCarry{What: c.what, Class: c.class, Scopes: scopes})
	}
	for no := range n.notOffered {
		out.NotOffered = append(out.NotOffered, no)
	}
	return out
}

func (n *partialNotes) merge(c notesCarry) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, cause := range c.Causes {
		key := partialCause{what: cause.What, class: cause.Class}
		for _, s := range cause.Scopes {
			if !slices.Contains(n.scopes[key], s) {
				n.scopes[key] = append(n.scopes[key], s)
			}
		}
	}
	for _, r := range c.Budget {
		n.budget[r] = true
	}
	n.other = n.other || c.Other
	for _, no := range c.NotOffered {
		n.notOffered[no] = true
	}
}
