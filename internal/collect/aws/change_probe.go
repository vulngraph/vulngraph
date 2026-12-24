package aws

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"time"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	cloudtrailtypes "github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"
)

// The change probe asks an account's CloudTrail event history (LookupEvents,
// granted by SecurityAudit) whether anything wrote to a scope since the sweep
// last read it, so a changed account syncs within minutes instead of waiting
// for its periodic sweep. It only ever accelerates a sync: a quiet or unread
// history is never evidence that the inventory is current, and the periodic
// sweep still reads every scope on its own schedule.

// ProbeLookback is how far back one probe reads. It covers CloudTrail's
// delivery delay (typically about five minutes, up to fifteen) several times
// over, so a change missed by one probe because its sync was still running is
// found again by the next. A change older than this waits for the periodic
// sweep.
const ProbeLookback = time.Hour

const (
	// probeMaxPages bounds one region's paging: 50 events a page.
	probeMaxPages = 20
	// historyRegionTimeout bounds one region's history read.
	historyRegionTimeout = 30 * time.Second
)

// ScopeWrite is the earliest write to a scope after the sweep last read it.
type ScopeWrite struct {
	Scope       string
	EventSource string
	EventName   string
	At          time.Time
}

// ChangeProbe is what one probe of an account's history found.
type ChangeProbe struct {
	// Changed has one entry per scope written since its last read.
	Changed []ScopeWrite
	// Unread maps each scope whose history could not be read in full since
	// its last read to the reason. Nothing is known about those scopes.
	Unread map[string]string
}

// Earliest returns the earliest write the probe found.
func (p ChangeProbe) Earliest() (ScopeWrite, bool) {
	if len(p.Changed) == 0 {
		return ScopeWrite{}, false
	}
	return slices.MinFunc(p.Changed, func(a, b ScopeWrite) int { return a.At.Compare(b.At) }), true
}

// probeIgnoredSources are services whose writes change nothing the inventory
// holds: sign-in, session credentials and the console shell.
var probeIgnoredSources = map[string]bool{
	"sts.amazonaws.com":        true,
	"signin.amazonaws.com":     true,
	"sso.amazonaws.com":        true,
	"sso-oauth.amazonaws.com":  true,
	"cloudshell.amazonaws.com": true,
}

// probeIgnoredEvents are write calls AWS agents and services make
// continuously without changing an inventoried resource. Counted, they would
// make every busy account look changed on every probe.
var probeIgnoredEvents = map[string]bool{
	"logs.amazonaws.com/CreateLogStream":                true,
	"ssm.amazonaws.com/UpdateInstanceInformation":       true,
	"ssm.amazonaws.com/UpdateInstanceAssociationStatus": true,
	"ssm.amazonaws.com/PutInventory":                    true,
	"ssm.amazonaws.com/PutComplianceItems":              true,
	"ssm.amazonaws.com/StartSession":                    true,
	"ssm.amazonaws.com/ResumeSession":                   true,
	"ssm.amazonaws.com/TerminateSession":                true,
	"ecs.amazonaws.com/SubmitTaskStateChange":           true,
	"ecs.amazonaws.com/SubmitContainerStateChange":      true,
	"ecs.amazonaws.com/SubmitAttachmentStateChanges":    true,
	"kms.amazonaws.com/CreateGrant":                     true,
	"kms.amazonaws.com/RetireGrant":                     true,
	"athena.amazonaws.com/StartQueryExecution":          true,
	"cloudtrail.amazonaws.com/LookupEvents":             true,
}

// probeGlobalSources are the services the global services scope reads whose
// events CloudTrail records in the partition's global region.
var probeGlobalSources = map[string]bool{
	"iam.amazonaws.com":           true,
	"organizations.amazonaws.com": true,
	"route53.amazonaws.com":       true,
	"cloudfront.amazonaws.com":    true,
	"s3.amazonaws.com":            true,
	"sso-directory.amazonaws.com": true,
	"identitystore.amazonaws.com": true,
	"waf.amazonaws.com":           true,
}

// relevantWrite reports whether a write event can have changed inventory.
// A failed call changed nothing.
func relevantWrite(ev cloudtrailtypes.Event) bool {
	source, name := sdk.ToString(ev.EventSource), sdk.ToString(ev.EventName)
	if ev.EventTime == nil || probeIgnoredSources[source] || probeIgnoredEvents[source+"/"+name] {
		return false
	}
	var record struct {
		ErrorCode string `json:"errorCode"`
	}
	if raw := sdk.ToString(ev.CloudTrailEvent); raw != "" && json.Unmarshal([]byte(raw), &record) == nil && record.ErrorCode != "" {
		return false
	}
	return true
}

type cloudTrailLookup interface {
	LookupEvents(context.Context, *cloudtrail.LookupEventsInput, ...func(*cloudtrail.Options)) (*cloudtrail.LookupEventsOutput, error)
}

// ProbeChanges reads the account's write history for every scope in reads
// (when each was last read in full) and reports the scopes written since.
// A scope absent from reads has never been read, so its sweep reads it first
// anyway and it is not probed.
func (c *Collector) ProbeChanges(ctx context.Context, cfg map[string]string, reads map[string]time.Time, now time.Time) (ChangeProbe, error) {
	ctx = withConfigCache(ctx)
	awsCfg, err := baseConfig(ctx, cfg)
	if err != nil {
		return ChangeProbe{}, fmt.Errorf("ProbeChanges: %w", err)
	}
	return probeChanges(ctx, cloudtrail.NewFromConfig(awsCfg), globalRegionFor(cfg["region"]), reads, now), nil
}

// historyRegion is one region's history read: the scopes CloudTrail records
// there, each with the instant after which a write to it counts, and what the
// read found.
type historyRegion struct {
	region string
	scopes map[string]time.Time // scope -> read cutoff
	found  map[string]ScopeWrite
	unread string
}

func probeChanges(ctx context.Context, client cloudTrailLookup, globalRegion string, reads map[string]time.Time, now time.Time) ChangeProbe {
	floor := now.Add(-ProbeLookback)
	byRegion := map[string]*historyRegion{}
	for scope, read := range reads {
		region := scope
		if scope == globalServicesScope {
			region = globalRegion
		}
		r := byRegion[region]
		if r == nil {
			r = &historyRegion{region: region, scopes: map[string]time.Time{}, found: map[string]ScopeWrite{}}
			byRegion[region] = r
		}
		if read.Before(floor) {
			read = floor
		}
		r.scopes[scope] = read
	}
	regions := make([]*historyRegion, 0, len(byRegion))
	for _, name := range slices.Sorted(maps.Keys(byRegion)) {
		regions = append(regions, byRegion[name])
	}
	eachBounded(ctx, len(regions), historyRegionTimeout, "cloudtrail:LookupEvents", func(ctx context.Context, i int) {
		// Set first: a read that panics leaves the region unread.
		regions[i].unread = "the probe did not finish"
		regions[i].unread = readRegionHistory(ctx, client, regions[i], globalRegion, now)
	})
	out := ChangeProbe{Unread: map[string]string{}}
	for _, r := range regions {
		for _, scope := range slices.Sorted(maps.Keys(r.scopes)) {
			if w, ok := r.found[scope]; ok {
				out.Changed = append(out.Changed, w)
			} else if r.unread != "" {
				out.Unread[scope] = r.unread
			}
		}
	}
	return out
}

// readRegionHistory pages one region's write events and keeps each scope's
// earliest relevant write after its cutoff. It returns why the
// history since the earliest cutoff was not read in full, "" when it was.
func readRegionHistory(ctx context.Context, client cloudTrailLookup, r *historyRegion, globalRegion string, now time.Time) string {
	start := now
	for _, cutoff := range r.scopes {
		if cutoff.Before(start) {
			start = cutoff
		}
	}
	if !start.Before(now) {
		return ""
	}
	var next *string
	seen := map[string]bool{}
	for range probeMaxPages {
		out, err := client.LookupEvents(ctx, &cloudtrail.LookupEventsInput{
			LookupAttributes: []cloudtrailtypes.LookupAttribute{{
				AttributeKey: cloudtrailtypes.LookupAttributeKeyReadOnly, AttributeValue: sdk.String("false"),
			}},
			StartTime: sdk.Time(start), EndTime: sdk.Time(now),
			MaxResults: sdk.Int32(50), NextToken: next,
		}, func(o *cloudtrail.Options) { o.Region = r.region })
		if err != nil {
			return errorClass(err)
		}
		for _, ev := range out.Events {
			if !relevantWrite(ev) {
				continue
			}
			scope := eventScope(r, globalRegion, sdk.ToString(ev.EventSource))
			cutoff, ok := r.scopes[scope]
			at := *ev.EventTime
			if !ok || !at.After(cutoff) {
				continue
			}
			if prev, seen := r.found[scope]; !seen || at.Before(prev.At) {
				r.found[scope] = ScopeWrite{Scope: scope, EventSource: sdk.ToString(ev.EventSource), EventName: sdk.ToString(ev.EventName), At: at}
			}
		}
		token := sdk.ToString(out.NextToken)
		if token == "" {
			return ""
		}
		if seen[token] {
			return "CloudTrail repeated a page token"
		}
		seen[token] = true
		next = out.NextToken
	}
	return "more write events than one probe reads"
}

// eventScope is the scope an event recorded in r's region belongs to: the
// region itself, or global services for a global service's event in the
// global region (or any event there when the region is not a scope).
func eventScope(r *historyRegion, globalRegion, source string) string {
	if r.region != globalRegion {
		return r.region
	}
	_, regional := r.scopes[r.region]
	if _, global := r.scopes[globalServicesScope]; global && (probeGlobalSources[source] || !regional) {
		return globalServicesScope
	}
	return r.region
}
