package aws

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	cloudtrailtypes "github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"

	"github.com/vulngraph/vulngraph/pkg/log"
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
// sweep, and a scope last read before it is reported unread when quiet.
const ProbeLookback = time.Hour

const (
	// probeMaxPages bounds one region's paging: 50 events a page.
	probeMaxPages = 20
	// probeRegionConcurrency lets every region of an account be read in one
	// wave: LookupEvents is throttled per account and region, so regions do
	// not compete.
	probeRegionConcurrency = 32
	// ProbeRegionTimeout bounds one region's history read. All regions run at
	// once, so it also bounds the whole probe.
	ProbeRegionTimeout = 30 * time.Second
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

// Scopes returns the changed scopes, sorted.
func (p ChangeProbe) Scopes() []string {
	out := make([]string, 0, len(p.Changed))
	for _, w := range p.Changed {
		out = append(out, w.Scope)
	}
	slices.Sort(out)
	return out
}

// probeIgnoredServices are services whose writes change nothing the inventory
// holds: sign-in, session credentials and the console shell.
var probeIgnoredServices = map[string]bool{
	"sts.amazonaws.com":        true,
	"signin.amazonaws.com":     true,
	"sso-oauth.amazonaws.com":  true,
	"portal.sso.amazonaws.com": true,
	"cloudshell.amazonaws.com": true,
}

// probeIgnoredEvents are write calls that change no inventoried resource:
// what AWS agents and services report continuously, the Identity Center
// portal's sign-in calls, and the IAM report generation every sync itself
// starts (iam_roles.go, iam_root.go). Counted, they would make every busy
// account, and every synced one, look changed on every probe.
var probeIgnoredEvents = map[string]bool{
	"iam.amazonaws.com/GenerateCredentialReport":               true,
	"iam.amazonaws.com/GenerateServiceLastAccessedDetails":     true,
	"sso.amazonaws.com/Authenticate":                           true,
	"sso.amazonaws.com/Federate":                               true,
	"sso.amazonaws.com/Logout":                                 true,
	"sso.amazonaws.com/GetRoleCredentials":                     true,
	"logs.amazonaws.com/CreateLogStream":                       true,
	"ssm.amazonaws.com/UpdateInstanceInformation":              true,
	"ssm.amazonaws.com/UpdateInstanceAssociationStatus":        true,
	"ssm.amazonaws.com/PutInventory":                           true,
	"ssm.amazonaws.com/PutComplianceItems":                     true,
	"ssm.amazonaws.com/StartSession":                           true,
	"ssm.amazonaws.com/ResumeSession":                          true,
	"ssm.amazonaws.com/TerminateSession":                       true,
	"ecs.amazonaws.com/SubmitTaskStateChange":                  true,
	"ecs.amazonaws.com/SubmitContainerStateChange":             true,
	"ecs.amazonaws.com/SubmitAttachmentStateChanges":           true,
	"securityhub.amazonaws.com/BatchImportFindings":            true,
	"securityhub.amazonaws.com/BatchUpdateFindings":            true,
	"config.amazonaws.com/PutEvaluations":                      true,
	"autoscaling.amazonaws.com/RecordLifecycleActionHeartbeat": true,
	"autoscaling.amazonaws.com/CompleteLifecycleAction":        true,
	"kms.amazonaws.com/CreateGrant":                            true,
	"kms.amazonaws.com/RetireGrant":                            true,
	"athena.amazonaws.com/StartQueryExecution":                 true,
}

// probeGlobalServices are the services the global services scope reads
// (globalservices.go). Their events belong to that scope whichever region
// CloudTrail records them in: Identity Center's in its home region, S3's in
// the bucket's.
var probeGlobalServices = map[string]bool{
	"iam.amazonaws.com":           true,
	"organizations.amazonaws.com": true,
	"route53.amazonaws.com":       true,
	"cloudfront.amazonaws.com":    true,
	"s3.amazonaws.com":            true,
	"sso.amazonaws.com":           true,
	"sso-directory.amazonaws.com": true,
	"identitystore.amazonaws.com": true,
	"waf.amazonaws.com":           true,
	"cloudtrail.amazonaws.com":    true,
}

// probeIdentity is who Vulngraph itself calls AWS as in the account: the
// connector's role, or its access key. Its own calls are never a change.
type probeIdentity struct {
	roleARN     string
	accessKeyID string
}

// cloudTrailRecord is the part of an event's CloudTrail record the probe reads.
type cloudTrailRecord struct {
	ErrorCode    string `json:"errorCode"`
	UserIdentity struct {
		Type           string `json:"type"`
		InvokedBy      string `json:"invokedBy"`
		AccessKeyID    string `json:"accessKeyId"`
		SessionContext struct {
			SessionIssuer struct {
				ARN string `json:"arn"`
			} `json:"sessionIssuer"`
		} `json:"sessionContext"`
	} `json:"userIdentity"`
}

// relevantWrite reports whether a write event can have changed inventory a
// person or their tooling changed. A failed call changed nothing; a call AWS
// made on its own (a service, a service-linked role, a call another service
// made for the caller) is churn the periodic sweep picks up. CloudFormation
// is the exception: a stack deploy is the change. So is Identity Center's
// IAM provisioning (ssoProvisioning). An unparsable record
// counts, so a format change can only bring syncs forward.
func relevantWrite(ev cloudtrailtypes.Event, self probeIdentity) bool {
	source, name := sdk.ToString(ev.EventSource), sdk.ToString(ev.EventName)
	if ev.EventTime == nil || probeIgnoredServices[source] || probeIgnoredEvents[source+"/"+name] {
		return false
	}
	var r cloudTrailRecord
	if json.Unmarshal([]byte(sdk.ToString(ev.CloudTrailEvent)), &r) != nil {
		return true
	}
	id := r.UserIdentity
	issuer := id.SessionContext.SessionIssuer.ARN
	switch {
	case r.ErrorCode != "":
		return false
	case ssoProvisioning(source, id.InvokedBy, issuer):
		return true
	case id.Type == "AWSService":
		return false
	case id.InvokedBy != "" && id.InvokedBy != "cloudformation.amazonaws.com" &&
		(id.InvokedBy == "AWS Internal" || strings.HasSuffix(id.InvokedBy, ".amazonaws.com")):
		return false
	case strings.Contains(issuer, ":role/aws-service-role/"):
		return false
	case self.roleARN != "" && issuer == self.roleARN:
		return false
	case self.accessKeyID != "" && id.AccessKeyID == self.accessKeyID:
		return false
	}
	return true
}

// ssoProvisioning reports an IAM write Identity Center makes in a member
// account (the AWSReservedSSO_* roles of a provisioned permission set). It
// comes from a service, but it is a privilege change a person asked for.
func ssoProvisioning(source, invokedBy, issuer string) bool {
	return source == "iam.amazonaws.com" && (invokedBy == "sso.amazonaws.com" || strings.HasSuffix(issuer, "/AWSServiceRoleForSSO"))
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
	self := probeIdentity{roleARN: cfg["role_arn"], accessKeyID: cfg["aws_access_key_id"]}
	return probeChanges(ctx, cloudtrail.NewFromConfig(awsCfg), globalRegionFor(cfg["region"]), self, reads, now), nil
}

// probeScopes is the probe's view of an account's scopes: when a write to
// each starts to count, and which were last read before the lookback.
type probeScopes struct {
	cutoff  map[string]time.Time
	clamped map[string]bool
	global  bool
}

// scopeOf is the scope an event recorded in region belongs to, "" if none
// the probe reads.
func (s probeScopes) scopeOf(region, globalRegion, source string) string {
	if s.global && probeGlobalServices[source] {
		return globalServicesScope
	}
	if _, ok := s.cutoff[region]; ok {
		return region
	}
	if s.global && region == globalRegion {
		return globalServicesScope
	}
	return ""
}

// regionRead is one region's history read.
type regionRead struct {
	region string
	found  map[string]ScopeWrite
	unread string
}

func probeChanges(ctx context.Context, client cloudTrailLookup, globalRegion string, self probeIdentity, reads map[string]time.Time, now time.Time) ChangeProbe {
	floor := now.Add(-ProbeLookback)
	scopes := probeScopes{cutoff: map[string]time.Time{}, clamped: map[string]bool{}}
	regionSet := map[string]bool{}
	for scope, read := range reads {
		if read.Before(floor) {
			read = floor
			scopes.clamped[scope] = true
		}
		scopes.cutoff[scope] = read
		if scope == globalServicesScope {
			scopes.global = true
			regionSet[globalRegion] = true
		} else {
			regionSet[scope] = true
		}
	}
	regions := slices.Sorted(maps.Keys(regionSet))
	results := make([]regionRead, len(regions))
	var wg sync.WaitGroup
	sem := make(chan struct{}, probeRegionConcurrency)
	for i, region := range regions {
		// Set first: a read that panics leaves the region unread.
		results[i] = regionRead{region: region, found: map[string]ScopeWrite{}, unread: "the probe did not finish"}
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			defer func() {
				if rec := recover(); rec != nil {
					log.FromContext(ctx).Error().Any("panic", rec).Str("region", region).
						Msg("change probe: a region's CloudTrail read panicked; its scopes are unread this tick")
				}
			}()
			rctx, cancel := context.WithTimeout(ctx, ProbeRegionTimeout)
			defer cancel()
			results[i].unread = readRegionHistory(rctx, client, &results[i], scopes, globalRegion, self, now)
		}()
	}
	wg.Wait()
	return mergeProbe(results, scopes, globalRegion)
}

// mergeProbe joins the region reads. A scope is changed when any read found a
// write to it; otherwise it is unread when a read that could hold its events
// failed (any region, for global services), or when its last read predates
// the lookback, whose earlier part was never read; otherwise it is quiet.
func mergeProbe(results []regionRead, scopes probeScopes, globalRegion string) ChangeProbe {
	out := ChangeProbe{Unread: map[string]string{}}
	failed := map[string]string{}
	for _, r := range results {
		for scope, w := range r.found {
			if i := slices.IndexFunc(out.Changed, func(c ScopeWrite) bool { return c.Scope == scope }); i < 0 {
				out.Changed = append(out.Changed, w)
			} else if w.At.Before(out.Changed[i].At) {
				out.Changed[i] = w
			}
		}
		if r.unread != "" {
			failed[r.region] = r.unread
		}
	}
	slices.SortFunc(out.Changed, func(a, b ScopeWrite) int { return strings.Compare(a.Scope, b.Scope) })
	for scope := range scopes.cutoff {
		if slices.ContainsFunc(out.Changed, func(c ScopeWrite) bool { return c.Scope == scope }) {
			continue
		}
		region := scope
		if scope == globalServicesScope {
			region = globalRegion
		}
		switch {
		case failed[region] != "":
			out.Unread[scope] = failed[region]
		case scope == globalServicesScope && len(failed) > 0:
			first := slices.Sorted(maps.Keys(failed))[0]
			out.Unread[scope] = first + ": " + failed[first]
		case scopes.clamped[scope]:
			out.Unread[scope] = "last read before the probe's one-hour lookback"
		}
	}
	return out
}

// readRegionHistory pages one region's write events and keeps each scope's
// earliest relevant write after its cutoff. It returns why the history since
// the earliest cutoff it needs was not read in full, "" when it was.
func readRegionHistory(ctx context.Context, client cloudTrailLookup, r *regionRead, scopes probeScopes, globalRegion string, self probeIdentity, now time.Time) string {
	start := now
	for scope, cutoff := range scopes.cutoff {
		if (scope == r.region || scope == globalServicesScope) && cutoff.Before(start) {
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
			if !relevantWrite(ev, self) {
				continue
			}
			scope := scopes.scopeOf(r.region, globalRegion, sdk.ToString(ev.EventSource))
			cutoff, ok := scopes.cutoff[scope]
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
