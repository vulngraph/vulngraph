package mcp

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// LiveAssetLocator is the slice of asset.Service the live target needs: the
// graph's row for a resource id. *asset.Service implements it.
type LiveAssetLocator interface {
	GetInventory(ctx context.Context, id string) (asset.Asset, error)
}

// LiveAWSTargeting is serve's LiveAWSCaller: it settles where a live read
// goes before the worker makes it, and says so in the answer (live_target).
//
// A connector reads one account but syncs many regions, and the worker would
// otherwise read every resource in the connector's home region, where a
// resource from any other region is "not found". The region comes from the
// request, else the resource's ARN, else the graph's asset row, else — said
// plainly as a fallback — the connector's home region. The account comes from
// the ARN or the graph; a resource in another account than the one the
// connector's role is in is refused instead of read in the wrong account.
type LiveAWSTargeting struct {
	inner      LiveAWSCaller
	assets     LiveAssetLocator
	connectors liveConnectorGetter
}

// NewLiveAWSTargeting puts target resolution in front of inner (the worker
// client). assets may be nil: every regional read then falls back.
func NewLiveAWSTargeting(inner LiveAWSCaller, assets LiveAssetLocator, connectors liveConnectorGetter) *LiveAWSTargeting {
	return &LiveAWSTargeting{inner: inner, assets: assets, connectors: connectors}
}

// liveKind is what one live action reads: how to name it, which ARNs name
// it, and whether it lives in a region.
type liveKind struct {
	noun string
	// arnService and arnType are the ARN service and resource-type prefix the
	// action accepts; an empty arnService accepts any ARN and reads it whole.
	arnService, arnType string
	// fromARN is the identifier the read takes, given an accepted ARN.
	fromARN func(a liveARN, raw string) string
	// arnRefusal, when set, names why an accepted ARN still cannot be read.
	arnRefusal func(a liveARN) string
	regional   bool
	// connectorAccountOnly: the read searches the connector's own account
	// whatever the resource's account (CloudTrail's LookupEvents), so a
	// resource elsewhere is no reason to refuse it.
	connectorAccountOnly bool
}

// classicLBRefusal refuses a Classic Load Balancer ARN
// (loadbalancer/<name>, no app/, net/ or gwy/ type segment).
func classicLBRefusal(a liveARN) string {
	rest := strings.TrimPrefix(a.Resource, "loadbalancer/")
	for _, typ := range []string{"app/", "net/", "gwy/"} {
		if strings.HasPrefix(rest, typ) {
			return ""
		}
	}
	return "it is a Classic Load Balancer; describe_load_balancer reads only ELBv2 (application, network and gateway) load balancers"
}

func afterType(prefix string) func(liveARN, string) string {
	return func(a liveARN, _ string) string { return strings.TrimPrefix(a.Resource, prefix) }
}

func wholeARN(_ liveARN, raw string) string { return raw }

var liveKinds = map[string]liveKind{
	"describe_instance": {noun: "instance", arnService: "ec2", arnType: "instance/",
		fromARN: afterType("instance/"), regional: true},
	"describe_security_group": {noun: "security group", arnService: "ec2", arnType: "security-group/",
		fromARN: afterType("security-group/"), regional: true},
	"describe_load_balancer": {noun: "load balancer", arnService: "elasticloadbalancing", arnType: "loadbalancer/",
		fromARN: wholeARN, arnRefusal: classicLBRefusal, regional: true},
	"list_role_policies": {noun: "IAM role", arnService: "iam", arnType: "role/",
		fromARN: func(_ liveARN, raw string) string { return roleNameFromARN(raw) }},
	"describe_bucket": {noun: "S3 bucket", arnService: "s3",
		fromARN: func(a liveARN, _ string) string { b, _, _ := strings.Cut(a.Resource, "/"); return b }},
	"lookup_cloudtrail_events": {noun: "resource", fromARN: wholeARN, regional: true, connectorAccountOnly: true},
}

// Where a live read's region came from (live_target.region_source).
const (
	regionFromRequest   = "request"
	regionFromARN       = "arn"
	regionFromGraph     = "graph"
	regionFromConnector = "connector_default"
	regionNotRegional   = "not_regional"
)

// liveTarget is one read's resolved destination.
type liveTarget struct {
	action, op, connectorID string
	kind                    liveKind
	// resource is what the worker reads: the id, name or ARN.
	resource             string
	region, regionSource string
	// graphNote says why the graph did not place a regional resource.
	graphNote                       string
	resourceAccount, accountSource  string
	connectorAccount, connectorHome string
}

func (t liveTarget) fallback() bool { return t.regionSource == regionFromConnector }

func (t liveTarget) fallbackNote() string {
	return fmt.Sprintf("the region was not resolved (%s), so this read used connector %s's home region %s as a fallback; "+
		"a resource in another region is not found there, so pass region or the resource's ARN", t.graphNote, t.connectorID, t.connectorHome)
}

// fields is the live_target block of the answer.
func (t liveTarget) fields() map[string]any {
	m := map[string]any{"connector_id": t.connectorID, "resource": t.resource, "region_source": t.regionSource}
	if t.region != "" {
		m["region"] = t.region
	}
	switch {
	case t.kind.connectorAccountOnly:
		m["account_check"] = "connector_account_searched"
		account := t.connectorAccount
		if account == "" {
			account = "not recorded"
		}
		m["account_note"] = fmt.Sprintf("CloudTrail is searched in connector %s's own account (%s) only: a principal or resource "+
			"from another account shows only the calls it made in, or that named it in, this account", t.connectorID, account)
	case t.resourceAccount == "":
		m["account_check"] = "resource_account_unknown"
	case t.connectorAccount == "":
		m["account_check"] = "connector_account_unknown"
	default:
		m["account_check"] = "match"
	}
	if t.resourceAccount != "" {
		m["resource_account_id"], m["resource_account_source"] = t.resourceAccount, t.accountSource
	}
	if t.connectorAccount != "" {
		m["connector_account_id"] = t.connectorAccount
	}
	if t.fallback() {
		m["region_fallback"] = true
		m["note"] = t.fallbackNote()
	}
	return m
}

// liveTargetError is a live read refused or answered on serve, with text that
// names what was searched. Every value in it was validated first (an id,
// a region name, a 12-digit account), so it is safe to show.
type liveTargetError struct {
	Class LiveErrorClass
	Text  string
	err   error
}

func (e *liveTargetError) Error() string        { return e.Text }
func (e *liveTargetError) LiveSafeText() string { return e.Text }
func (e *liveTargetError) Unwrap() error        { return e.err }

func (t liveTarget) refuse(class LiveErrorClass, cause error, format string, a ...any) error {
	return &liveTargetError{Class: class, Text: t.op + ": " + string(class) + ": " + fmt.Sprintf(format, a...), err: cause}
}

// explain turns the worker's not-found classes into text naming the search.
func (t liveTarget) explain(err error) error {
	var le *LiveAWSError
	if !errors.As(err, &le) {
		return err
	}
	switch le.Class {
	case LiveErrConnectorNotFound:
		return t.refuse(le.Class, err, "connector %s not found (list_connectors names the AWS connectors)", t.connectorID)
	case LiveErrNotFound:
		where := ""
		if t.kind.regional && t.region != "" {
			where = " in " + t.region
		}
		if t.connectorAccount != "" {
			where += " (account " + t.connectorAccount + ")"
		}
		text := fmt.Sprintf("%s %s not found%s via connector %s", t.kind.noun, t.resource, where, t.connectorID)
		if t.action == "describe_load_balancer" && !strings.HasPrefix(t.resource, "arn:") {
			text += " (only ELBv2 load balancers are read: a Classic Load Balancer of this name is not found here)"
		}
		if t.fallback() {
			text += "; " + t.fallbackNote()
		}
		return t.refuse(le.Class, err, "%s", text)
	case LiveErrCredential:
		if t.region != "" && t.connectorHome != "" && t.region != t.connectorHome {
			return t.refuse(le.Class, err, "the connector's AWS credentials could not be obtained in %s: the region may not be "+
				"enabled for this account (an opt-in region) or may be in another partition than the connector's home region %s; "+
				"otherwise check its role trust and config", t.region, t.connectorHome)
		}
	}
	return err
}

// resolve settles one read's resource, region and account.
func (l *LiveAWSTargeting) resolve(ctx context.Context, action, connectorID, region, resource string) (liveTarget, error) {
	t := liveTarget{action: action, op: "live_aws." + action, connectorID: connectorID, kind: liveKinds[action], resource: resource}
	if validLiveIdentifier(connectorID, liveMaxConnectorIDLen) != nil {
		return t, t.refuse(LiveErrInvalidArgument, nil, "connector_id is empty, too long or holds a control character")
	}
	if validLiveIdentifier(resource, liveMaxResourceLen) != nil {
		return t, t.refuse(LiveErrInvalidArgument, nil, "resource is empty, too long or holds a control character")
	}
	if region != "" && !validLiveRegion(region) {
		return t, t.refuse(LiveErrInvalidArgument, nil, "region is not an AWS region name (like eu-west-1)")
	}
	c, err := l.connectors.Get(ctx, connectorID)
	if errors.Is(err, connector.ErrNotFound) {
		return t, t.refuse(LiveErrConnectorNotFound, err, "connector %s not found (list_connectors names the AWS connectors)", connectorID)
	}
	if err != nil {
		return t, fmt.Errorf("%s: connector %q: %w", t.op, connectorID, err)
	}
	t.connectorAccount, t.connectorHome = liveConnectorAccount(c.Config), c.Config["region"]
	if region != "" {
		t.region, t.regionSource = region, regionFromRequest
	}
	if err := t.fromARN(); err != nil {
		return t, err
	}
	// The graph fills a regional resource's region, and any resource's
	// account (an S3 bucket's ARN carries none, a role name none either).
	if (t.kind.regional && t.region == "") || t.resourceAccount == "" {
		l.fromGraph(ctx, &t, resource)
	}
	if t.region == "" {
		if t.kind.regional {
			t.region, t.regionSource = t.connectorHome, regionFromConnector
		} else {
			t.regionSource = regionNotRegional
		}
	}
	if !t.kind.connectorAccountOnly && t.resourceAccount != "" && t.connectorAccount != "" && t.resourceAccount != t.connectorAccount {
		return t, t.refuse(LiveErrAccountMismatch, nil,
			"%s %s is in AWS account %s (from the %s), but connector %s reads account %s, so no read was made; "+
				"use the connector for account %s (list_connectors)",
			t.kind.noun, t.resource, t.resourceAccount, t.accountSource, connectorID, t.connectorAccount, t.resourceAccount)
	}
	return t, nil
}

// fromARN takes the id, region and account from an ARN resource.
func (t *liveTarget) fromARN() error {
	if !strings.HasPrefix(t.resource, "arn:") {
		return nil
	}
	a, ok := parseLiveARN(t.resource)
	if !ok {
		return t.refuse(LiveErrInvalidArgument, nil, "resource starts with arn: but is not an ARN")
	}
	if t.kind.arnService != "" && (a.Service != t.kind.arnService || !strings.HasPrefix(a.Resource, t.kind.arnType)) {
		return t.refuse(LiveErrInvalidArgument, nil, "the ARN does not name a %s (want arn:<partition>:%s:<region>:<account>:%s…)",
			t.kind.noun, t.kind.arnService, t.kind.arnType)
	}
	if t.kind.arnRefusal != nil {
		if why := t.kind.arnRefusal(a); why != "" {
			return t.refuse(LiveErrInvalidArgument, nil, "%s", why)
		}
	}
	if a.Region != "" {
		if !validLiveRegion(a.Region) {
			return t.refuse(LiveErrInvalidArgument, nil, "the ARN's region is not an AWS region name")
		}
		if t.region != "" && t.region != a.Region {
			return t.refuse(LiveErrInvalidArgument, nil, "region %s and the ARN's region %s differ", t.region, a.Region)
		}
		t.region, t.regionSource = a.Region, regionFromARN
	}
	if a.Account != "" {
		if !liveAccountPattern.MatchString(a.Account) {
			return t.refuse(LiveErrInvalidArgument, nil, "the ARN's account is not a 12-digit AWS account id")
		}
		t.resourceAccount, t.accountSource = a.Account, "arn"
	}
	if t.resource = t.kind.fromARN(a, t.resource); t.resource == "" {
		return t.refuse(LiveErrInvalidArgument, nil, "the ARN names no %s", t.kind.noun)
	}
	return nil
}

// fromGraph fills the region and account the request and ARN left open from
// the graph's asset row. Whatever it cannot fill stays empty, with graphNote
// saying why, so the fallback that follows says it is one. The asset is the
// one the read targets (a group id, a bucket name), else the ARN the caller
// gave, which is what a role or load balancer asset is keyed by.
func (l *LiveAWSTargeting) fromGraph(ctx context.Context, t *liveTarget, raw string) {
	if l.assets == nil {
		t.graphNote = "no graph lookup is wired"
		return
	}
	a, err := l.assets.GetInventory(ctx, t.resource)
	if errors.Is(err, asset.ErrNotFound) && raw != t.resource {
		a, err = l.assets.GetInventory(ctx, raw)
	}
	switch {
	case errors.Is(err, asset.ErrNotFound):
		t.graphNote = "the graph holds no asset with this id"
		return
	case err != nil:
		log.FromContext(ctx).Warn().Err(err).Str("action", t.action).Msg("live aws: graph lookup of the resource's region failed")
		t.graphNote = "the graph lookup failed"
		return
	case a.Provider != asset.ProviderAWS:
		t.graphNote = "the graph's asset with this id is not an AWS resource"
		return
	}
	if t.kind.regional && t.region == "" {
		if validLiveRegion(a.Region) {
			t.region, t.regionSource = a.Region, regionFromGraph
		} else {
			t.graphNote = "the graph's asset has no AWS region"
		}
	}
	if t.resourceAccount == "" && liveAccountPattern.MatchString(a.AccountID) {
		t.resourceAccount, t.accountSource = a.AccountID, "graph"
	}
}

type liveDescribeFunc func(ctx context.Context, connectorID, region, resource string) (map[string]any, error)

func (l *LiveAWSTargeting) describe(ctx context.Context, action, connectorID, region, resource string, call liveDescribeFunc) (map[string]any, error) {
	t, err := l.resolve(ctx, action, connectorID, region, resource)
	if err != nil {
		return nil, err
	}
	res, err := call(ctx, connectorID, t.region, t.resource)
	if err != nil {
		return nil, t.explain(err)
	}
	if res == nil {
		res = map[string]any{}
	}
	res["live_target"] = t.fields()
	return res, nil
}

// DescribeEC2Instance resolves the target, then asks the worker.
func (l *LiveAWSTargeting) DescribeEC2Instance(ctx context.Context, connectorID, region, instanceID string) (map[string]any, error) {
	return l.describe(ctx, "describe_instance", connectorID, region, instanceID, l.inner.DescribeEC2Instance)
}

// DescribeSecurityGroup resolves the target, then asks the worker.
func (l *LiveAWSTargeting) DescribeSecurityGroup(ctx context.Context, connectorID, region, sgID string) (map[string]any, error) {
	return l.describe(ctx, "describe_security_group", connectorID, region, sgID, l.inner.DescribeSecurityGroup)
}

// DescribeLoadBalancer resolves the target, then asks the worker.
func (l *LiveAWSTargeting) DescribeLoadBalancer(ctx context.Context, connectorID, region, lb string) (map[string]any, error) {
	return l.describe(ctx, "describe_load_balancer", connectorID, region, lb, l.inner.DescribeLoadBalancer)
}

// ListRolePolicies resolves the target, then asks the worker.
func (l *LiveAWSTargeting) ListRolePolicies(ctx context.Context, connectorID, region, roleName string) (map[string]any, error) {
	return l.describe(ctx, "list_role_policies", connectorID, region, roleName, l.inner.ListRolePolicies)
}

// DescribeBucket resolves the target, then asks the worker.
func (l *LiveAWSTargeting) DescribeBucket(ctx context.Context, connectorID, region, bucketName string) (map[string]any, error) {
	return l.describe(ctx, "describe_bucket", connectorID, region, bucketName, l.inner.DescribeBucket)
}

// LookupCloudTrailEvents resolves the target, then asks the worker. No
// events from a fallback region prove nothing: the note says so.
func (l *LiveAWSTargeting) LookupCloudTrailEvents(ctx context.Context, connectorID, region, resourceID string, hours, limit int) (map[string]any, error) {
	res, err := l.describe(ctx, "lookup_cloudtrail_events", connectorID, region, resourceID,
		func(ctx context.Context, connectorID, region, resource string) (map[string]any, error) {
			return l.inner.LookupCloudTrailEvents(ctx, connectorID, region, resource, hours, limit)
		})
	if err != nil {
		return nil, err
	}
	lt, _ := res["live_target"].(map[string]any)
	fellBack, _ := lt["region_fallback"].(bool)
	if events, _ := res["events"].([]map[string]any); fellBack && len(events) == 0 {
		lt["note"] = fmt.Sprintf("%v; no events were found in the fallback region, which proves nothing: "+
			"the resource's calls are recorded in its own region", lt["note"])
		lt["empty_result_conclusive"] = false
	}
	return res, nil
}
