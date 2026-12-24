package aws

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	cloudtrailtypes "github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"
	"github.com/stretchr/testify/require"
)

// fakeHistory serves canned write-event pages per region and records each call.
type fakeHistory struct {
	mu     sync.Mutex
	pages  map[string][][]cloudtrailtypes.Event
	errs   map[string]error
	calls  []*cloudtrail.LookupEventsInput
	region []string
}

func (f *fakeHistory) LookupEvents(_ context.Context, in *cloudtrail.LookupEventsInput, opts ...func(*cloudtrail.Options)) (*cloudtrail.LookupEventsOutput, error) {
	var o cloudtrail.Options
	for _, opt := range opts {
		opt(&o)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, in)
	f.region = append(f.region, o.Region)
	if err := f.errs[o.Region]; err != nil {
		return nil, err
	}
	page := 0
	if in.NextToken != nil {
		page = int(sdk.ToString(in.NextToken)[0] - '0')
	}
	pages := f.pages[o.Region]
	if page >= len(pages) {
		return &cloudtrail.LookupEventsOutput{}, nil
	}
	out := &cloudtrail.LookupEventsOutput{Events: pages[page]}
	if page+1 < len(pages) {
		out.NextToken = sdk.String(string(rune('0' + page + 1)))
	}
	return out, nil
}

const ownRole = "arn:aws:iam::123456789012:role/GraphReadOnly"

func write(source, name string, at time.Time) cloudtrailtypes.Event {
	return withRecord(source, name, at, `{"userIdentity":{"type":"AssumedRole","sessionContext":{"sessionIssuer":{"arn":"arn:aws:iam::123456789012:role/Admin"}}}}`)
}

func withRecord(source, name string, at time.Time, record string) cloudtrailtypes.Event {
	return cloudtrailtypes.Event{EventSource: sdk.String(source), EventName: sdk.String(name), EventTime: sdk.Time(at), CloudTrailEvent: sdk.String(record)}
}

func TestProbeChanges_ReportsEarliestRelevantWritePerScopeSinceItsRead(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	read := now.Add(-20 * time.Minute)
	failed := withRecord("ec2.amazonaws.com", "RunInstances", now.Add(-time.Minute), `{"errorCode":"UnauthorizedOperation"}`)
	history := &fakeHistory{pages: map[string][][]cloudtrailtypes.Event{
		"eu-west-1": {
			{failed, write("logs.amazonaws.com", "CreateLogStream", now.Add(-2*time.Minute)), write("ec2.amazonaws.com", "AuthorizeSecurityGroupIngress", now.Add(-5*time.Minute))},
			{write("ec2.amazonaws.com", "CreateTags", now.Add(-9*time.Minute)), write("ec2.amazonaws.com", "RunInstances", now.Add(-30*time.Minute))},
		},
		"us-east-1": {{write("iam.amazonaws.com", "AttachRolePolicy", now.Add(-3*time.Minute)), write("sts.amazonaws.com", "AssumeRole", now.Add(-time.Minute))}},
	}}
	got := probeChanges(context.Background(), history, "us-east-1", probeIdentity{roleARN: ownRole}, map[string]time.Time{
		"eu-west-1": read, "us-east-1": read, globalServicesScope: read,
	}, now)

	require.Equal(t, []ScopeWrite{
		{Scope: "eu-west-1", EventSource: "ec2.amazonaws.com", EventName: "CreateTags", At: now.Add(-9 * time.Minute)},
		{Scope: globalServicesScope, EventSource: "iam.amazonaws.com", EventName: "AttachRolePolicy", At: now.Add(-3 * time.Minute)},
	}, got.Changed, "a write before the scope's read, a failed call and agent noise are not changes")
	require.Empty(t, got.Unread, "us-east-1 was read in full and is quiet: quiet, not unread")
	require.Equal(t, []string{"eu-west-1", globalServicesScope}, got.Scopes())
	earliest, ok := got.Earliest()
	require.True(t, ok)
	require.Equal(t, now.Add(-9*time.Minute), earliest.At)
	for _, in := range history.calls {
		require.Equal(t, read, sdk.ToTime(in.StartTime))
		require.Equal(t, cloudtrailtypes.LookupAttributeKeyReadOnly, in.LookupAttributes[0].AttributeKey)
		require.Equal(t, "false", sdk.ToString(in.LookupAttributes[0].AttributeValue))
	}
}

// Every sync starts IAM report jobs and reads as the connector's own role;
// counting those would re-sync every account about every fifteen minutes.
// AWS's own calls are churn too, CloudFormation deploys are not.
func TestRelevantWrite_IgnoresOwnCallsAndAWSServiceChurn(t *testing.T) {
	at := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	self := probeIdentity{roleARN: ownRole, accessKeyID: "AKIAOWNKEY"}
	for name, tc := range map[string]struct {
		ev   cloudtrailtypes.Event
		want bool
	}{
		"a person's write":               {write("ec2.amazonaws.com", "RunInstances", at), true},
		"own role":                       {withRecord("ec2.amazonaws.com", "CreateTags", at, `{"userIdentity":{"type":"AssumedRole","sessionContext":{"sessionIssuer":{"arn":"`+ownRole+`"}}}}`), false},
		"own access key":                 {withRecord("ec2.amazonaws.com", "CreateTags", at, `{"userIdentity":{"type":"IAMUser","accessKeyId":"AKIAOWNKEY"}}`), false},
		"credential report by anyone":    {write("iam.amazonaws.com", "GenerateCredentialReport", at), false},
		"last-accessed report by anyone": {write("iam.amazonaws.com", "GenerateServiceLastAccessedDetails", at), false},
		"AWS service":                    {withRecord("ec2.amazonaws.com", "RunInstances", at, `{"userIdentity":{"type":"AWSService","invokedBy":"autoscaling.amazonaws.com"}}`), false},
		"invoked by a service":           {withRecord("ec2.amazonaws.com", "CreateTags", at, `{"userIdentity":{"type":"AssumedRole","invokedBy":"autoscaling.amazonaws.com"}}`), false},
		"AWS internal":                   {withRecord("ec2.amazonaws.com", "CreateTags", at, `{"userIdentity":{"type":"AssumedRole","invokedBy":"AWS Internal"}}`), false},
		"service-linked role":            {withRecord("ec2.amazonaws.com", "CreateTags", at, `{"userIdentity":{"type":"AssumedRole","sessionContext":{"sessionIssuer":{"arn":"arn:aws:iam::123456789012:role/aws-service-role/ecs.amazonaws.com/AWSServiceRoleForECS"}}}}`), false},
		"CloudFormation deploy":          {withRecord("ec2.amazonaws.com", "AuthorizeSecurityGroupIngress", at, `{"userIdentity":{"type":"AssumedRole","invokedBy":"cloudformation.amazonaws.com"}}`), true},
		"a person's network interface":   {write("ec2.amazonaws.com", "CreateNetworkInterface", at), true},
		"Lambda's network interface":     {withRecord("ec2.amazonaws.com", "CreateNetworkInterface", at, `{"userIdentity":{"type":"AssumedRole","invokedBy":"lambda.amazonaws.com"}}`), false},
		"Identity Center provisioning":   {withRecord("iam.amazonaws.com", "PutRolePolicy", at, `{"userIdentity":{"type":"AssumedRole","invokedBy":"sso.amazonaws.com","sessionContext":{"sessionIssuer":{"arn":"arn:aws:iam::123456789012:role/aws-service-role/sso.amazonaws.com/AWSServiceRoleForSSO"}}}}`), true},
		"Identity Center's linked role":  {withRecord("iam.amazonaws.com", "CreateRole", at, `{"userIdentity":{"type":"AssumedRole","sessionContext":{"sessionIssuer":{"arn":"arn:aws:iam::123456789012:role/aws-service-role/sso.amazonaws.com/AWSServiceRoleForSSO"}}}}`), true},
		"Security Hub import":            {write("securityhub.amazonaws.com", "BatchImportFindings", at), false},
		"Config evaluation":              {write("config.amazonaws.com", "PutEvaluations", at), false},
		"Identity Center portal sign-in": {write("sso.amazonaws.com", "Federate", at), false},
		"Identity Center assignment":     {write("sso.amazonaws.com", "CreateAccountAssignment", at), true},
		"permission set policy":          {write("sso.amazonaws.com", "PutInlinePolicyToPermissionSet", at), true},
		"unparsable record still counts": {withRecord("ec2.amazonaws.com", "RunInstances", at, `not json`), true},
	} {
		require.Equal(t, tc.want, relevantWrite(tc.ev, self), name)
	}
}

// Identity Center records its events in its home region, which is not the
// global region; the change still belongs to global services and syncs.
func TestProbeChanges_IdentityCenterAssignmentIsAGlobalChange(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	read := now.Add(-20 * time.Minute)
	history := &fakeHistory{pages: map[string][][]cloudtrailtypes.Event{
		"eu-west-1": {{write("sso.amazonaws.com", "CreateAccountAssignment", now.Add(-4*time.Minute))}},
	}}
	got := probeChanges(context.Background(), history, "us-east-1", probeIdentity{roleARN: ownRole}, map[string]time.Time{
		"eu-west-1": read, globalServicesScope: read,
	}, now)
	require.Equal(t, []string{globalServicesScope}, got.Scopes())
	require.Empty(t, got.Unread)
}

func TestProbeChanges_UnreadHistoryIsUnknownNotQuiet(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	full := make([][]cloudtrailtypes.Event, probeMaxPages+1)
	for i := range full {
		full[i] = []cloudtrailtypes.Event{write("logs.amazonaws.com", "CreateLogStream", now.Add(-time.Minute))}
	}
	history := &fakeHistory{
		pages: map[string][][]cloudtrailtypes.Event{"eu-west-1": full},
		errs:  map[string]error{"ap-south-1": errors.New("dial tcp: i/o timeout")},
	}
	got := probeChanges(context.Background(), history, "us-east-1", probeIdentity{}, map[string]time.Time{
		"eu-west-1": now.Add(-10 * time.Minute), "ap-south-1": now.Add(-10 * time.Minute), globalServicesScope: now.Add(-10 * time.Minute),
	}, now)
	require.Empty(t, got.Changed)
	require.Contains(t, got.Unread, "ap-south-1", "a failed read says nothing about the scope")
	require.Equal(t, "more write events than one probe reads", got.Unread["eu-west-1"], "a capped read is unread, never quiet")
	require.Contains(t, got.Unread, globalServicesScope, "global services' events can be in any region, so any failed region leaves them unread")
}

func TestProbeChanges_ReadsNoFurtherBackThanTheLookbackAndSaysSo(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	history := &fakeHistory{}
	got := probeChanges(context.Background(), history, "us-east-1", probeIdentity{}, map[string]time.Time{"eu-west-1": now.Add(-48 * time.Hour)}, now)
	require.Len(t, history.calls, 1)
	require.Equal(t, now.Add(-ProbeLookback), sdk.ToTime(history.calls[0].StartTime))
	require.Equal(t, []string{"eu-west-1"}, history.region)
	require.Contains(t, got.Unread, "eu-west-1", "the history before the lookback was never read, so a quiet answer is unread")
}

func TestScopeOf_GlobalServiceEventsBelongToGlobalServices(t *testing.T) {
	both := probeScopes{cutoff: map[string]time.Time{"us-east-1": {}, "eu-west-1": {}, globalServicesScope: {}}, global: true}
	require.Equal(t, globalServicesScope, both.scopeOf("us-east-1", "us-east-1", "iam.amazonaws.com"))
	require.Equal(t, globalServicesScope, both.scopeOf("eu-west-1", "us-east-1", "sso.amazonaws.com"))
	require.Equal(t, "us-east-1", both.scopeOf("us-east-1", "us-east-1", "ec2.amazonaws.com"))
	globalOnly := probeScopes{cutoff: map[string]time.Time{globalServicesScope: {}}, global: true}
	require.Equal(t, globalServicesScope, globalOnly.scopeOf("us-east-1", "us-east-1", "ec2.amazonaws.com"))
	regional := probeScopes{cutoff: map[string]time.Time{"eu-west-1": {}}}
	require.Equal(t, "eu-west-1", regional.scopeOf("eu-west-1", "us-east-1", "iam.amazonaws.com"))
}
