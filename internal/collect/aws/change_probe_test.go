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

func write(source, name string, at time.Time) cloudtrailtypes.Event {
	return cloudtrailtypes.Event{EventSource: sdk.String(source), EventName: sdk.String(name), EventTime: sdk.Time(at), CloudTrailEvent: sdk.String(`{}`)}
}

func TestProbeChanges_ReportsEarliestRelevantWritePerScopeSinceItsRead(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	read := now.Add(-20 * time.Minute)
	failed := write("ec2.amazonaws.com", "RunInstances", now.Add(-time.Minute))
	failed.CloudTrailEvent = sdk.String(`{"errorCode":"UnauthorizedOperation"}`)
	history := &fakeHistory{pages: map[string][][]cloudtrailtypes.Event{
		"eu-west-1": {
			{failed, write("logs.amazonaws.com", "CreateLogStream", now.Add(-2*time.Minute)), write("ec2.amazonaws.com", "AuthorizeSecurityGroupIngress", now.Add(-5*time.Minute))},
			{write("ec2.amazonaws.com", "CreateTags", now.Add(-9*time.Minute)), write("ec2.amazonaws.com", "RunInstances", now.Add(-30*time.Minute))},
		},
		"us-east-1": {{write("iam.amazonaws.com", "AttachRolePolicy", now.Add(-3*time.Minute)), write("sts.amazonaws.com", "AssumeRole", now.Add(-time.Minute))}},
	}}
	got := probeChanges(context.Background(), history, "us-east-1", map[string]time.Time{
		"eu-west-1": read, "us-east-1": read, globalServicesScope: read,
	}, now)

	require.Equal(t, []ScopeWrite{
		{Scope: "eu-west-1", EventSource: "ec2.amazonaws.com", EventName: "CreateTags", At: now.Add(-9 * time.Minute)},
		{Scope: globalServicesScope, EventSource: "iam.amazonaws.com", EventName: "AttachRolePolicy", At: now.Add(-3 * time.Minute)},
	}, got.Changed, "a write before the scope's read, a failed call and agent noise are not changes")
	require.Empty(t, got.Unread, "us-east-1 was read in full and is quiet: quiet, not unread")
	earliest, ok := got.Earliest()
	require.True(t, ok)
	require.Equal(t, now.Add(-9*time.Minute), earliest.At)
	for _, in := range history.calls {
		require.Equal(t, read, sdk.ToTime(in.StartTime))
		require.Equal(t, cloudtrailtypes.LookupAttributeKeyReadOnly, in.LookupAttributes[0].AttributeKey)
		require.Equal(t, "false", sdk.ToString(in.LookupAttributes[0].AttributeValue))
	}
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
	got := probeChanges(context.Background(), history, "us-east-1", map[string]time.Time{
		"eu-west-1": now.Add(-10 * time.Minute), "ap-south-1": now.Add(-10 * time.Minute),
	}, now)
	require.Empty(t, got.Changed)
	require.Contains(t, got.Unread, "ap-south-1", "a failed read says nothing about the scope")
	require.Equal(t, "more write events than one probe reads", got.Unread["eu-west-1"], "a capped read is unread, never quiet")
}

func TestProbeChanges_ReadsNoFurtherBackThanTheLookback(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	history := &fakeHistory{}
	probeChanges(context.Background(), history, "us-east-1", map[string]time.Time{"eu-west-1": now.Add(-48 * time.Hour)}, now)
	require.Len(t, history.calls, 1)
	require.Equal(t, now.Add(-ProbeLookback), sdk.ToTime(history.calls[0].StartTime))
	require.Equal(t, []string{"eu-west-1"}, history.region)
}

func TestEventScope_GlobalServiceEventsInTheGlobalRegion(t *testing.T) {
	both := &historyRegion{region: "us-east-1", scopes: map[string]time.Time{"us-east-1": {}, globalServicesScope: {}}}
	require.Equal(t, globalServicesScope, eventScope(both, "us-east-1", "iam.amazonaws.com"))
	require.Equal(t, "us-east-1", eventScope(both, "us-east-1", "ec2.amazonaws.com"))
	globalOnly := &historyRegion{region: "us-east-1", scopes: map[string]time.Time{globalServicesScope: {}}}
	require.Equal(t, globalServicesScope, eventScope(globalOnly, "us-east-1", "ec2.amazonaws.com"))
	regional := &historyRegion{region: "eu-west-1", scopes: map[string]time.Time{"eu-west-1": {}}}
	require.Equal(t, "eu-west-1", eventScope(regional, "us-east-1", "iam.amazonaws.com"))
}
