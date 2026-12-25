package aws

import (
	"context"
	"errors"
	"testing"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	elbv2types "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2/types"
	"github.com/stretchr/testify/require"
)

// No collector read target registrations, so an instance, IP or Lambda behind a
// load balancer had no edge from it and read measured unreachable.
func TestListTargetGroups_RegisteredTargets(t *testing.T) {
	f := fakeTargetGroupPages{
		pages: [][]elbv2types.TargetGroup{{
			{TargetGroupArn: awssdk.String("arn:tg/web"), TargetType: elbv2types.TargetTypeEnumInstance},
			{TargetGroupArn: awssdk.String("arn:tg/empty"), TargetType: elbv2types.TargetTypeEnumIp},
			{TargetGroupArn: awssdk.String("arn:tg/denied"), TargetType: elbv2types.TargetTypeEnumLambda},
		}},
		// The same instance on two ports is one target.
		targets:   map[string][]string{"arn:tg/web": {"i-0b", "i-0a", "i-0a"}},
		healthErr: map[string]error{"arn:tg/denied": errors.New("AccessDenied")},
	}
	got, err := listTargetGroups(context.Background(), f, "eu-west-1", "1", time.Now())
	require.NoError(t, err)
	require.Len(t, got, 3)
	require.Equal(t, "i-0a,i-0b", got[0].Metadata["targets"])
	targets, read := got[1].Metadata["targets"]
	require.True(t, read, "a group with no registrations is observed empty")
	require.Empty(t, targets)
	require.NotContains(t, got[2].Metadata, "targets", "an unread registration is unknown, never an empty group")
}

// Each listener's port, forwarding class and target groups, for correlation.
// A forward behind a shared-secret header rule (the CloudFront-only pattern)
// or an authenticate action is gated, a redirect-only listener forwards
// nothing, and a plain default forward is open.
func TestCollectLoadBalancers_ListenerForwarding(t *testing.T) {
	fixed := elbv2types.Action{Type: elbv2types.ActionTypeEnumFixedResponse}
	tgB := elbv2types.Action{Type: elbv2types.ActionTypeEnumForward, ForwardConfig: &elbv2types.ForwardActionConfig{
		TargetGroups: []elbv2types.TargetGroupTuple{{TargetGroupArn: awssdk.String("arn:tg-b")}}}}
	auth := elbv2types.Action{Type: elbv2types.ActionTypeEnumAuthenticateOidc}
	f := albFake(fakeELBv2Detail{
		listenerPages: map[string][][]elbv2types.Listener{"arn:alb": {{
			listener("l-443", elbv2types.ProtocolEnumHttps, 443, "p", forward),
			listener("l-80", elbv2types.ProtocolEnumHttp, 80, "", redirectTo("HTTPS")),
			listener("l-8443", elbv2types.ProtocolEnumHttps, 8443, "p", fixed),
			listener("l-9443", elbv2types.ProtocolEnumHttps, 9443, "p", auth, forward),
		}}},
		rules: map[string][]elbv2types.Rule{
			"l-8443": {{Conditions: []elbv2types.RuleCondition{{Field: awssdk.String("http-header")}}, Actions: []elbv2types.Action{tgB}}},
		},
	})
	got, _, err := collectLoadBalancers(context.Background(), f, "eu-west-1", "1", time.Now())
	require.NoError(t, err)
	require.JSONEq(t, `[
		{"port":80,"protocol":"HTTP","forward":"none"},
		{"port":443,"protocol":"HTTPS","forward":"open","target_groups":["arn:tg"]},
		{"port":8443,"protocol":"HTTPS","forward":"gated","target_groups":["arn:tg-b"]},
		{"port":9443,"protocol":"HTTPS","forward":"gated","target_groups":["arn:tg"]}
	]`, got[0].Metadata["listener_forwarding"])

	// One unread rule set could hide the forwarding listener: no partial list.
	f = albFake(fakeELBv2Detail{
		listenerPages: map[string][][]elbv2types.Listener{"arn:alb": {{listener("l-443", elbv2types.ProtocolEnumHttps, 443, "p", forward)}}},
		ruleErr:       map[string]error{"l-443": errors.New("Throttling")},
	})
	got, _, err = collectLoadBalancers(context.Background(), f, "eu-west-1", "1", time.Now())
	require.NoError(t, err)
	require.NotContains(t, got[0].Metadata, "listener_forwarding")
}
