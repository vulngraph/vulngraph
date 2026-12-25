package aws

import (
	"context"
	"testing"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	elbv2types "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2/types"
	"github.com/stretchr/testify/require"
)

// JWT validation, a query-string rule and a listener verifying client
// certificates gate a forward like an authenticate action or a header rule.
func TestListenerForward_MoreGates(t *testing.T) {
	jwt := elbv2types.Action{Type: elbv2types.ActionTypeEnumJwtValidation}
	require.Equal(t, forwardGated, listenerForward(listener("l", elbv2types.ProtocolEnumHttps, 443, "p", jwt, forward), nil).Forward)

	query := []elbv2types.Rule{{Conditions: []elbv2types.RuleCondition{{Field: awssdk.String("query-string")}}, Actions: []elbv2types.Action{forward}}}
	require.Equal(t, forwardGated, listenerForward(listener("l", elbv2types.ProtocolEnumHttps, 443, "p", redirectTo("HTTPS")), query).Forward)

	mtls := listener("l", elbv2types.ProtocolEnumHttps, 443, "p", forward)
	mtls.MutualAuthentication = &elbv2types.MutualAuthenticationAttributes{Mode: awssdk.String("verify")}
	require.Equal(t, forwardGated, listenerForward(mtls, nil).Forward)
	mtls.MutualAuthentication.Mode = awssdk.String("passthrough")
	require.Equal(t, forwardOpen, listenerForward(mtls, nil).Forward, "passthrough verifies nothing")
}

// An IP target outside the group's VPC (AvailabilityZone "all") is marked so
// correlation never places it in the group's VPC; the address type is kept
// for the exposure grade.
func TestLoadBalancers_TargetAZAllAndAddressType(t *testing.T) {
	f := fakeTargetGroupPages{pages: [][]elbv2types.TargetGroup{{{TargetGroupArn: awssdk.String("arn:tg/ip"), TargetType: elbv2types.TargetTypeEnumIp}}}}
	got, err := listTargetGroups(context.Background(), fakeAZAllTargets{f}, "eu-west-1", "1", time.Now())
	require.NoError(t, err)
	require.Equal(t, "10.0.0.5,192.0.2.10@all", got[0].Metadata["targets"])

	lbs := fakeELBv2{lbs: []elbv2types.LoadBalancer{{LoadBalancerArn: awssdk.String("arn:lb"), IpAddressType: elbv2types.IpAddressTypeDualstack,
		Scheme: elbv2types.LoadBalancerSchemeEnumInternetFacing}}}
	out, _, err := collectLoadBalancers(context.Background(), lbs, "eu-west-1", "1", time.Now())
	require.NoError(t, err)
	require.Equal(t, "dualstack", out[0].Metadata["ip_address_type"])
}

type fakeAZAllTargets struct{ fakeTargetGroupPages }

func (fakeAZAllTargets) DescribeTargetHealth(context.Context, *elasticloadbalancingv2.DescribeTargetHealthInput, ...func(*elasticloadbalancingv2.Options)) (*elasticloadbalancingv2.DescribeTargetHealthOutput, error) {
	return &elasticloadbalancingv2.DescribeTargetHealthOutput{TargetHealthDescriptions: []elbv2types.TargetHealthDescription{
		{Target: &elbv2types.TargetDescription{Id: awssdk.String("10.0.0.5")}},
		{Target: &elbv2types.TargetDescription{Id: awssdk.String("192.0.2.10"), AvailabilityZone: awssdk.String("all")}},
	}}, nil
}
