package aws

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/stretchr/testify/require"
)

const ruleBody = `{"source":"aws.ec2","detail-type":"AWS API Call via CloudTrail","account":"123456789012","region":"us-east-1","detail":{"eventSource":"ec2.amazonaws.com","eventName":"AuthorizeSecurityGroupIngress","requestParameters":{"groupId":"sg-1234abcd"}}}`

func TestSecurityGroupChangeEnvelopes(t *testing.T) {
	wrapped, err := json.Marshal(map[string]string{"Type": "Notification", "Message": ruleBody, "account": "untrusted"})
	require.NoError(t, err)
	for _, body := range [][]byte{[]byte(ruleBody), wrapped} {
		got, ok, err := ParseSecurityGroupChange(body)
		require.NoError(t, err)
		require.True(t, ok)
		require.Equal(t, SecurityGroupChange{"123456789012", "us-east-1", "sg-1234abcd"}, got)
	}
	for _, body := range []string{strings.Replace(ruleBody, "AuthorizeSecurityGroupIngress", "CreateVpc", 1), strings.Replace(ruleBody, `"eventSource"`, `"errorCode":"Denied","eventSource"`, 1)} {
		_, ok, err := ParseSecurityGroupChange([]byte(body))
		require.NoError(t, err)
		require.False(t, ok)
	}
	for _, body := range []string{"{", strings.Replace(ruleBody, "123456789012", "?", 1), strings.Replace(ruleBody, "sg-1234abcd", "*", 1)} {
		_, _, err := ParseSecurityGroupChange([]byte(body))
		require.Error(t, err)
	}
}

type requestedGroup struct {
	fakeEC2
	ids []string
	out *ec2.DescribeSecurityGroupsOutput
}

func (g *requestedGroup) DescribeSecurityGroups(_ context.Context, in *ec2.DescribeSecurityGroupsInput, _ ...func(*ec2.Options)) (*ec2.DescribeSecurityGroupsOutput, error) {
	g.ids = in.GroupIds
	return g.out, nil
}

func TestReadRuleChangeChecksScopeAndObservesEmptyRules(t *testing.T) {
	ch, _, err := ParseSecurityGroupChange([]byte(ruleBody))
	require.NoError(t, err)
	g := &requestedGroup{out: &ec2.DescribeSecurityGroupsOutput{SecurityGroups: []types.SecurityGroup{{GroupId: &ch.GroupID, OwnerId: &ch.Account}}}}
	_, err = readSecurityGroupChange(t.Context(), g, "000000000000", ch.Region, ch, time.Now())
	require.Error(t, err)
	require.Empty(t, g.ids)
	r, err := readSecurityGroupChange(t.Context(), g, ch.Account, ch.Region, ch, time.Now())
	require.NoError(t, err)
	require.True(t, r.Partial)
	require.Equal(t, []string{"a targeted read of security group " + ch.GroupID + " in " + ch.Region + " after its rules changed; nothing else in the account was read"}, r.PartialReasons)
	require.Equal(t, []string{ch.GroupID}, g.ids)
	require.Equal(t, "[]", r.Assets[0].Metadata["ingress"])
	g.out.SecurityGroups[0].OwnerId = sdk.String("999999999999")
	_, err = readSecurityGroupChange(t.Context(), g, ch.Account, ch.Region, ch, time.Now())
	require.Error(t, err)
}
