package aws

import (
	"context"
	"errors"
	"testing"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	elbv2types "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2/types"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// The facts the Cost page's idle shapes are decided from: which snapshots an
// AMI registers, and whether a balancer's listener answers without a target.

func TestCollectImages_SnapshotIDs(t *testing.T) {
	ebs := func(id string) ec2types.BlockDeviceMapping {
		return ec2types.BlockDeviceMapping{Ebs: &ec2types.EbsBlockDevice{SnapshotId: awssdk.String(id)}}
	}
	f := &fakeEC2{images: []ec2types.Image{
		{ImageId: awssdk.String("ami-1"), BlockDeviceMappings: []ec2types.BlockDeviceMapping{
			ebs("snap-b"), ebs("snap-a"), ebs("snap-a"), {VirtualName: awssdk.String("ephemeral0")},
		}},
		{ImageId: awssdk.String("ami-2")},
	}}
	got, err := collectImages(context.Background(), f, "eu-west-1", "111111111111", time.Now())
	require.NoError(t, err)
	require.Equal(t, "snap-a,snap-b", got[0].Metadata["snapshot_ids"], "sorted, deduplicated, instance-store mappings left out")
	ids, read := got[1].Metadata["snapshot_ids"]
	require.True(t, read, "an AMI with no EBS mapping is an observed none")
	require.Empty(t, ids)
}

func TestAnnotateSnapshotImages(t *testing.T) {
	snap := func(id, region string) asset.Asset {
		return asset.Asset{ID: id, Type: "ebs_snapshot", Provider: asset.ProviderAWS, Region: region, Metadata: map[string]string{}}
	}
	images := []asset.Asset{{Metadata: map[string]string{"snapshot_ids": "snap-1,snap-9"}}, {Metadata: map[string]string{"snapshot_ids": ""}}}
	assets := []asset.Asset{snap("snap-1", "eu-west-1"), snap("snap-2", "eu-west-1"), snap("snap-3", "us-east-1")}
	annotateSnapshotImages(assets, map[string]map[string]bool{"eu-west-1": amiSnapshotIDs(images)})
	require.Equal(t, "true", assets[0].Metadata["backs_ami"])
	require.Equal(t, "false", assets[1].Metadata["backs_ami"])
	require.NotContains(t, assets[2].Metadata, "backs_ami", "a region whose AMI listing was not read stays unknown, never 'backs no AMI'")
}

func TestAnswersDirectly(t *testing.T) {
	redirect := func(host string) elbv2types.Action {
		cfg := &elbv2types.RedirectActionConfig{Protocol: awssdk.String("HTTPS")}
		if host != "" {
			cfg.Host = awssdk.String(host)
		}
		return elbv2types.Action{Type: elbv2types.ActionTypeEnumRedirect, RedirectConfig: cfg}
	}
	for name, tc := range map[string]struct {
		actions []elbv2types.Action
		want    bool
	}{
		"forward only":                  {[]elbv2types.Action{forward}, false},
		"fixed response":                {[]elbv2types.Action{{Type: elbv2types.ActionTypeEnumFixedResponse}}, true},
		"redirect to HTTPS, same host":  {[]elbv2types.Action{redirect("")}, false},
		"redirect keeping #{host}":      {[]elbv2types.Action{redirect("#{host}")}, false},
		"redirect to another host":      {[]elbv2types.Action{redirect("www.example.com")}, true},
		"redirect with no config":       {[]elbv2types.Action{{Type: elbv2types.ActionTypeEnumRedirect}}, false},
		"authenticate then fixed reply": {[]elbv2types.Action{{Type: elbv2types.ActionTypeEnumAuthenticateOidc}, {Type: elbv2types.ActionTypeEnumFixedResponse}}, true},
		"no actions":                    {nil, false},
	} {
		require.Equal(t, tc.want, answersDirectly(tc.actions), name)
	}
}

func TestCollectLoadBalancers_ListenerAnswersDirectly(t *testing.T) {
	fixed := elbv2types.Action{Type: elbv2types.ActionTypeEnumFixedResponse}
	for name, tc := range map[string]struct {
		listeners []elbv2types.Listener
		rules     map[string][]elbv2types.Rule
		ruleErr   map[string]error
		want      string // "" means the key is absent
	}{
		"forward and a same-host HTTPS redirect": {
			listeners: []elbv2types.Listener{
				listener("l-443", elbv2types.ProtocolEnumHttps, 443, "p", forward),
				listener("l-80", elbv2types.ProtocolEnumHttp, 80, "", redirectTo("HTTPS")),
			},
			want: "false",
		},
		"a fixed-response default action": {
			listeners: []elbv2types.Listener{listener("l-443", elbv2types.ProtocolEnumHttps, 443, "p", forward), listener("l-8443", elbv2types.ProtocolEnumHttps, 8443, "p", fixed)},
			want:      "true",
		},
		"a fixed-response rule": {
			listeners: []elbv2types.Listener{listener("l-443", elbv2types.ProtocolEnumHttps, 443, "p", forward)},
			rules:     map[string][]elbv2types.Rule{"l-443": {{Actions: []elbv2types.Action{fixed}}}},
			want:      "true",
		},
		"a rule listing that failed": {
			listeners: []elbv2types.Listener{listener("l-443", elbv2types.ProtocolEnumHttps, 443, "p", forward)},
			ruleErr:   map[string]error{"l-443": errors.New("Throttling")},
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := albFake(fakeELBv2Detail{
				listenerPages: map[string][][]elbv2types.Listener{"arn:alb": {tc.listeners}},
				rules:         tc.rules, ruleErr: tc.ruleErr,
			})
			got, _, err := collectLoadBalancers(context.Background(), f, "eu-west-1", "111111111111", time.Now())
			require.NoError(t, err)
			v, ok := got[0].Metadata["listener_answers_directly"]
			if tc.want == "" {
				require.False(t, ok, "an unread rule set leaves the verdict unknown")
				return
			}
			require.True(t, ok)
			require.Equal(t, tc.want, v)
		})
	}
}
