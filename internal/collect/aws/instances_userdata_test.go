package aws

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

type userDataClient struct {
	ec2API
	byInstance map[string]string
}

func (c userDataClient) DescribeInstanceAttribute(_ context.Context, in *ec2.DescribeInstanceAttributeInput, _ ...func(*ec2.Options)) (*ec2.DescribeInstanceAttributeOutput, error) {
	v, ok := c.byInstance[awssdk.ToString(in.InstanceId)]
	if !ok {
		return nil, errors.New("AccessDenied")
	}
	return &ec2.DescribeInstanceAttributeOutput{UserData: &ec2types.AttributeValue{Value: awssdk.String(v)}}, nil
}

func TestStampUserDataSecrets(t *testing.T) {
	token := "ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789"
	enc := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	mk := func(id string) asset.Asset {
		return asset.Asset{Type: "ec2_instance", Metadata: map[string]string{"instance_id": id}}
	}
	instances := []asset.Asset{mk("i-leak"), mk("i-clean"), mk("i-empty"), mk("i-denied"), mk("i-garbage")}
	client := userDataClient{byInstance: map[string]string{
		"i-leak":    enc("#!/bin/sh\nexport GH=" + token + "\n"),
		"i-clean":   enc("#!/bin/sh\necho hi\n"),
		"i-empty":   "",
		"i-garbage": "!!not base64!!",
	}}
	stampUserDataSecrets(context.Background(), client, instances)

	got := func(i int) (string, bool) { v, ok := instances[i].Metadata["userdata_secrets"]; return v, ok }
	v, ok := got(0)
	require.True(t, ok)
	assert.Contains(t, v, "github-token:")
	assert.NotContains(t, v, token, "the credential itself must never be stored")
	for i, want := range map[int]string{1: "", 2: ""} {
		v, ok := got(i)
		assert.True(t, ok)
		assert.Equal(t, want, v)
	}
	_, ok = got(3)
	assert.False(t, ok, "a denied read is unknown, not clean")
	_, ok = got(4)
	assert.False(t, ok, "undecodable user data is unknown, not clean")
}

func TestStampUserDataSecrets_ClientWithoutTheCallLeavesKeyAbsent(t *testing.T) {
	instances := []asset.Asset{{Type: "ec2_instance", Metadata: map[string]string{"instance_id": "i-1"}}}
	stampUserDataSecrets(context.Background(), (ec2API)(nil), instances)
	assert.NotContains(t, instances[0].Metadata, "userdata_secrets")
}
