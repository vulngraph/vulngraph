package aws

import (
	"context"
	"encoding/base64"
	"strings"
	"sync"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/scanner/contentscan"
	"github.com/vulngraph/vulngraph/pkg/log"
)

const userDataReadConcurrency = 8

// userDataAPI is the one extra EC2 call user-data scanning needs. It is
// asserted on the client rather than added to ec2API, so a client without it
// leaves every instance's userdata_secrets absent (unknown).
type userDataAPI interface {
	DescribeInstanceAttribute(context.Context, *ec2.DescribeInstanceAttributeInput, ...func(*ec2.Options)) (*ec2.DescribeInstanceAttributeOutput, error)
}

// stampUserDataSecrets reads each instance's user data and stamps
// userdata_secrets with "rule:fingerprint" pairs for every credential found.
// Read and clean is an empty value; a refused or failed read leaves the key
// absent, which is unknown, not clean. The script itself is never stored.
func stampUserDataSecrets(ctx context.Context, client ec2API, instances []asset.Asset) {
	api, ok := client.(userDataAPI)
	if !ok {
		return
	}
	sem := make(chan struct{}, userDataReadConcurrency)
	var wg sync.WaitGroup
	for i := range instances {
		a := &instances[i]
		id := a.Metadata["instance_id"]
		if a.Type != "ec2_instance" || id == "" {
			continue
		}
		sem <- struct{}{}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			defer func() {
				if r := recover(); r != nil {
					log.FromContext(ctx).Error().Interface("panic", r).Msg("stampUserDataSecrets recovered")
				}
			}()
			out, err := api.DescribeInstanceAttribute(ctx, &ec2.DescribeInstanceAttributeInput{
				InstanceId: awssdk.String(id), Attribute: ec2types.InstanceAttributeNameUserData,
			})
			if err != nil {
				return
			}
			if v, ok := userDataSecrets(out); ok {
				a.Metadata["userdata_secrets"] = v
			}
		}()
	}
	wg.Wait()
}

// userDataSecrets reports ok=false when the user data could not be decoded:
// that is unknown, not clean.
func userDataSecrets(out *ec2.DescribeInstanceAttributeOutput) (string, bool) {
	if out == nil || out.UserData == nil || awssdk.ToString(out.UserData.Value) == "" {
		return "", true
	}
	body, err := base64.StdEncoding.DecodeString(awssdk.ToString(out.UserData.Value))
	if err != nil {
		return "", false
	}
	var pairs []string
	for _, h := range contentscan.ScanText("user-data", body) {
		pairs = append(pairs, h.Rule+":"+h.Fingerprint)
	}
	return strings.Join(pairs, ","), true
}
