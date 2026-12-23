package aws

import (
	"context"
	"testing"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	lambdatypes "github.com/aws/aws-sdk-go-v2/service/lambda/types"
	"github.com/stretchr/testify/require"
)

// package_type is written only when AWS reported it: an absent key is unknown,
// and workload-inventory coverage reads unknown as a container image.
func TestCollectLambdaFunctions_PackageType(t *testing.T) {
	f := &fakeLambda{fns: []lambdatypes.FunctionConfiguration{
		{FunctionName: awssdk.String("img"), FunctionArn: awssdk.String("arn:img"), PackageType: lambdatypes.PackageTypeImage},
		{FunctionName: awssdk.String("zip"), FunctionArn: awssdk.String("arn:zip"), PackageType: lambdatypes.PackageTypeZip},
		{FunctionName: awssdk.String("unset"), FunctionArn: awssdk.String("arn:unset")},
	}}
	got, err := collectLambdaFunctions(context.Background(), f, "eu-west-1", "1", time.Now())
	require.NoError(t, err)
	require.Equal(t, "Image", got[0].Metadata["package_type"])
	require.Equal(t, "Zip", got[1].Metadata["package_type"])
	require.NotContains(t, got[2].Metadata, "package_type")
}
