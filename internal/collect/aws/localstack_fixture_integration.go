//go:build integration

package aws

import (
	"context"
	"time"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/route53"

	"github.com/vulngraph/vulngraph/internal/collect"
)

// LocalStackSyncFixture limits collection to the two services seeded on the
// runner's private Docker network. Each sync executes both real AWS readers.
type LocalStackSyncFixture struct{}

func (LocalStackSyncFixture) Collect(ctx context.Context, _ map[string]string) (collect.Result, error) {
	const account = "000000000000"
	cfg := sdk.Config{BaseEndpoint: sdk.String("http://vg-sync-localstack:4566"), Region: "us-east-1", Credentials: credentials.NewStaticCredentialsProvider("test", "test", "")}
	now := time.Now().UTC()
	a, e, partial, err := collectDNSRecords(ctx, route53.NewFromConfig(cfg), account, now)
	if err != nil {
		return collect.Result{}, err
	}
	sg, sgEdges, err := collectSecurityGroups(ctx, ec2.NewFromConfig(cfg), cfg.Region, account, now)
	if err != nil {
		return collect.Result{}, err
	}
	return collect.Result{Assets: append(a, sg...), Edges: append(e, sgEdges...), Partial: partial}, nil
}
