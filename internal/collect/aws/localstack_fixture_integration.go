//go:build integration

package aws

import (
	"context"
	"time"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ecs"
	"github.com/aws/aws-sdk-go-v2/service/route53"

	"github.com/vulngraph/vulngraph/internal/collect"
)

// LocalStackSyncFixture runs the production inventory readers against the seeded local APIs.
type LocalStackSyncFixture struct{}

func (LocalStackSyncFixture) Collect(ctx context.Context, _ map[string]string) (collect.Result, error) {
	const account = "000000000000"
	cfg := sdk.Config{BaseEndpoint: sdk.String("http://vg-sync-localstack:4566"), Region: "us-east-1", Credentials: credentials.NewStaticCredentialsProvider("test", "test", "")}
	now := time.Now().UTC()
	dns, err := collectDNSRecords(ctx, route53.NewFromConfig(cfg), account, now)
	if err != nil {
		return collect.Result{}, err
	}
	a, e, partial := dns.Assets, dns.Edges, dns.Partial
	ec := ec2.NewFromConfig(cfg)
	sg, sgEdges, err := collectSecurityGroups(ctx, ec, cfg.Region, account, now)
	if err != nil {
		return collect.Result{}, err
	}
	result := collect.Result{Assets: append(a, sg...), Edges: append(e, sgEdges...), Partial: partial}
	instances, links, err := collectInstances(ctx, ec, cfg.Region, account, now, nil)
	if err != nil {
		return collect.Result{}, err
	}
	result.Assets = append(result.Assets, instances...)
	result.Edges = append(result.Edges, links...)
	subnets, links, err := collectSubnets(ctx, ec, cfg.Region, account, now)
	if err != nil {
		return collect.Result{}, err
	}
	result.Assets = append(result.Assets, subnets...)
	result.Edges = append(result.Edges, links...)
	vpcs, err := collectVPCs(ctx, ec, cfg.Region, account, now)
	if err != nil {
		return collect.Result{}, err
	}
	result.Assets = append(result.Assets, vpcs...)
	volumes, err := collectVolumes(ctx, ec, cfg.Region, account, now)
	if err != nil {
		return collect.Result{}, err
	}
	result.Assets = append(result.Assets, volumes...)
	cfg.BaseEndpoint = sdk.String("http://vg-sync-ecs:5000")
	services, links, ecsPartial, err := collectECSResources(ctx, ecs.NewFromConfig(cfg), cfg.Region, account, now)
	if err != nil {
		return collect.Result{}, err
	}
	result.Assets = append(result.Assets, services...)
	result.Edges = append(result.Edges, links...)
	result.Partial = result.Partial || ecsPartial
	return result, nil
}

func (LocalStackSyncFixture) ReadSecurityGroupChange(ctx context.Context, _ map[string]string, change SecurityGroupChange) (collect.Result, error) {
	cfg := sdk.Config{BaseEndpoint: sdk.String("http://vg-sync-localstack:4566"), Region: "us-east-1", Credentials: credentials.NewStaticCredentialsProvider("test", "test", "")}
	return readSecurityGroupChange(ctx, ec2.NewFromConfig(cfg), "000000000000", cfg.Region, change, time.Now())
}
