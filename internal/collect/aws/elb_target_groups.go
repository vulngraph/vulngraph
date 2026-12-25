package aws

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// lbTargetGroupType is the asset type of an ELBv2 target group (AWS FSBP
// ELB.21/ELB.22 grade each group on its own, attached or not).
const lbTargetGroupType = "lb_target_group"

type elbv2TargetGroupAPI interface {
	DescribeTargetGroups(context.Context, *elasticloadbalancingv2.DescribeTargetGroupsInput, ...func(*elasticloadbalancingv2.Options)) (*elasticloadbalancingv2.DescribeTargetGroupsOutput, error)
	// The registered targets (instances, IPs, Lambda functions, ALBs) behind
	// each group: what a load balancer forwards to (correlate lb_routing.go).
	DescribeTargetHealth(context.Context, *elasticloadbalancingv2.DescribeTargetHealthInput, ...func(*elasticloadbalancingv2.Options)) (*elasticloadbalancingv2.DescribeTargetHealthOutput, error)
}

// targetHealthConcurrency bounds the per-group DescribeTargetHealth fan-out.
const targetHealthConcurrency = 4

func collectTargetGroups(ctx context.Context, cfg map[string]string, region, accountID string, now time.Time) ([]asset.Asset, error) {
	awsCfg, err := baseConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("collectTargetGroups: %w", err)
	}
	return listTargetGroups(ctx, elasticloadbalancingv2.NewFromConfig(awsCfg), region, accountID, now)
}

// listTargetGroups emits every target group in the region. A page error fails
// the whole listing (no short list).
func listTargetGroups(ctx context.Context, client elbv2TargetGroupAPI, region, accountID string, now time.Time) ([]asset.Asset, error) {
	var (
		assets []asset.Asset
		marker *string
	)
	for {
		out, err := client.DescribeTargetGroups(ctx, &elasticloadbalancingv2.DescribeTargetGroupsInput{Marker: marker})
		if err != nil {
			return nil, fmt.Errorf("listTargetGroups: %w", err)
		}
		for _, tg := range out.TargetGroups {
			arn := awssdk.ToString(tg.TargetGroupArn)
			if arn == "" {
				continue
			}
			meta := map[string]string{
				"target_type":        string(tg.TargetType),
				"protocol":           string(tg.Protocol),
				"load_balancer_arns": strings.Join(tg.LoadBalancerArns, ","),
				"vpc_id":             awssdk.ToString(tg.VpcId),
			}
			// A Lambda target group has no health-check protocol; an empty one is
			// not an observation of plaintext, so the key is left out.
			if tg.HealthCheckProtocol != "" {
				meta["health_check_protocol"] = string(tg.HealthCheckProtocol)
			}
			assets = append(assets, asset.Asset{
				ID:           arn,
				Name:         awssdk.ToString(tg.TargetGroupName),
				Type:         lbTargetGroupType,
				Provider:     asset.ProviderAWS,
				Region:       region,
				AccountID:    accountID,
				Metadata:     meta,
				DiscoveredAt: now,
				LastSeen:     now,
			})
		}
		if lastPage(out.NextMarker) {
			annotateTargets(ctx, client, assets)
			return assets, nil
		}
		if err := checkTokenAdvanced(marker, out.NextMarker); err != nil {
			return nil, fmt.Errorf("listTargetGroups: %w", err)
		}
		marker = out.NextMarker
	}
}

// annotateTargets stamps each group's registered target IDs as
// metadata["targets"] (sorted, comma-separated; empty is an observed empty
// group). A failed read leaves the key absent: an unread registration is not
// a group with no targets. An IP target registered with AvailabilityZone
// "all" lies outside the group's VPC (a peered VPC or on-premises), so it is
// written "<ip>@all" and correlation does not place it in the group's VPC.
func annotateTargets(ctx context.Context, client elbv2TargetGroupAPI, groups []asset.Asset) {
	var (
		wg  sync.WaitGroup
		sem = make(chan struct{}, targetHealthConcurrency)
		mu  sync.Mutex
	)
	for i := range groups {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(g *asset.Asset) {
			defer wg.Done()
			defer func() { <-sem }()
			defer func() {
				if rec := recover(); rec != nil {
					log.FromContext(ctx).Error().Interface("panic", rec).Str("target_group", g.ID).
						Msg("elbv2 DescribeTargetHealth panicked; the group's targets stay unread")
				}
			}()
			out, err := client.DescribeTargetHealth(ctx, &elasticloadbalancingv2.DescribeTargetHealthInput{TargetGroupArn: awssdk.String(g.ID)})
			if err != nil {
				log.FromContext(ctx).Warn().Err(err).Str("target_group", g.ID).
					Msg("elbv2 DescribeTargetHealth failed (check elasticloadbalancing:DescribeTargetHealth); the group's targets stay unread")
				return
			}
			var ids []string
			for _, d := range out.TargetHealthDescriptions {
				if d.Target != nil {
					if id := awssdk.ToString(d.Target.Id); id != "" {
						if awssdk.ToString(d.Target.AvailabilityZone) == "all" {
							id += "@all"
						}
						ids = append(ids, id)
					}
				}
			}
			slices.Sort(ids)
			mu.Lock()
			defer mu.Unlock()
			g.Metadata["targets"] = strings.Join(slices.Compact(ids), ",")
		}(&groups[i])
	}
	wg.Wait()
}
