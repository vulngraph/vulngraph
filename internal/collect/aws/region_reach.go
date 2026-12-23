package aws

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/smithy-go/middleware"

	"github.com/vulngraph/vulngraph/internal/collect"
)

// A region whose endpoints this network cannot connect to (an egress firewall
// that drops the traffic, a missing route, a resolver that does not know the
// name) used to cost every one of its ~40 calls three dial timeouts, so one
// such region held the sweep for most of its budget. probeRegion makes one
// light EC2 call per region before its fan-out; when that call cannot connect,
// none of the region's calls run and the region is left unread with the
// reason (unreachableRegions). Every outcome but a failure to connect,
// AccessDenied included, reached the endpoint, and the region runs as before.
//
// The probe is the one judge, not a count of failed task calls: the probe is
// itself retried once (capConnectRetries), so a lone dropped SYN does not cost
// a healthy region its sweep, and a region that stops answering partway
// through costs each call two connect timeouts at most.

// maxConnectAttempts is how many attempts one AWS call makes while each of
// them fails to connect. The SDK's standard retryer would make all of its
// attempts (three), each up to awsConnectTimeout.
const maxConnectAttempts = 2

// connectFailuresKey carries one operation's count of attempts that failed to
// connect, from countConnectFailures to capConnectRetries.
type connectFailuresKey struct{}

// capConnectRetries adds to an operation's stack the two middlewares that stop
// its retries after maxConnectAttempts attempts that could not connect.
// Throttles, 5xx and resets keep the retryer's own budget. A stack without the
// SDK's retry step is left alone.
func capConnectRetries(stack *middleware.Stack) error {
	if _, ok := stack.Finalize.Get("Retry"); !ok {
		return nil
	}
	err := stack.Finalize.Insert(middleware.FinalizeMiddlewareFunc("CountConnectFailures",
		func(ctx context.Context, in middleware.FinalizeInput, next middleware.FinalizeHandler) (middleware.FinalizeOutput, middleware.Metadata, error) {
			return next.HandleFinalize(context.WithValue(ctx, connectFailuresKey{}, new(int)), in)
		}), "Retry", middleware.Before)
	if err != nil {
		return fmt.Errorf("capConnectRetries: %w", err)
	}
	err = stack.Finalize.Insert(middleware.FinalizeMiddlewareFunc("CapConnectRetries",
		func(ctx context.Context, in middleware.FinalizeInput, next middleware.FinalizeHandler) (middleware.FinalizeOutput, middleware.Metadata, error) {
			out, md, err := next.HandleFinalize(ctx, in)
			failures, ok := ctx.Value(connectFailuresKey{}).(*int)
			if !ok || connectFailure(err) == "" {
				return out, md, err
			}
			// Attempts run one after another, so the count needs no lock.
			*failures++
			if *failures >= maxConnectAttempts {
				err = noMoreConnectAttempts{err}
			}
			return out, md, err
		}), "Retry", middleware.After)
	if err != nil {
		return fmt.Errorf("capConnectRetries: %w", err)
	}
	return nil
}

// noMoreConnectAttempts is a connect failure the retryer must not retry: the
// standard retryer asks RetryableError before it looks at connection errors.
type noMoreConnectAttempts struct{ err error }

func (e noMoreConnectAttempts) Error() string        { return e.err.Error() }
func (e noMoreConnectAttempts) Unwrap() error        { return e.err }
func (e noMoreConnectAttempts) RetryableError() bool { return false }

// probeRegion is how the region's EC2 endpoint failed to connect
// (connectFailure), or "" when it was reached or the verdict cannot be
// trusted because ctx ended. DescribeRegions for the region itself is the
// lightest EC2 call there is, and needs no permission to prove the endpoint is
// reachable: a refusal is an answer.
func probeRegion(ctx context.Context, client ec2API, region string) string {
	_, err := client.DescribeRegions(ctx, &ec2.DescribeRegionsInput{RegionNames: []string{region}})
	if ctx.Err() != nil {
		return ""
	}
	return connectFailure(err)
}

// unreachableReason is the per-region reason, for logs and the GuardDuty
// coverage finding. It names no address: the endpoint's IP is noise to the
// connector's owner and changes between sweeps.
func unreachableReason(class string) string {
	return "endpoint unreachable from the collector's network: " + class
}

// unreachableRegions maps each region probeRegion could not reach this sweep
// to how it failed. The region loop is sequential, so it needs no lock.
type unreachableRegions map[string]string

// apply flags the sweep partial and says, in the connector's note, which
// regions were not read and that the cause is the collector's network, not
// the connector's permissions.
func (u unreachableRegions) apply(result *collect.Result) {
	if len(u) == 0 {
		return
	}
	regions := slices.Sorted(maps.Keys(u))
	named := make([]string, len(regions))
	for i, r := range regions {
		named[i] = fmt.Sprintf("%s (%s)", r, u[r])
	}
	noun := "regions"
	if len(regions) == 1 {
		noun = "region"
	}
	result.Partial = true
	result.PartialReasons = append(result.PartialReasons, fmt.Sprintf(
		"%d %s unreachable from the collector's network, not read: %s; check the collector's egress (firewall, proxy, routes, DNS), not the connector's permissions",
		len(regions), noun, strings.Join(named, ", ")))
}
