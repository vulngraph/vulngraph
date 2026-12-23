package aws

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/smithy-go"
	"github.com/aws/smithy-go/middleware"

	"github.com/vulngraph/vulngraph/internal/collect"
)

// A region whose EC2 endpoint this network cannot connect to (an egress
// firewall that drops the traffic, a missing route, a resolver that does not
// know the name, a proxy that cannot reach it) used to cost each of its EC2
// calls three dial timeouts, and one such region held the sweep for most of
// its budget. probeRegion makes one light EC2 call per region before its
// fan-out. When that call cannot connect, the region's EC2 tasks do not run;
// its other services still do, because egress filtered by hostname, or
// PrivateLink without an EC2 endpoint, can leave them reachable, and a call
// that cannot connect costs them two connect timeouts at most
// (capConnectRetries). The region is then never stamped read, and the note
// says what was unreachable (unreachableRegions). Every outcome but a failure
// to connect, AccessDenied included, reached the endpoint, and the region runs
// as before.
//
// The probe is the one judge of EC2, not a count of failed task calls: it is
// itself retried once, so a lone dropped SYN does not cost a healthy region
// its EC2 inventory.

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

// proxyConnectRefused is an HTTPS proxy's answer to CONNECT saying it could
// not reach the endpoint itself. net/http reports a refused CONNECT as a bare
// error carrying the status text, so the transport's hook
// (proxyConnectResponse) types it first.
type proxyConnectRefused struct{ status string }

func (e proxyConnectRefused) Error() string { return "proxy CONNECT refused: " + e.status }

// proxyConnectResponse is the collector transport's OnProxyConnectResponse:
// 502, 503 and 504 are the proxy failing to reach the endpoint, a network
// path fault. Any other answer (407 for missing proxy credentials among
// them) is left to net/http.
func proxyConnectResponse(_ context.Context, _ *url.URL, _ *http.Request, resp *http.Response) error {
	switch resp.StatusCode {
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return proxyConnectRefused{status: resp.Status}
	}
	return nil
}

// probeSlack is the probe's allowance beyond its connect attempts, for the
// retryer's backoff between them (up to 2 s before the second attempt).
const probeSlack = 5 * time.Second

// probeTimeout bounds the probe as a whole. A connection a proxy holds open
// without answering CONNECT gets no connect timeout of ours (net/http gives a
// CONNECT a minute), so without this bound a held CONNECT would cost a
// region's every call that minute, three times.
func probeTimeout() time.Duration {
	return maxConnectAttempts*awsConnectTimeout + probeSlack
}

// probeResult is what the probe found. cut: the caller's context ended, so it
// found nothing. credentials: the call could not get credentials, because
// STS could not be reached; class says how, and it is no verdict on the
// region. Otherwise a non-empty class is how the region's EC2 endpoint could
// not be reached, and "" means it was reached.
type probeResult struct {
	class       string
	credentials bool
	cut         bool
}

// probeRegion calls DescribeRegions for the region itself on its EC2
// endpoint: the lightest EC2 call there is, needing no permission to prove
// the endpoint reachable, since a refusal is an answer. A probe that ran out
// its own timeout without one did not get a connection answered in time.
func probeRegion(ctx context.Context, client ec2API, region string) probeResult {
	pctx, cancel := context.WithTimeout(ctx, probeTimeout())
	defer cancel()
	_, err := client.DescribeRegions(pctx, &ec2.DescribeRegionsInput{RegionNames: []string{region}})
	if ctx.Err() != nil {
		return probeResult{cut: true}
	}
	class := connectFailure(err)
	if class == "" && err != nil && pctx.Err() != nil {
		class = fmt.Sprintf("no answer within %s", probeTimeout())
	}
	return probeResult{class: class, credentials: class != "" && fromSTS(err)}
}

// fromSTS reports whether err is a failed STS call somewhere in its chain:
// the credential fetch (AssumeRole, AssumeRoleWithWebIdentity) runs inside
// every call's first attempt, so a call can fail on STS before it ever dials
// its own endpoint.
func fromSTS(err error) bool {
	for ; err != nil; err = errors.Unwrap(err) {
		if op, ok := err.(*smithy.OperationError); ok && op.ServiceID == "STS" {
			return true
		}
	}
	return false
}

// unreachableReason is the per-service reason, for logs and the GuardDuty
// coverage finding. It names no address: the endpoint's IP is noise to the
// connector's owner and changes between sweeps.
func unreachableReason(class string) string {
	return "endpoint unreachable from the collector's network: " + class
}

// egressAdvice ends every note about an unreachable endpoint.
const egressAdvice = "check the collector's egress (firewall, proxy, routes, DNS), not the connector's permissions"

// regionReach is one region whose EC2 endpoint the probe could not reach:
// how, and how many of the region's other tasks ran and could not connect
// either.
type regionReach struct {
	class          string
	others, failed int
}

// unreachableRegions maps each region whose EC2 endpoint the probe could not
// reach this sweep to what happened there. The region loop is sequential, so
// it needs no lock.
type unreachableRegions map[string]regionReach

// add records a region after its other tasks ran: failures are theirs.
func (u unreachableRegions) add(region, class string, others int, failures []regionFailure) {
	r := regionReach{class: class, others: others}
	for _, f := range failures {
		if connectFailure(f.err) != "" {
			r.failed++
		}
	}
	u[region] = r
}

// apply flags the sweep partial and says, in the connector's note, which
// regions were not fully read and that the cause is the collector's network,
// not the connector's permissions.
func (u unreachableRegions) apply(result *collect.Result) {
	if len(u) == 0 {
		return
	}
	regions := slices.Sorted(maps.Keys(u))
	named := make([]string, len(regions))
	for i, region := range regions {
		r := u[region]
		named[i] = fmt.Sprintf("%s (%s)", region, r.class)
		if r.others > 0 {
			named[i] = fmt.Sprintf("%s (%s; %d of its %d other service reads could not connect either)", region, r.class, r.failed, r.others)
		}
	}
	noun := "regions"
	if len(regions) == 1 {
		noun = "region"
	}
	result.Partial = true
	result.PartialReasons = append(result.PartialReasons, fmt.Sprintf(
		"%d %s not fully read, the EC2 endpoint unreachable from the collector's network: %s; %s",
		len(regions), noun, strings.Join(named, ", "), egressAdvice))
}

// credentialsUnreachable is the note for a sweep that stopped because STS
// could not be reached for credentials: once for the sweep, not per region,
// as it is no fault of any region.
func credentialsUnreachable(result *collect.Result, class string, unread int) {
	result.Partial = true
	result.PartialReasons = append(result.PartialReasons, fmt.Sprintf(
		"STS endpoint unreachable from the collector's network (%s): credentials could not be obtained, so the sweep stopped with %d scopes not read; %s",
		class, unread, egressAdvice))
}
