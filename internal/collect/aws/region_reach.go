package aws

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	"github.com/aws/smithy-go"
	"github.com/aws/smithy-go/middleware"

	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// A region whose endpoints this network cannot connect to (an egress
// firewall that drops the traffic, a missing route, a resolver that does not
// know the name, a proxy that cannot reach them) used to cost each of its
// calls three dial timeouts, and one such region held the sweep for most of
// its budget. probeRegion makes two light calls per region before its
// fan-out, at once and each bounded: one to the region's EC2 endpoint, one to
// another of its endpoints (Lambda's). Egress filtered by hostname, or
// PrivateLink without an EC2 endpoint, can leave one reachable and not the
// other, so:
//
//   - neither connects: none of the region's tasks run;
//   - only EC2 does not: every task that calls the EC2 endpoint is skipped
//     (the inline EC2 tasks and the catalogue's ec2Host services), the rest
//     run, each call that cannot connect capped at two attempts
//     (capConnectRetries);
//   - only the other does not: nothing is skipped on that basis, since EC2
//     answered.
//
// A region with anything skipped is never stamped read, and the note says
// what was unreachable (unreachableRegions). Every outcome but a failure to
// connect, AccessDenied included, reached the endpoint. Each probe is itself
// retried once, so a lone dropped SYN does not cost a healthy region a read.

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
			if !ok || !failedToConnect(ctx, err) {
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

// failedToConnect reports whether one attempt's err is a failure to connect:
// one of connectFailure's classes, or a deadline the attempt's own context did
// not set. The latter is net/http giving up on an answer to CONNECT through an
// https:// proxy (a minute, reported as a bare context.DeadlineExceeded),
// which the connection-level CONNECT bound cannot see inside TLS.
func failedToConnect(ctx context.Context, err error) bool {
	if connectFailure(err) != "" {
		return true
	}
	return errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil
}

// noMoreConnectAttempts is a connect failure the retryer must not retry: the
// standard retryer asks RetryableError before it looks at connection errors.
type noMoreConnectAttempts struct{ err error }

func (e noMoreConnectAttempts) Error() string        { return e.err.Error() }
func (e noMoreConnectAttempts) Unwrap() error        { return e.err }
func (e noMoreConnectAttempts) RetryableError() bool { return false }

// probeSlack is a probe's allowance beyond its connect attempts, for the
// retryer's backoff between them (up to 2 s before the second attempt).
const probeSlack = 5 * time.Second

// probeTimeout bounds each probe as a whole, so a call held some way the
// connect timeouts do not see still gets a verdict in time.
func probeTimeout() time.Duration {
	return maxConnectAttempts*awsConnectTimeout + probeSlack
}

// regionProbe is what the probes found. cut: the caller's context ended, so
// they found nothing. credentials: a call could not get credentials because
// STS could not be reached (how, in that case), which is no verdict on the
// region. Otherwise ec2 and other say how the region's EC2 endpoint and its
// other probed endpoint could not be reached, "" when they were.
type regionProbe struct {
	ec2, other, credentials string
	cut                     bool
}

// probeRegion probes the region's EC2 endpoint and, when other is set, its
// Lambda endpoint, at once. DescribeRegions for the region itself and
// Lambda's GetAccountSettings are the lightest calls the two have, and need
// no permission to prove an endpoint reachable: a refusal is an answer.
func probeRegion(ctx context.Context, client ec2API, other func(context.Context) error, region string) regionProbe {
	var (
		wg     sync.WaitGroup
		e, oth probeOutcome
	)
	run := func(out *probeOutcome, call func(context.Context) error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() {
				if rec := recover(); rec != nil {
					log.FromContext(ctx).Error().Interface("panic", rec).Str("region", region).Msg("region probe panicked; endpoint taken as reachable")
				}
			}()
			*out = probeOne(ctx, call)
		}()
	}
	run(&e, func(pctx context.Context) error {
		_, err := client.DescribeRegions(pctx, &ec2.DescribeRegionsInput{RegionNames: []string{region}})
		return err
	})
	if other != nil {
		run(&oth, other)
	}
	wg.Wait()
	switch {
	case ctx.Err() != nil:
		return regionProbe{cut: true}
	case e.viaSTS:
		return regionProbe{credentials: e.class}
	case oth.viaSTS:
		return regionProbe{credentials: oth.class}
	}
	return regionProbe{ec2: e.class, other: oth.class}
}

// probeOutcome is one probe call's result: how it could not connect ("" when
// it got an answer, or the caller's context ended), and viaSTS, that it was
// STS that could not be reached for its credentials.
type probeOutcome struct {
	class  string
	viaSTS bool
}

// probeOne runs one probe call under probeTimeout. A call that ran out the
// bound without an answer did not get a connection answered in time.
func probeOne(ctx context.Context, call func(context.Context) error) probeOutcome {
	pctx, cancel := context.WithTimeout(ctx, probeTimeout())
	defer cancel()
	err := call(pctx)
	if ctx.Err() != nil {
		return probeOutcome{}
	}
	class := connectFailure(err)
	if class == "" && err != nil && pctx.Err() != nil {
		class = fmt.Sprintf("no answer within %s", probeTimeout())
	}
	return probeOutcome{class: class, viaSTS: class != "" && fromSTS(err)}
}

// probeWithCredentials is probeRegion after settleCredentials, which runs only
// when there is a second probe: that is, when the sweep has credentials.
func probeWithCredentials(ctx context.Context, client ec2API, other func(context.Context) error, rcfg map[string]string, region string) regionProbe {
	if other != nil {
		class, cut := settleCredentials(ctx, rcfg)
		if cut || class != "" {
			return regionProbe{cut: cut, credentials: class}
		}
	}
	return probeRegion(ctx, client, other, region)
}

// settleSweepCredentials is settleCredentials before the sweep's first call
// (the instance-profile read, then global services or a region): how STS
// could not be reached, "" when it could or the sweep has no credentials to
// fetch. A sweep cut meanwhile is the scope loop's to record.
func settleSweepCredentials(ctx context.Context, cfg map[string]string, regions []string, hasCreds bool) string {
	if !hasCreds || len(regions) == 0 {
		return ""
	}
	if cfg["region"] == "" {
		cfg = withRegion(cfg, regions[0])
	}
	class, _ := settleCredentials(ctx, cfg)
	return class
}

// credentialFetches is how many fetches of the sweep's credentials, each
// under probeTimeout, settleCredentials makes before it calls STS
// unreachable: one slow answer is no verdict.
const credentialFetches = 2

// settleCredentials gets the sweep's credentials into its shared cache before
// a region is probed, so the probes time the region's endpoints and not STS,
// and no task waits on STS in turn. It returns how STS could not be reached
// ("" when the credentials are in hand, or STS answered with a refusal, which
// is not the network's: the tasks fail on it as they would have), and cut when
// ctx ended first. A cached credential costs nothing, so every region after
// the first pays no fetch until it expires. The cache does not cancel a fetch
// its caller gave up on, so a second fetch joins one still in flight: an STS
// that answers within the two bounds gets the credentials in.
func settleCredentials(ctx context.Context, rcfg map[string]string) (class string, cut bool) {
	for range credentialFetches {
		fctx, cancel := context.WithTimeout(ctx, probeTimeout())
		err := fetchCredentials(fctx, rcfg)
		var ne net.Error
		timedOut := fctx.Err() != nil || (errors.As(err, &ne) && ne.Timeout())
		cancel()
		switch {
		case ctx.Err() != nil:
			return "", true
		case err == nil:
			return "", false
		case connectFailure(err) != "":
			return connectFailure(err), false
		case !timedOut:
			log.FromContext(ctx).Warn().Err(err).Msg("credential fetch refused; the region's calls will fail on it as ever")
			return "", false
		}
		log.FromContext(ctx).Warn().Dur("bound", probeTimeout()).Msg("STS did not hand out credentials within the bound")
	}
	return fmt.Sprintf("no answer within %s", probeTimeout()), false
}

// fetchCredentials retrieves the sweep's credentials for rcfg: through the
// sweep's shared cache, so a success serves every later call.
func fetchCredentials(ctx context.Context, rcfg map[string]string) error {
	awsCfg, err := baseConfig(ctx, rcfg)
	if err != nil {
		return fmt.Errorf("fetchCredentials: %w", err)
	}
	if awsCfg.Credentials == nil {
		return nil
	}
	if _, err := awsCfg.Credentials.Retrieve(ctx); err != nil {
		return fmt.Errorf("fetchCredentials: %w", err)
	}
	return nil
}

// lambdaProbe is the second probe's call for a region: Lambda runs in every
// commercial region, and GetAccountSettings reads nothing but the account's
// limits.
func lambdaProbe(rcfg map[string]string) func(context.Context) error {
	return func(ctx context.Context) error {
		awsCfg, err := baseConfig(ctx, rcfg)
		if err != nil {
			return fmt.Errorf("lambdaProbe: %w", err)
		}
		_, err = lambda.NewFromConfig(awsCfg).GetAccountSettings(ctx, &lambda.GetAccountSettingsInput{})
		return err
	}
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

// regionReach is one region the probes found unreachable in part or whole:
// how its EC2 endpoint failed, how its other probed endpoint failed ("" when
// it answered, and then the region's non-EC2 tasks ran), and how many of
// those tasks ran and could not connect either.
type regionReach struct {
	ec2, other     string
	others, failed int
}

// reportDenied is whether a region the ledger found denied (every call
// refused) is reported so. One whose EC2 endpoint was unreachable is not: its
// EC2 reads never ran, what was not read there is the network's, and the
// unreachable note says so. Unreachable wins.
func reportDenied(denied bool, ec2Down string) bool {
	return denied && ec2Down == ""
}

// connectFailures counts the failures that were failures to connect.
func connectFailures(failures []regionFailure) int {
	n := 0
	for _, f := range failures {
		if connectFailure(f.err) != "" {
			n++
		}
	}
	return n
}

// unreachableRegions maps each region the probes found unreachable this sweep
// to what happened there. The region loop is sequential, so it needs no lock.
type unreachableRegions map[string]regionReach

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
		switch {
		case r.other != "":
			named[i] = fmt.Sprintf("%s (EC2 endpoint: %s; Lambda endpoint: %s; nothing in it read)", region, r.ec2, r.other)
		case r.others > 0:
			named[i] = fmt.Sprintf("%s (EC2 endpoint: %s; %d of its %d other service reads could not connect either)", region, r.ec2, r.failed, r.others)
		default:
			named[i] = fmt.Sprintf("%s (EC2 endpoint: %s)", region, r.ec2)
		}
	}
	noun := "regions"
	if len(regions) == 1 {
		noun = "region"
	}
	result.Partial = true
	result.PartialReasons = append(result.PartialReasons, fmt.Sprintf(
		"%d %s not fully read, unreachable from the collector's network: %s; %s",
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
