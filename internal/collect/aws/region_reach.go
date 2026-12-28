package aws

import (
	"context"
	"errors"
	"fmt"
	"maps"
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
	case e.source != "":
		return regionProbe{credentials: credentialsFault(e.source, e.class)}
	case oth.source != "":
		return regionProbe{credentials: credentialsFault(oth.source, oth.class)}
	}
	return regionProbe{ec2: e.class, other: oth.class}
}

// probeOutcome is one probe call's result: how it could not connect ("" when
// it got an answer, or the caller's context ended), and source, the
// credential endpoint it was waiting on when that endpoint is to blame
// (credentialsSource).
type probeOutcome struct {
	class, source string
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
	if class == "" {
		return probeOutcome{}
	}
	return probeOutcome{class: class, source: credentialsSource(err)}
}

// probeWithCredentials is probeRegion after settleCredentials, which runs only
// when there is a second probe: that is, when the sweep has credentials.
func probeWithCredentials(ctx context.Context, client ec2API, other func(context.Context) error, rcfg map[string]string, region string) regionProbe {
	if other != nil {
		fault, cut := settleCredentials(ctx, rcfg)
		if cut || fault != "" {
			return regionProbe{cut: cut, credentials: fault}
		}
	}
	return probeRegion(ctx, client, other, region)
}

// settleSweepCredentials is settleCredentials before the sweep's first call,
// the account check: the fault that kept credentials out, "" when there is
// none or the credentials come from nowhere to wait on (static keys). The
// region it signs in is the configured one, else the first configured.
func settleSweepCredentials(ctx context.Context, cfg map[string]string) string {
	if cfg["role_arn"] == "" {
		return ""
	}
	if cfg["region"] == "" {
		first, _, _ := strings.Cut(cfg["regions"], ",")
		if first = strings.TrimSpace(first); first == "" {
			return ""
		}
		cfg = withRegion(cfg, first)
	}
	fault, _ := settleCredentials(ctx, cfg)
	return fault
}

// credentialBound is how long settleCredentials waits for credentials in all.
// It is longer than one SDK attempt's read window and a retry (a fetch that
// waits out a minute and then succeeds), and than a hub to member role chain's
// two AssumeRoles in turn, so a working account is never called unreachable.
// A var, not a const, so tests can lower it.
var credentialBound = 150 * time.Second

// settleCredentials gets the sweep's credentials into its shared cache before
// they are needed, so the probes time the regions' endpoints and not STS, and
// no task waits on STS in turn. It returns the fault that kept them out
// (credentialsFault: "" when they are in hand, or the credential endpoint
// answered with a refusal, which is not the network's and fails the calls as
// ever), and cut when ctx ended first. A cached credential costs nothing.
//
// The bound is on the fetch, not on each wait for it: the cache does not
// cancel a fetch its caller gave up on, so a fetch that fails is fetched
// again within the bound. A failure to connect is a fault only when the next
// fetch fails to connect too, so a lone DNS or dial blip is not.
func settleCredentials(ctx context.Context, rcfg map[string]string) (fault string, cut bool) {
	return settleWith(ctx, func(fctx context.Context) error { return fetchCredentials(fctx, rcfg) })
}

// settleWith is settleCredentials over any fetch.
func settleWith(ctx context.Context, fetch func(context.Context) error) (fault string, cut bool) {
	bctx, cancel := context.WithTimeout(ctx, credentialBound)
	defer cancel()
	lastConnect := ""
	for {
		err := fetch(bctx)
		switch {
		case ctx.Err() != nil:
			return "", true
		case err == nil:
			return "", false
		case bctx.Err() != nil:
			return credentialsFault(credentialsSource(err), fmt.Sprintf("no answer within %s", credentialBound)), false
		case connectFailure(err) != "":
			if lastConnect != "" {
				return credentialsFault(credentialsSource(err), connectFailure(err)), false
			}
			lastConnect = connectFailure(err)
		case timedOut(err):
			// An attempt gave up waiting; the fetch is made again in the bound.
		default:
			log.FromContext(ctx).Warn().Err(err).Msg("credential fetch refused; the calls will fail on it as ever")
			return "", false
		}
		log.FromContext(ctx).Warn().Err(err).Msg("credential fetch failed; fetching again within the bound")
	}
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

// Credential endpoints credentialsSource names.
const (
	stsSource  = "sts"
	baseSource = "base"
)

// credentialsSource names the credential endpoint err failed on, "" when none
// is in its chain: the credential fetch runs inside every call's first
// attempt, so a call can fail there before it ever dials its own endpoint.
// The base credentials (an instance's IMDS, a task's container endpoint) sit
// under STS's AssumeRole in the chain, so they win when both are there.
func credentialsSource(err error) string {
	src := ""
	for ; err != nil; err = errors.Unwrap(err) {
		op, ok := err.(*smithy.OperationError)
		if !ok {
			continue
		}
		switch op.ServiceID {
		case "ec2imds", "endpoint-credentials":
			return baseSource
		case "STS":
			src = stsSource
		}
	}
	return src
}

// credentialsFault is the connector-facing fault for a credential endpoint
// that failed with class; an unnamed endpoint is STS, which a role's
// credentials always come through.
func credentialsFault(source, class string) string {
	if source == baseSource {
		return fmt.Sprintf("the base credentials (instance or task role) could not be fetched (%s)", class)
	}
	return fmt.Sprintf("STS endpoint unreachable from the collector's network (%s)", class)
}

// withCredentialsFault is err with the credentials fault in front when err is
// a credential endpoint the network did not let answer, so the account check
// failing on a silent STS says so, not just which call failed.
func withCredentialsFault(err error) error {
	src := credentialsSource(err)
	if src == "" {
		return err
	}
	class := connectFailure(err)
	if class == "" && timedOut(err) {
		class = "no answer"
	}
	if class == "" {
		return err
	}
	return fmt.Errorf("%s: %w", credentialsFault(src, class), err)
}

// timedOut reports whether any error in err's chain is a wait that gave up (a
// read window, a deadline). Every link is asked, not the first with a Timeout
// method: url.Error has one that only looks one link down, and the SDK's
// response timeout lacks net.Error's Temporary.
func timedOut(err error) bool {
	for ; err != nil; err = errors.Unwrap(err) {
		if t, ok := err.(interface{ Timeout() bool }); ok && t.Timeout() {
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
func (u unreachableRegions) apply(ctx context.Context, result *collect.Result) {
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
	reason := fmt.Sprintf(
		"%d %s not fully read, unreachable from the collector's network: %s; %s",
		len(regions), noun, strings.Join(named, ", "), egressAdvice)
	budgetReason(ctx, result, reason)
	result.UnreachableReasons = append(result.UnreachableReasons, reason)
}

// credentialsUnreachable is the note for a sweep that stopped because its
// credentials could not be obtained (fault, credentialsFault): once for the
// sweep, not per region, as it is no fault of any region.
func credentialsUnreachable(result *collect.Result, fault string, unread int) {
	result.Partial = true
	result.PartialReasons = append(result.PartialReasons, fmt.Sprintf(
		"%s: credentials could not be obtained, so the sweep stopped with %d scopes not read; %s",
		fault, unread, egressAdvice))
}
