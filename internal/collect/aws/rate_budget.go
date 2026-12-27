package aws

import (
	"context"
	"fmt"
	"time"

	awsmiddleware "github.com/aws/aws-sdk-go-v2/aws/middleware"
	"github.com/aws/smithy-go/middleware"

	"github.com/vulngraph/vulngraph/internal/collect"
)

// throttlePause is how long a throttle answer holds every other caller of
// the same account, service and region off (collect.RateBudget): the scope
// jobs of one account back off together instead of each finding the limit
// with a call of its own. The SDK's retryer still backs off the throttled
// call itself.
const throttlePause = 2 * time.Second

// withRateBudget draws each attempt of every call on the shared rate budget
// of (account, service, region), and reports a throttled attempt to it. It
// sits inside the retry loop, so a retry waits its turn too. Without a
// budget on the call's context (a call outside a sync) it does nothing.
func withRateBudget(account string) func(*middleware.Stack) error {
	return func(stack *middleware.Stack) error {
		mw := middleware.FinalizeMiddlewareFunc("SharedRateBudget",
			func(ctx context.Context, in middleware.FinalizeInput, next middleware.FinalizeHandler) (middleware.FinalizeOutput, middleware.Metadata, error) {
				key := rateBudgetKey(account, awsmiddleware.GetServiceID(ctx), awsmiddleware.GetRegion(ctx))
				if err := collect.WaitRateBudget(ctx, key); err != nil {
					return middleware.FinalizeOutput{}, middleware.Metadata{}, fmt.Errorf("SharedRateBudget: %w", err)
				}
				out, md, err := next.HandleFinalize(ctx, in)
				if err != nil && isThrottle(err) {
					collect.PauseRateBudget(ctx, key, time.Now().Add(throttlePause))
				}
				return out, md, err
			})
		var err error
		if _, ok := stack.Finalize.Get("Retry"); ok {
			err = stack.Finalize.Insert(mw, "Retry", middleware.After)
		} else {
			err = stack.Finalize.Add(mw, middleware.Before)
		}
		if err != nil {
			return fmt.Errorf("withRateBudget: %w", err)
		}
		return nil
	}
}

// rateBudgetKey names one account's budget for one service in one region.
// AWS throttles per account, per Region, per API.
func rateBudgetKey(account, service, region string) string {
	if account == "" {
		account = "unknown"
	}
	if region == "" {
		region = "global"
	}
	return "aws/" + account + "/" + service + "/" + region
}

// budgetAccount is the account cfg's calls draw on: the one configured, else
// the role's, else the connector's id, so two connectors never share a
// budget by accident.
func budgetAccount(cfg map[string]string) string {
	if a := cfg["aws_account_id"]; a != "" {
		return a
	}
	if a := arnAccount(cfg["role_arn"]); a != "" {
		return a
	}
	return cfg[collect.ConnectorIDConfigKey]
}
