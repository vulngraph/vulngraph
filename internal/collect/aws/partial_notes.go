package aws

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws/ratelimit"

	"github.com/vulngraph/vulngraph/internal/collect"
)

// maxPartialReasons and maxNotedScopes bound the connector note: a throttled
// account can fail the same read in every region, and the note is one line.
const (
	maxPartialReasons = 20
	maxNotedScopes    = 8
)

// partialCause is one thing a sweep did not read, and why.
type partialCause struct{ what, class string }

// partialNotes gathers, for one sweep, every read that left it partial, so the
// connector's note names each one instead of the generic fallback. Collectors
// running concurrently add to it, so it is locked.
//
// It also decides collect.Result.BudgetOnly: budget holds the reasons a budget
// alone explains (budgetReason), and other is set by a read that failed for
// anything but a budget or throttle.
//
// notOffered holds the reads the sweep left out as not offered where it looked
// (noteNotOffered), for collect.Result.NotOffered.
type partialNotes struct {
	mu     sync.Mutex
	sweep  context.Context
	scopes map[partialCause][]string
	budget map[string]bool
	other  bool

	notOffered map[collect.NotOffered]bool
	// standardEndpoints: every client dials the endpoint the SDK resolves
	// (no custom, FIPS or dual-stack endpoint), so a service's answer that it
	// does not implement an operation is AWS's (withSweepNotes).
	standardEndpoints bool
}

type partialNotesKey struct{}

// withPartialNotes returns ctx carrying a fresh partialNotes for one sweep.
func withPartialNotes(ctx context.Context) (context.Context, *partialNotes) {
	n := &partialNotes{sweep: ctx, scopes: map[partialCause][]string{}, budget: map[string]bool{}, notOffered: map[collect.NotOffered]bool{}}
	return context.WithValue(ctx, partialNotesKey{}, n), n
}

// notePartial records that what, in scope (a region; "" is the global
// services), was not fully read, and class (errorClass) why. It is the cause
// half of flagging a sweep partial: every place that sets a partial flag says
// what it did not read here. Outside a sweep (a collector called on its own)
// it does nothing.
func notePartial(ctx context.Context, scope, what, class string) {
	n, _ := ctx.Value(partialNotesKey{}).(*partialNotes)
	if n == nil {
		return
	}
	if scope == "" {
		scope = "global"
	}
	c := partialCause{what: what, class: class}
	n.mu.Lock()
	defer n.mu.Unlock()
	n.other = n.other || !n.budgetCut(ctx, class)
	if !slices.Contains(n.scopes[c], scope) {
		n.scopes[c] = append(n.scopes[c], scope)
	}
}

// budgetCut distinguishes rate limits and budget cancellations from other
// failures, even when those failures are reported after the budget ended.
func (n *partialNotes) budgetCut(ctx context.Context, class string) bool {
	// Some callers prefix errorClass with the AWS operation.
	if op, rest, ok := strings.Cut(class, " "); ok && strings.Contains(op, ":") && op != "throttled:" {
		class = rest
	}
	if strings.HasPrefix(class, "throttled by AWS (") || strings.HasPrefix(class, "throttled: ") {
		return true
	}
	if class != "timed out" && class != "cancelled" {
		return false
	}
	return n.sweep.Err() != nil || errors.Is(context.Cause(ctx), errGlobalServicesShare)
}

// budgetReason adds reason to result's PartialReasons as one a budget alone
// explains: a share of the collection budget ran out, or regions could not be
// reached from the collector's network. Outside a sweep it is a plain reason.
func budgetReason(ctx context.Context, result *collect.Result, reason string) {
	result.PartialReasons = append(result.PartialReasons, reason)
	if n, _ := ctx.Value(partialNotesKey{}).(*partialNotes); n != nil {
		n.mu.Lock()
		n.budget[reason] = true
		n.mu.Unlock()
	}
}

// apply puts the noted causes in result's PartialReasons, one per cause with
// the scopes it hit, and sets BudgetOnly when every cause is a budget: no read
// failed for anything else, and every reason already in result came from
// budgetReason. Only a partial result carries reasons.
func (n *partialNotes) apply(result *collect.Result) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.applyNotOffered(result)
	if !result.Partial {
		return
	}
	result.BudgetOnly = !n.other && !slices.ContainsFunc(result.PartialReasons, func(r string) bool { return !n.budget[r] })
	causes := slices.SortedFunc(maps.Keys(n.scopes), func(a, b partialCause) int {
		if c := strings.Compare(a.what, b.what); c != 0 {
			return c
		}
		return strings.Compare(a.class, b.class)
	})
	for i, c := range causes {
		if i == maxPartialReasons {
			result.PartialReasons = append(result.PartialReasons, fmt.Sprintf(
				"and %d more reads not completed; the worker log names each", len(causes)-i))
			return
		}
		scopes := slices.Sorted(slices.Values(n.scopes[c]))
		named := strings.Join(scopes[:min(len(scopes), maxNotedScopes)], ", ")
		if len(scopes) > maxNotedScopes {
			named += fmt.Sprintf(" and %d more", len(scopes)-maxNotedScopes)
		}
		result.PartialReasons = append(result.PartialReasons, fmt.Sprintf("%s not fully read (%s): %s", c.what, named, c.class))
	}
}

// deniedActionPattern finds the IAM action an AWS denial names ("... is not
// authorized to perform: bedrock-agentcore:ListAgentRuntimes ...").
var deniedActionPattern = regexp.MustCompile(`not authorized to perform: ([A-Za-z0-9-]+:[A-Za-z0-9*]+)`)

// deniedAction is the IAM action a denial names, "" when it names none (EC2's
// UnauthorizedOperation does not). Only the action is kept: the message
// around it names the role ARN and its account.
func deniedAction(err error) string {
	if m := deniedActionPattern.FindStringSubmatch(err.Error()); m != nil {
		return m[1]
	}
	return ""
}

// maxErrorText bounds the raw error text a class falls back to.
const maxErrorText = 160

// errorClass names, for the connector's owner, why a read failed: a
// permission, a throttle, a deadline, the network, or the error itself.
func errorClass(err error) string {
	code := awsErrCode(err)
	var quota ratelimit.QuotaExceededError
	switch {
	case err == nil:
		return "returned nothing"
	case isSCPDeny(err):
		return "denied by a service control policy (" + code + ")"
	case isDenyErr(err):
		if action := deniedAction(err); action != "" {
			return "access denied (" + code + "): AWS denied " + action + " to the connector's role"
		}
		return "access denied (" + code + "): the connector's role lacks the permission"
	case isCredentialErr(err):
		return "credentials rejected (" + code + ")"
	case isThrottle(err):
		return "throttled by AWS (" + code + ")"
	case errors.As(err, &quota):
		return "throttled: the AWS SDK's retry quota was exhausted"
	case errors.Is(err, collect.ErrRateBudget):
		return "throttled: the account's shared rate budget had no room before the collection deadline"
	case errors.Is(err, context.DeadlineExceeded):
		return "timed out"
	case errors.Is(err, context.Canceled):
		return "cancelled"
	}
	if c := connectFailure(err); c != "" {
		return "could not connect: " + c
	}
	if code != "" {
		return "AWS error " + code
	}
	msg := err.Error()
	if strings.HasPrefix(msg, "panic:") {
		return "the collector panicked"
	}
	if len(msg) > maxErrorText {
		msg = strings.ToValidUTF8(msg[:maxErrorText], "") + "…"
	}
	return "failed: " + msg
}
