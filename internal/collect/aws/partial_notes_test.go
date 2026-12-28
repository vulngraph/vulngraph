package aws

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws/ratelimit"
	"github.com/aws/smithy-go"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/collect"
)

// notedReasons runs fn inside a sweep's note-taking context and returns the
// reasons a partial result of that sweep carries.
func notedReasons(ctx context.Context, fn func(ctx context.Context)) []string {
	ctx, notes := withPartialNotes(ctx)
	fn(ctx)
	res := collect.Result{Partial: true}
	notes.apply(&res)
	return res.PartialReasons
}

func TestErrorClass(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"nothing returned", nil, "returned nothing"},
		{"a missing permission", fmt.Errorf("x: %w", &smithy.GenericAPIError{Code: "AccessDeniedException"}),
			"access denied (AccessDeniedException): the connector's role lacks the permission"},
		// Live: "bedrock agentcore service not fully read (il-central-1): access
		// denied (AccessDeniedException)" did not say which permission.
		{"a denial that names its action", fmt.Errorf("readAgentCore: %w", &smithy.GenericAPIError{Code: "AccessDeniedException",
			Message: "User: arn:aws:sts::123456789012:assumed-role/GraphReadOnly/s is not authorized to perform: bedrock-agentcore:ListAgentRuntimes"}),
			"access denied (AccessDeniedException): AWS denied bedrock-agentcore:ListAgentRuntimes to the connector's role"},
		{"an SCP deny", &smithy.GenericAPIError{Code: "AccessDenied", Message: "explicit deny in a service control policy"},
			"denied by a service control policy (AccessDenied)"},
		{"a rejected credential", &smithy.GenericAPIError{Code: "ExpiredToken"}, "credentials rejected (ExpiredToken)"},
		{"a throttle", &smithy.GenericAPIError{Code: "ThrottlingException"}, "throttled by AWS (ThrottlingException)"},
		{"the SDK's retry quota", fmt.Errorf("op: %w", ratelimit.QuotaExceededError{Available: 0, Requested: 5}),
			"throttled: the AWS SDK's retry quota was exhausted"},
		{"a deadline", fmt.Errorf("op: %w", context.DeadlineExceeded), "timed out"},
		{"a cancellation", context.Canceled, "cancelled"},
		{"any other AWS error", &smithy.GenericAPIError{Code: "InternalFailure"}, "AWS error InternalFailure"},
		{"a recovered panic", errors.New("panic: nil map"), "the collector panicked"},
		{"anything else", errors.New("boom"), "failed: boom"},
		{"long text is cut", errors.New(strings.Repeat("x", 200)), "failed: " + strings.Repeat("x", maxErrorText) + "…"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, errorClass(tc.err))
		})
	}
}

func TestPartialNotes_Apply(t *testing.T) {
	t.Run("one reason per cause, naming every scope it hit, in a stable order", func(t *testing.T) {
		got := notedReasons(t.Context(), func(ctx context.Context) {
			notePartial(ctx, "us-east-1", "lambda", "throttled")
			notePartial(ctx, "eu-west-1", "lambda", "throttled")
			notePartial(ctx, "eu-west-1", "lambda", "throttled")
			notePartial(ctx, "", "iam", "access denied")
		})
		require.Equal(t, []string{
			"iam not fully read (global): access denied",
			"lambda not fully read (eu-west-1, us-east-1): throttled",
		}, got)
	})
	t.Run("the scopes and the causes named are bounded", func(t *testing.T) {
		got := notedReasons(t.Context(), func(ctx context.Context) {
			for i := range maxNotedScopes + 2 {
				notePartial(ctx, fmt.Sprintf("r%02d", i), "lambda", "throttled")
			}
			for i := range maxPartialReasons + 3 {
				notePartial(ctx, "r", fmt.Sprintf("svc%02d", i), "throttled")
			}
		})
		require.Len(t, got, maxPartialReasons+1)
		require.Equal(t, "lambda not fully read (r00, r01, r02, r03, r04, r05, r06, r07 and 2 more): throttled", got[0])
		require.Equal(t, "and 4 more reads not completed; the worker log names each", got[maxPartialReasons])
	})
	t.Run("a complete sweep carries no reason", func(t *testing.T) {
		ctx, notes := withPartialNotes(t.Context())
		notePartial(ctx, "eu-west-1", "lambda", "throttled")
		var res collect.Result
		notes.apply(&res)
		require.Empty(t, res.PartialReasons)
	})
	t.Run("outside a sweep nothing is noted", func(t *testing.T) {
		require.NotPanics(t, func() { notePartial(t.Context(), "eu-west-1", "lambda", "throttled") })
	})
}

// BudgetOnly: every cause must be a throttle or a budget cut.
func TestPartialNotes_BudgetOnly(t *testing.T) {
	sweep := func(t *testing.T, fn func(sweepCtx context.Context, cutSweep func(), result *collect.Result)) collect.Result {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		ctx, notes := withPartialNotes(ctx)
		res := collect.Result{Partial: true}
		fn(ctx, cancel, &res)
		notes.apply(&res)
		return res
	}
	for _, tc := range []struct {
		name string
		fn   func(ctx context.Context, cutSweep func(), res *collect.Result)
		want bool
	}{
		{"only the deadline (unread scopes)", func(context.Context, func(), *collect.Result) {}, true},
		{"a read cut after the sweep ended", func(ctx context.Context, cutSweep func(), _ *collect.Result) {
			cutSweep()
			notePartial(ctx, "eu-west-1", "lambda", "timed out")
		}, true},
		{"a share cut and an unreachable region", func(ctx context.Context, _ func(), res *collect.Result) {
			budgetReason(ctx, res, "global services used their share of the collection budget")
			budgetReason(ctx, res, "1 region not fully read, unreachable from the collector's network")
		}, true},
		{"a read under global services' share", func(ctx context.Context, _ func(), _ *collect.Result) {
			share, cancel := context.WithCancelCause(ctx)
			cancel(errGlobalServicesShare)
			notePartial(share, "", "iam", "timed out")
		}, true},
		{"AWS throttles and SDK quotas", func(ctx context.Context, _ func(), _ *collect.Result) {
			for _, err := range []error{
				&smithy.GenericAPIError{Code: "RequestLimitExceeded"},
				&smithy.GenericAPIError{Code: "ThrottlingException"},
				&smithy.GenericAPIError{Code: "TooManyRequestsException"},
				ratelimit.QuotaExceededError{Available: 0, Requested: 5},
				collect.ErrRateBudget,
			} {
				notePartial(ctx, "r", "service", errorClass(err))
			}
			notePartial(ctx, "r", "eks node groups", "eks:ListNodegroups "+errorClass(&smithy.GenericAPIError{Code: "Throttling"}))
		}, true},
		{"a throttle beside a permission gap", func(ctx context.Context, _ func(), _ *collect.Result) {
			notePartial(ctx, "r", "lambda", errorClass(&smithy.GenericAPIError{Code: "ThrottlingException"}))
			notePartial(ctx, "r", "iam", errorClass(&smithy.GenericAPIError{Code: "AccessDeniedException"}))
		}, false},
		{"a throttle beside another failure", func(ctx context.Context, _ func(), _ *collect.Result) {
			notePartial(ctx, "r", "lambda", errorClass(&smithy.GenericAPIError{Code: "RequestLimitExceeded"}))
			notePartial(ctx, "r", "iam", errorClass(errors.New("boom")))
		}, false},
		{"a permission gap reported after the budget ended", func(ctx context.Context, cutSweep func(), _ *collect.Result) {
			cutSweep()
			notePartial(ctx, "r", "iam", errorClass(&smithy.GenericAPIError{Code: "AccessDeniedException"}))
		}, false},
		{"a live sweep's own per-call timeout is a gap", func(ctx context.Context, _ func(), _ *collect.Result) {
			notePartial(ctx, "r", "iam", errorClass(context.DeadlineExceeded))
		}, false},
		{"a read that failed while the sweep was live", func(ctx context.Context, _ func(), _ *collect.Result) {
			notePartial(ctx, "eu-west-1", "lambda", "access denied")
		}, false},
		{"a reason no budget helper added", func(_ context.Context, _ func(), res *collect.Result) {
			res.PartialReasons = append(res.PartialReasons, "the account's regions could not be listed")
		}, false},
		{"a budget beside a gap", func(ctx context.Context, _ func(), res *collect.Result) {
			budgetReason(ctx, res, "1 region not fully read, unreachable from the collector's network")
			notePartial(ctx, "", "iam", "access denied")
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, sweep(t, tc.fn).BudgetOnly)
		})
	}
	t.Run("a complete sweep is not a budget", func(t *testing.T) {
		_, notes := withPartialNotes(t.Context())
		var res collect.Result
		notes.apply(&res)
		require.False(t, res.BudgetOnly)
	})
}

// The connector's note is the only place its owner reads why a sweep was
// partial. Every way a sweep can come back partial must name what was not
// read, where and why, never leave the generic fallback.
func TestCollect_EveryPartialNamesItsCause(t *testing.T) {
	denied := &smithy.GenericAPIError{Code: "UnauthorizedOperation", Message: "not authorized"}
	throttled := &smithy.GenericAPIError{Code: "RequestLimitExceeded"}
	region := func(mutate func(*fakeEC2)) *fakeEC2 {
		f := fakeRegion()
		mutate(f)
		return f
	}
	for _, tc := range []struct {
		name string
		fake *fakeEC2
		want string
	}{
		{"a permission gap on one family", region(func(f *fakeEC2) { f.sgErr = denied }),
			"security group not fully read (eu-west-1): access denied (UnauthorizedOperation)"},
		{"a throttle", region(func(f *fakeEC2) { f.instErr = throttled }),
			"ec2 instance not fully read (eu-west-1): throttled by AWS (RequestLimitExceeded)"},
		{"a sub-listing", region(func(f *fakeEC2) { f.snapErr = errors.New("boom") }),
			"ebs snapshot not fully read (eu-west-1): failed: collectSnapshots: boom"},
		{"route tables", region(func(f *fakeEC2) { f.routeTablesErr = throttled }), "route table not fully read (eu-west-1): throttled by AWS"},
		{"a panic", region(func(f *fakeEC2) { f.vpcsPanic = true }), "regional collector not fully read (eu-west-1): the collector panicked"},
		{"the region list", region(func(f *fakeEC2) { f.regionsErr = denied }),
			"the account's regions could not be listed (ec2:DescribeRegions access denied (UnauthorizedOperation): the connector's role lacks the permission), so only the base region eu-west-1 was swept"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := withFake(tc.fake).Collect(t.Context(), map[string]string{"region": "eu-west-1"})
			require.NoError(t, err)
			require.True(t, res.Partial)
			require.NotEmpty(t, res.PartialReasons, "a partial sweep with no reason shows its owner only the generic fallback")
			require.Contains(t, strings.Join(res.PartialReasons, "; "), tc.want)
		})
	}
}

// partialFlagExempt are the places that set a partial flag whose cause is
// named elsewhere, with where.
var partialFlagExempt = map[string]string{
	"unread.go:record": "the unread scopes are named by the sync's budget note (the deadline), credentialsUnreachable or unreachableRegions.apply",
}

// TestEveryAWSPartialFlagNamesItsCause makes "partial without a reason"
// unrepresentable in this collector: every statement that sets a partial flag
// to true must, in the same block, say why (notePartial, an ecsSweep's unread,
// a PartialReasons entry, or budgetReason, which adds one). Propagating a sub-collector's flag (x = x || y)
// is not checked here: the sub-collector named the cause where it set it.
func TestEveryAWSPartialFlagNamesItsCause(t *testing.T) {
	entries, err := os.ReadDir(".")
	require.NoError(t, err)
	var checked int
	var missing []string
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.ParseComments)
		require.NoError(t, err)
		if buildTagged(file) {
			continue
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				block, ok := n.(*ast.BlockStmt)
				if !ok {
					return true
				}
				for _, stmt := range block.List {
					if !setsPartialTrue(stmt) {
						continue
					}
					checked++
					key := name + ":" + fn.Name.Name
					if _, ok := partialFlagExempt[key]; !ok && !namesCause(block.List) {
						missing = append(missing, key)
					}
				}
				return true
			})
		}
	}
	require.Greater(t, checked, 10, "the guard found the partial flags it is meant to check")
	require.Empty(t, missing, "these set a partial flag without naming what was not read and why "+
		"(notePartial / sw.unread / PartialReasons in the same block); the connector would show only the generic fallback")
}

func buildTagged(file *ast.File) bool {
	for _, cg := range file.Comments {
		for _, c := range cg.List {
			if strings.HasPrefix(c.Text, "//go:build") {
				return true
			}
		}
	}
	return false
}

// setsPartialTrue reports an assignment of true to a flag named *partial.
func setsPartialTrue(stmt ast.Stmt) bool {
	as, ok := stmt.(*ast.AssignStmt)
	if !ok || len(as.Lhs) != len(as.Rhs) {
		return false
	}
	for i, lhs := range as.Lhs {
		var name string
		switch l := lhs.(type) {
		case *ast.Ident:
			name = l.Name
		case *ast.SelectorExpr:
			name = l.Sel.Name
		}
		if v, ok := as.Rhs[i].(*ast.Ident); ok && v.Name == "true" && strings.HasSuffix(strings.ToLower(name), "partial") {
			return true
		}
	}
	return false
}

// namesCause reports a statement in stmts that says why the sweep is partial.
func namesCause(stmts []ast.Stmt) bool {
	for _, stmt := range stmts {
		switch s := stmt.(type) {
		case *ast.ExprStmt:
			call, ok := s.X.(*ast.CallExpr)
			if !ok {
				continue
			}
			switch f := call.Fun.(type) {
			case *ast.Ident:
				if f.Name == "notePartial" || f.Name == "budgetReason" {
					return true
				}
			case *ast.SelectorExpr:
				if f.Sel.Name == "unread" {
					return true
				}
			}
		case *ast.AssignStmt:
			for _, lhs := range s.Lhs {
				if sel, ok := lhs.(*ast.SelectorExpr); ok && sel.Sel.Name == "PartialReasons" {
					return true
				}
			}
		}
	}
	return false
}
