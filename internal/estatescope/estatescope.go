// Package estatescope carries the part of the estate a request may read: the
// cloud accounts an agent credential was limited to. A request without one
// reads the whole estate. Readers that honour a scope read it from the
// context; a reader that cannot honour one must refuse a scoped request
// rather than answer from the whole estate.
package estatescope

import (
	"context"
	"slices"
	"strings"
)

type ctxKey struct{}

// Scope is a set of account ids, as the graph and inventory record them
// (an AWS account id, a GCP project id, an Azure subscription id, a GitHub
// organisation). It is never empty: a credential limited to nothing is
// refused when it is created.
type Scope struct {
	accounts []string // sorted, deduplicated
}

// New returns the scope of the accounts, or false when there are none.
func New(accounts []string) (Scope, bool) {
	out := make([]string, 0, len(accounts))
	for _, a := range accounts {
		if a = strings.TrimSpace(a); a != "" {
			out = append(out, a)
		}
	}
	slices.Sort(out)
	out = slices.Compact(out)
	if len(out) == 0 {
		return Scope{}, false
	}
	return Scope{accounts: out}, true
}

// Accounts returns the scope's accounts, sorted. The slice is a copy.
func (s Scope) Accounts() []string { return slices.Clone(s.accounts) }

// Has reports whether the account is in the scope.
func (s Scope) Has(account string) bool {
	_, ok := slices.BinarySearch(s.accounts, account)
	return ok
}

// Key is a stable string naming the scope, for caches keyed on it.
func (s Scope) Key() string { return strings.Join(s.accounts, "\x00") }

// With returns ctx limited to the scope.
func With(ctx context.Context, s Scope) context.Context {
	return context.WithValue(ctx, ctxKey{}, s)
}

// From returns the request's scope, or false when it reads the whole estate.
// A zero Scope put in a context is a scope of no accounts, never the whole
// estate.
func From(ctx context.Context) (Scope, bool) {
	s, ok := ctx.Value(ctxKey{}).(Scope)
	return s, ok
}
