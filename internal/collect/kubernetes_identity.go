package collect

import (
	"context"
	"fmt"
	"sync/atomic"
)

// kubernetesIdentityGate protects publication into shared inventory. Standalone
// scans have no shared store and can collect without installing a gate.
type kubernetesIdentityGate struct {
	verify   func(context.Context, string, string) error
	verified atomic.Bool
}

type kubernetesIdentityKey struct{}

func WithKubernetesIdentityGate(ctx context.Context, verify func(context.Context, string, string) error) context.Context {
	return context.WithValue(ctx, kubernetesIdentityKey{}, &kubernetesIdentityGate{verify: verify})
}

// ObserveKubernetesIdentity runs immediately after the complete namespace
// listing, before a collector may stream even its first finding.
func ObserveKubernetesIdentity(ctx context.Context, scope, uid string) error {
	g, _ := ctx.Value(kubernetesIdentityKey{}).(*kubernetesIdentityGate)
	if g == nil {
		return nil
	}
	if err := g.verify(ctx, scope, uid); err != nil {
		return fmt.Errorf("verify Kubernetes inventory identity: %w", err)
	}
	g.verified.Store(true)
	return nil
}

func RequireKubernetesIdentity(ctx context.Context) error {
	g, _ := ctx.Value(kubernetesIdentityKey{}).(*kubernetesIdentityGate)
	if g != nil && !g.verified.Load() {
		return fmt.Errorf("collection returned Kubernetes inventory before verifying cluster identity")
	}
	return nil
}
